package api

// LoginHandler(POST /api/v1/auth/login)的 HTTP 层测试。覆盖 M1.6c 的登录组织作用域:
// 缺省 org 落默认组织、显式 org 走该租户查账户、错误组合与"用户不存在"共用同一 401、
// 签发的 token 携带账户的真实 OrgID。复用 findings_test.go 的 discardLogger 与
// tenant_test.go 的 newTestIssuer / tenantOrgA(同包)。全程内存伪 AccountReader,不碰 DB。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// fakeAccountReader 是 storage.AccountReader 的测试替身:回放收到的 (orgID,username),
// 按需返回预设用户或错误。matchOrg 非空时,仅当查询 orgID 与之相等才返回用户,否则回
// ErrNotFound —— 以此模拟"账户按租户隔离"的查找语义(用错组织查不到自己)。
type fakeAccountReader struct {
	user              storage.UserRow
	err               error
	matchOrg          string
	panicValue        any
	calls             int
	historyCalls      int
	historyErr        error
	historyEntry      storage.LoginHistoryEntry
	historyInput      storage.LoginHistoryInput
	sessionInput      storage.LoginSessionInput
	sessionAuthMethod string

	gotOrgID    string
	gotUsername string
}

func (f *fakeAccountReader) RecordSuccessfulLogin(_ context.Context, in storage.LoginHistoryInput) (storage.LoginHistoryEntry, error) {
	f.historyCalls++
	f.historyInput = in
	if f.historyErr != nil {
		return storage.LoginHistoryEntry{}, f.historyErr
	}
	if storage.ValidLoginHistoryEntry(f.historyEntry) {
		return f.historyEntry, nil
	}
	return storage.LoginHistoryEntry{
		OrgID: in.OrgID, UserID: in.UserID,
		Generation: int64(f.historyCalls), Method: in.Method, SessionKind: in.SessionKind,
		OccurredAt: time.Now().UTC().Truncate(time.Second),
	}, nil
}

func (f *fakeAccountReader) CreateLoginSession(_ context.Context, in storage.LoginSessionInput) (storage.LoginSessionResult, error) {
	f.sessionInput = in
	entry, err := f.RecordSuccessfulLogin(context.Background(), in.LoginHistoryInput)
	if err != nil {
		return storage.LoginSessionResult{}, err
	}
	authMethod := in.Method
	if f.sessionAuthMethod != "" {
		authMethod = f.sessionAuthMethod
	}
	session := storage.AccountSession{ID: in.SessionID, OrgID: in.OrgID, UserID: in.UserID,
		Generation: int64(f.historyCalls), SessionKind: in.SessionKind, AuthMethod: authMethod,
		CreatedAt: entry.OccurredAt, ExpiresAt: entry.OccurredAt.Add(in.AccessTTL)}
	result := storage.LoginSessionResult{Session: session, History: entry}
	if in.Refresh != nil {
		result.RefreshExpiresAt = entry.OccurredAt.Add(in.Refresh.FamilyTTL)
	}
	return result, nil
}

func (f *fakeAccountReader) ListOwnSessions(context.Context, string, string, int) ([]storage.AccountSession, error) {
	return nil, nil
}

func (f *fakeAccountReader) SetOwnSessionDisplayName(context.Context, string, string, string, string) error {
	return nil
}

func (f *fakeAccountReader) RevokeOwnSession(context.Context, string, string, string) error {
	return nil
}
func (f *fakeAccountReader) RevokeOtherOwnSessions(context.Context, string, string, string) error {
	return nil
}

func (f *fakeAccountReader) ListOwnLoginHistory(context.Context, string, string, int64, int) ([]storage.LoginHistoryEntry, error) {
	return nil, nil
}

func (f *fakeAccountReader) UserByUsername(_ context.Context, orgID, username string) (storage.UserRow, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.gotOrgID = orgID
	f.gotUsername = username
	if f.err != nil {
		return storage.UserRow{}, f.err
	}
	if f.matchOrg != "" && orgID != f.matchOrg {
		return storage.UserRow{}, storage.ErrNotFound
	}
	return f.user, nil
}

// loginTestPassword 是各用例共用的明文口令;够长即可,argon2id 对长度无硬性要求。
const loginTestPassword = "s3cret-passw0rd"
const loginTestUserID = "11111111-1111-4111-8111-111111111111"

// makeUser 构造一枚归属 orgID、口令为 loginTestPassword 的活跃 viewer 用户。口令用真实的
// auth.HashPassword 计算,使 handler 的 VerifyPassword 走真实校验路径。
func makeUser(t *testing.T, orgID string) storage.UserRow {
	t.Helper()
	hash, err := auth.HashPassword(loginTestPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	return storage.UserRow{
		ID:           loginTestUserID,
		OrgID:        orgID,
		Username:     "alice",
		PasswordHash: hash,
		Role:         string(auth.RoleViewer),
		IsActive:     true,
		AuthVersion:  1,
	}
}

func TestLoginWithTemporaryPasswordIssuesRestrictedToken(t *testing.T) {
	issuer := newTestIssuer(t)
	user := makeUser(t, storage.DefaultOrgID)
	user.MustChangePassword = true
	users := &fakeAccountReader{user: user}
	rec := postLogin(users, issuer,
		`{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Verify(response.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !response.MustChangePassword || !claims.MustChangePassword || claims.Purpose != auth.PasswordChangePurpose {
		t.Fatalf("response=%#v claims=%#v", response, claims)
	}
	if users.historyCalls != 1 || users.historyInput.Method != storage.LoginMethodPassword ||
		users.historyInput.SessionKind != storage.LoginSessionPasswordChange ||
		users.historyInput.ExpectedAuthVersion != user.AuthVersion {
		t.Fatalf("history calls=%d input=%#v", users.historyCalls, users.historyInput)
	}
}

func TestInitialLoginUsesDatabaseAuthorityForAccessAndRefresh(t *testing.T) {
	authority := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID),
		historyEntry: storage.LoginHistoryEntry{OrgID: storage.DefaultOrgID, UserID: loginTestUserID,
			Generation: 1, Method: storage.LoginMethodPassword, SessionKind: storage.LoginSessionFull,
			OccurredAt: authority}}
	issuer := newTestIssuer(t)
	refresh, _, refreshIssue, _ := newRefreshAPIHarness(t)
	h := withPermissiveLoginRate(NewLoginHandler(users, issuer, discardLogger()).WithRefresh(refresh))
	rec := serveLoginHandler(h, `{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Verify(response.Token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.IssuedAt == nil || !claims.IssuedAt.Equal(authority) || claims.ExpiresAt == nil ||
		!claims.ExpiresAt.Equal(authority.Add(5*time.Minute)) {
		t.Fatalf("claims=%#v authority=%v", claims, authority)
	}
	if users.sessionInput.AccessTTL != 5*time.Minute || users.sessionInput.Refresh == nil ||
		users.sessionInput.Refresh.FamilyTTL != 30*24*time.Hour ||
		!bytes.Equal(users.sessionInput.Refresh.KeyIdentity, refreshIssue.KeyIdentity) {
		t.Fatalf("session input=%#v", users.sessionInput)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != refreshCookieName ||
		!cookies[0].Expires.Equal(authority.Add(30*24*time.Hour)) {
		t.Fatalf("cookies=%#v", cookies)
	}
}

func TestLoginHistoryFailureDoesNotExposeToken(t *testing.T) {
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID), historyErr: errors.New("secret history failure")}
	rec := postLogin(users, newTestIssuer(t),
		`{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusServiceUnavailable || users.historyCalls != 1 ||
		strings.Contains(rec.Body.String(), "eyJ") || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, users.historyCalls, rec.Body.String())
	}
}

func TestLoginRejectsMismatchedHistorySuccessWithoutExposingToken(t *testing.T) {
	users := &fakeAccountReader{
		user: makeUser(t, storage.DefaultOrgID),
		historyEntry: storage.LoginHistoryEntry{
			OrgID: storage.DefaultOrgID, UserID: loginTestUserID,
			Generation: 1, Method: storage.LoginMethodPasswordRecovery,
			SessionKind: storage.LoginSessionFull, OccurredAt: time.Unix(1_700_000_000, 0).UTC(),
		},
	}
	rec := postLogin(users, newTestIssuer(t),
		`{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusServiceUnavailable || users.historyCalls != 1 || strings.Contains(rec.Body.String(), "eyJ") {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, users.historyCalls, rec.Body.String())
	}
}

func TestLoginRejectsMismatchedSessionAuthMethodWithoutExposingToken(t *testing.T) {
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID),
		sessionAuthMethod: storage.AccountSessionAuthMethodUnknown}
	rec := postLogin(users, newTestIssuer(t),
		`{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusServiceUnavailable || users.historyCalls != 1 ||
		strings.Contains(rec.Body.String(), "eyJ") {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, users.historyCalls, rec.Body.String())
	}
}

// postLogin 用给定 users/issuer 装配登录 mux 并驱动一次 POST,返回 recorder。
func postLogin(users storage.AccountReader, iss *auth.Issuer, body string) *httptest.ResponseRecorder {
	h := withPermissiveLoginRate(NewLoginHandler(users, iss, discardLogger()))
	h.admission = newLoginAdmission(maxConcurrentLoginWork)
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestLoginRequiresSingleJSONContentTypeBeforeWork(t *testing.T) {
	const body = `{"username":"alice","password":"wrong"}`
	tests := []struct {
		name   string
		values []string
		want   int
	}{
		{name: "missing", want: http.StatusUnsupportedMediaType},
		{name: "empty", values: []string{""}, want: http.StatusUnsupportedMediaType},
		{name: "text plain", values: []string{"text/plain; secret=media-type-sentinel"}, want: http.StatusUnsupportedMediaType},
		{name: "form", values: []string{"application/x-www-form-urlencoded"}, want: http.StatusUnsupportedMediaType},
		{name: "vendor json", values: []string{"application/problem+json"}, want: http.StatusUnsupportedMediaType},
		{name: "wrong charset", values: []string{"application/json; charset=iso-8859-1"}, want: http.StatusUnsupportedMediaType},
		{name: "unknown parameter", values: []string{"application/json; profile=test"}, want: http.StatusUnsupportedMediaType},
		{name: "comma combined", values: []string{"application/json, text/plain"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate same", values: []string{"application/json", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate mixed", values: []string{"text/plain", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "json", values: []string{"application/json"}, want: http.StatusUnauthorized},
		{name: "case insensitive", values: []string{"Application/JSON"}, want: http.StatusUnauthorized},
		{name: "utf8 charset", values: []string{"application/json; charset=UTF-8"}, want: http.StatusUnauthorized},
		{name: "quoted utf8 charset", values: []string{`application/json; charset="utf-8"`}, want: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			users := &fakeAccountReader{err: storage.ErrNotFound}
			h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
			h.admission = newLoginAdmission(maxConcurrentLoginWork)
			mux := http.NewServeMux()
			h.Register(mux)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
			for _, value := range tt.values {
				req.Header.Add("Content-Type", value)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status=%d, want %d body=%s", rec.Code, tt.want, rec.Body.String())
			}
			wantCalls := 0
			if tt.want == http.StatusUnauthorized {
				wantCalls = 1
			}
			if users.calls != wantCalls {
				t.Fatalf("store calls=%d, want %d", users.calls, wantCalls)
			}
			if tt.want == http.StatusUnsupportedMediaType && rec.Body.String() != "{\"error\":\"content type must be application/json\"}\n" {
				t.Fatalf("unexpected 415 body %q", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "media-type-sentinel") {
				t.Fatal("response leaked Content-Type value")
			}
		})
	}
}

func TestRejectedLoginContentTypeDoesNotConsumeRateBudget(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	users := &fakeAccountReader{err: storage.ErrNotFound}
	h := NewLoginHandler(users, newTestIssuer(t), discardLogger())
	h.admission = newLoginAdmission(1)
	h.rate = newLoginRateLimiter(1, time.Hour, func() time.Time { return base })
	h.passwords.hash = func(string) (string, error) { return "", nil }
	mux := http.NewServeMux()
	h.Register(mux)

	rejected := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"alice","password":"work"}`))
	rejected.Header.Set("Content-Type", "text/plain")
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusUnsupportedMediaType || users.calls != 0 {
		t.Fatalf("rejected status/calls=%d/%d, want 415/0", rejectedRec.Code, users.calls)
	}

	first := serveLoginHandler(h, `{"username":"alice","password":"work"}`)
	if first.Code != http.StatusUnauthorized || users.calls != 1 {
		t.Fatalf("first JSON status/calls=%d/%d, want 401/1", first.Code, users.calls)
	}
	second := serveLoginHandler(h, `{"username":"alice","password":"work"}`)
	if second.Code != http.StatusTooManyRequests || users.calls != 1 {
		t.Fatalf("second JSON status/calls=%d/%d, want 429/1", second.Code, users.calls)
	}
}

func TestLoginCrossOriginPreflightIsNotAllowed(t *testing.T) {
	users := &fakeAccountReader{}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	req.Header.Set("Origin", "https://attacker.invalid")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected Access-Control-Allow-Origin %q", got)
	}
	if users.calls != 0 {
		t.Fatalf("store calls=%d, want 0", users.calls)
	}
}

func TestLoginStrictSingleJSONBoundary(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "null", body: `null`},
		{name: "array", body: `[]`},
		{name: "unknown", body: `{"username":"alice","password":"p","extra":true}`},
		{name: "trailing", body: `{"username":"alice","password":"p"}{}`},
		{name: "duplicate username", body: `{"username":"alice","username":"bob","password":"p"}`},
		{name: "duplicate password", body: `{"username":"alice","password":"p","password":"q"}`},
		{name: "duplicate org", body: `{"username":"alice","password":"p","org":"` + storage.DefaultOrgID + `","org":"` + tenantOrgA + `"}`},
		{name: "null org", body: `{"username":"alice","password":"p","org":null}`},
		{name: "wrong username type", body: `{"username":1,"password":"p"}`},
		{name: "missing password", body: `{"username":"alice"}`},
		{name: "invalid utf8", body: string(append([]byte(`{"username":"`), append([]byte{0xff}, []byte(`","password":"p"}`)...)...))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			users := &fakeAccountReader{}
			rec := postLogin(users, newTestIssuer(t), tt.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400 body=%s", rec.Code, rec.Body.String())
			}
			if users.calls != 0 {
				t.Fatalf("store calls=%d, want 0", users.calls)
			}
		})
	}
}

func TestLoginRawBodyExactLimitAndOverflow(t *testing.T) {
	prefix := `{"username":"`
	suffix := `","password":"p"}`
	exact := prefix + strings.Repeat("u", maxLoginBodyBytes-len(prefix)-len(suffix)) + suffix
	if len(exact) != maxLoginBodyBytes {
		t.Fatalf("fixture bytes=%d, want %d", len(exact), maxLoginBodyBytes)
	}
	users := &fakeAccountReader{err: storage.ErrNotFound}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
	h.admission = newLoginAdmission(1)
	h.passwords.hash = func(string) (string, error) { return "", nil }
	if got := serveLoginHandler(h, exact).Code; got != http.StatusUnauthorized {
		t.Fatalf("exact body status=%d, want 401", got)
	}
	if users.calls != 1 {
		t.Fatalf("exact body store calls=%d, want 1", users.calls)
	}

	users.calls = 0
	over := exact + " "
	if got := serveLoginHandler(h, over).Code; got != http.StatusBadRequest {
		t.Fatalf("overflow body status=%d, want 400", got)
	}
	if users.calls != 0 {
		t.Fatalf("overflow body store calls=%d, want 0", users.calls)
	}
}

func TestLoginNormalizesStandardUppercaseOrgAndRejectsExtendedForms(t *testing.T) {
	upper := strings.ToUpper(tenantOrgA)
	users := &fakeAccountReader{user: makeUser(t, tenantOrgA), matchOrg: tenantOrgA}
	rec := postLogin(users, newTestIssuer(t), `{"username":"alice","password":"`+loginTestPassword+`","org":"`+upper+`"}`)
	if rec.Code != http.StatusOK || users.gotOrgID != tenantOrgA {
		t.Fatalf("uppercase org status=%d lookup=%q", rec.Code, users.gotOrgID)
	}
	for _, org := range []string{"{" + tenantOrgA + "}", strings.ReplaceAll(tenantOrgA, "-", ""), "org-1"} {
		badUsers := &fakeAccountReader{}
		bad := postLogin(badUsers, newTestIssuer(t), `{"username":"alice","password":"p","org":"`+org+`"}`)
		if bad.Code != http.StatusBadRequest || badUsers.calls != 0 {
			t.Fatalf("org=%q status=%d calls=%d, want 400/0", org, bad.Code, badUsers.calls)
		}
	}
}

func TestLoginRejectsInvalidAccountReaderSuccessBeforePasswordWork(t *testing.T) {
	valid := makeUser(t, storage.DefaultOrgID)
	tests := []struct {
		name string
		edit func(*storage.UserRow)
	}{
		{name: "cross org", edit: func(v *storage.UserRow) { v.OrgID = tenantOrgA }},
		{name: "bad id", edit: func(v *storage.UserRow) { v.ID = "user-1" }},
		{name: "bad role", edit: func(v *storage.UserRow) { v.Role = "root" }},
		{name: "oversized username", edit: func(v *storage.UserRow) { v.Username = strings.Repeat("u", storage.MaxLoginUsernameBytes+1) }},
		{name: "invalid username utf8", edit: func(v *storage.UserRow) { v.Username = string([]byte{0xff}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := valid
			tt.edit(&user)
			h := withPermissiveLoginRate(NewLoginHandler(&fakeAccountReader{user: user}, newTestIssuer(t), discardLogger()))
			h.admission = newLoginAdmission(1)
			passwordCalls := 0
			h.passwords.verify = func(string, string) (bool, error) {
				passwordCalls++
				return true, nil
			}
			rec := serveLoginHandler(h, `{"username":"alice","password":"p"}`)
			if rec.Code != http.StatusInternalServerError || passwordCalls != 0 {
				t.Fatalf("status=%d password_calls=%d, want 500/0", rec.Code, passwordCalls)
			}
		})
	}
}

func TestLoginResponseValidationAndAtomicBuffer(t *testing.T) {
	response := loginResponse{
		Token:     strings.Repeat("t", auth.MaxJWTTokenBytes),
		ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
		Role:      "viewer",
		SessionID: "33333333-3333-4333-8333-333333333333",
	}
	if !validLoginResponse(response) {
		t.Fatal("max token response rejected")
	}
	tooLarge := response
	tooLarge.Token += "x"
	if validLoginResponse(tooLarge) {
		t.Fatal("oversized token accepted")
	}
	badRole := response
	badRole.Role = "root"
	if validLoginResponse(badRole) {
		t.Fatal("unknown response role accepted")
	}
	badTime := response
	badTime.ExpiresAt = "not-time"
	if validLoginResponse(badTime) {
		t.Fatal("invalid response time accepted")
	}

	var encoded bytes.Buffer
	if err := json.NewEncoder(&encoded).Encode(response); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	exact := httptest.NewRecorder()
	if !writeLoginResponseJSON(exact, response, encoded.Len()) || exact.Body.Len() != encoded.Len() {
		t.Fatalf("exact response failed: ok body=%d want=%d", exact.Body.Len(), encoded.Len())
	}
	overflow := httptest.NewRecorder()
	if writeLoginResponseJSON(overflow, response, encoded.Len()-1) {
		t.Fatal("overflow response unexpectedly succeeded")
	}
	if overflow.Body.Len() != 0 || overflow.Header().Get("Content-Type") != "" {
		t.Fatal("overflow response committed partial success")
	}
}

// TestLogin_DefaultOrgWhenOmitted:请求体不带 org => 账户查找落默认 org,登录成功,签发的
// token 声明携带默认 org。
func TestLogin_DefaultOrgWhenOmitted(t *testing.T) {
	iss := newTestIssuer(t)
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID), matchOrg: storage.DefaultOrgID}
	rec := postLogin(users, iss, `{"username":"alice","password":"`+loginTestPassword+`"}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if users.gotOrgID != storage.DefaultOrgID {
		t.Errorf("lookup org = %q, want default %q", users.gotOrgID, storage.DefaultOrgID)
	}

	var resp loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	claims, err := iss.Verify(resp.Token)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if claims.OrgID != storage.DefaultOrgID {
		t.Errorf("token org claim = %q, want %q", claims.OrgID, storage.DefaultOrgID)
	}
}

// TestLogin_ExplicitOrg:请求体带 org => 账户查找落该租户,登录成功,token 携带该 org。
func TestLogin_ExplicitOrg(t *testing.T) {
	iss := newTestIssuer(t)
	users := &fakeAccountReader{user: makeUser(t, tenantOrgA), matchOrg: tenantOrgA}
	rec := postLogin(users, iss, `{"username":"alice","password":"`+loginTestPassword+`","org":"`+tenantOrgA+`"}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if users.gotOrgID != tenantOrgA {
		t.Errorf("lookup org = %q, want %q", users.gotOrgID, tenantOrgA)
	}

	var resp loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	claims, err := iss.Verify(resp.Token)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if claims.OrgID != tenantOrgA {
		t.Errorf("token org claim = %q, want %q", claims.OrgID, tenantOrgA)
	}
}

// TestLogin_WrongOrgIsUnauthorized:账户属于 tenantOrgA,但请求不带 org(落默认 org)=>
// 按 (默认org,alice) 查不到 => 与"用户不存在"共用 401,不泄露该用户存在于别的租户。
func TestLogin_WrongOrgIsUnauthorized(t *testing.T) {
	iss := newTestIssuer(t)
	users := &fakeAccountReader{user: makeUser(t, tenantOrgA), matchOrg: tenantOrgA}
	rec := postLogin(users, iss, `{"username":"alice","password":"`+loginTestPassword+`"}`)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %s)", rec.Code, rec.Body.String())
	}
	if users.gotOrgID != storage.DefaultOrgID {
		t.Errorf("lookup org = %q, want default %q (omitted org must not leak into other tenant)", users.gotOrgID, storage.DefaultOrgID)
	}
}

// TestLogin_BadJSON:请求体非法 JSON => 400。
func TestLogin_BadJSON(t *testing.T) {
	iss := newTestIssuer(t)
	rec := postLogin(&fakeAccountReader{}, iss, "not json")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestLogin_MissingFields:用户名/口令缺失 => 400,且不触达账户查找。
func TestLogin_MissingFields(t *testing.T) {
	iss := newTestIssuer(t)
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID)}
	rec := postLogin(users, iss, `{"username":"","password":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	if users.gotUsername != "" {
		t.Error("account lookup should not run on a validation failure")
	}
}

// TestLogin_WrongPassword:口令不符 => 401。
func TestLogin_WrongPassword(t *testing.T) {
	iss := newTestIssuer(t)
	users := &fakeAccountReader{user: makeUser(t, storage.DefaultOrgID), matchOrg: storage.DefaultOrgID}
	rec := postLogin(users, iss, `{"username":"alice","password":"wrong-password"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestLogin_InactiveUser:账户停用 => 401(即便口令正确,也不透露"口令正确")。
func TestLogin_InactiveUser(t *testing.T) {
	iss := newTestIssuer(t)
	u := makeUser(t, storage.DefaultOrgID)
	u.IsActive = false
	users := &fakeAccountReader{user: u, matchOrg: storage.DefaultOrgID}
	rec := postLogin(users, iss, `{"username":"alice","password":"`+loginTestPassword+`"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestLogin_MethodNotAllowed:非 POST => 405(方法-路径路由天然拒绝)。
func TestLogin_MethodNotAllowed(t *testing.T) {
	iss := newTestIssuer(t)
	h := withPermissiveLoginRate(NewLoginHandler(&fakeAccountReader{}, iss, discardLogger()))
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/login", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}
