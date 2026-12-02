package auth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// testIssuerFor 构造一个用于中间件测试的签发器。
func testIssuerFor(t *testing.T) *Issuer {
	t.Helper()
	iss, err := NewIssuer(testSecret(), time.Hour, testIssuer)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	return iss
}

// okHandler 是被保护的终端处理器:命中即写 200,并把它是否能取到 Claims 记入
// captured,供断言注入是否成功。
func okHandler(captured **Claims) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := ClaimsFrom(r.Context()); ok && captured != nil {
			*captured = c
		}
		w.WriteHeader(http.StatusOK)
	})
}

func TestMiddlewareRejectsMissingHeader(t *testing.T) {
	iss := testIssuerFor(t)
	h := Middleware(iss)(okHandler(nil))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 Authorization 头应 401,得到 %d", rec.Code)
	}
}

func TestMiddlewareRejectsBadToken(t *testing.T) {
	iss := testIssuerFor(t)
	h := Middleware(iss)(okHandler(nil))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer this.is.garbage")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("非法 token 应 401,得到 %d", rec.Code)
	}
}

func TestMiddlewareRejectsOversizedTokenBeforeHandler(t *testing.T) {
	iss := testIssuerFor(t)
	called := false
	h := Middleware(iss)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", MaxJWTTokenBytes+1))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("status/called = %d/%v, want 401/false", rec.Code, called)
	}
}

func TestMiddlewareRejectsDuplicateAuthorizationHeadersBeforeHandler(t *testing.T) {
	iss := testIssuerFor(t)
	token, _, err := iss.Issue(testUserID, testOrgID, string(RoleViewer), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	tests := []struct {
		name   string
		values []string
	}{
		{name: "same valid value twice", values: []string{"Bearer " + token, "Bearer " + token}},
		{name: "valid then invalid", values: []string{"Bearer " + token, "Bearer secret-invalid-token"}},
		{name: "invalid then valid", values: []string{"Bearer secret-invalid-token", "Bearer " + token}},
		{name: "empty then valid", values: []string{"", "Bearer " + token}},
		{name: "comma combined duplicate", values: []string{"Bearer " + token + ", Bearer " + token}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			h := Middleware(iss)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			for _, value := range tt.values {
				req.Header.Add("Authorization", value)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized || called {
				t.Fatalf("status/called = %d/%v, want 401/false", rec.Code, called)
			}
			if got := rec.Body.String(); strings.Contains(got, "secret-invalid-token") || strings.Contains(got, token) {
				t.Fatalf("response leaked Authorization value: %q", got)
			}
		})
	}
}

func TestMiddlewareRejectsDuplicateAuthorizationHeaderLinesOverHTTP(t *testing.T) {
	iss := testIssuerFor(t)
	token, _, err := iss.Issue(testUserID, testOrgID, string(RoleViewer), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	var called atomic.Bool
	server := httptest.NewServer(Middleware(iss)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Store(true)
		w.WriteHeader(http.StatusOK)
	})))
	defer server.Close()

	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close test connection: %v", err)
		}
	}()
	if _, err := fmt.Fprintf(conn,
		"GET /x HTTP/1.1\r\nHost: test.invalid\r\nAuthorization: Bearer %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n",
		token, token); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	if response.StatusCode != http.StatusUnauthorized || called.Load() {
		t.Fatalf("status/called = %d/%v, want 401/false", response.StatusCode, called.Load())
	}
}

func TestMiddlewareAcceptsValidTokenAndInjectsClaims(t *testing.T) {
	iss := testIssuerFor(t)
	tok, _, err := iss.Issue(testUserID, testOrgID, string(RoleAdmin), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	var got *Claims
	h := Middleware(iss)(okHandler(&got))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("合法 token 应放行 200,得到 %d", rec.Code)
	}
	if got == nil {
		t.Fatal("Claims 应被注入 context 并可由 ClaimsFrom 取到")
	}
	if got.UserID != testUserID || got.OrgID != testOrgID || got.Role != "admin" {
		t.Fatalf("注入的 claims 不符: %+v", got)
	}
}

// chain 按"先 Middleware 再 RequireRole"的推荐顺序组合中间件。
func chain(iss *Issuer, min string, final http.Handler) http.Handler {
	return Middleware(iss)(RequireRole(min)(final))
}

func TestRequireRoleForbidsInsufficient(t *testing.T) {
	iss := testIssuerFor(t)
	// viewer 访问要求 admin 的路由 -> 403。
	tok, _, _ := iss.Issue(testUserID, testOrgID, string(RoleViewer), 1)
	h := chain(iss, string(RoleAdmin), okHandler(nil))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer 访问 admin 路由应 403,得到 %d", rec.Code)
	}
}

func TestRequireRoleAllowsSufficient(t *testing.T) {
	iss := testIssuerFor(t)
	// admin 访问要求 admin 的路由 -> 200。
	tok, _, _ := iss.Issue(testUserID, testOrgID, string(RoleAdmin), 1)
	h := chain(iss, string(RoleAdmin), okHandler(nil))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("admin 访问 admin 路由应 200,得到 %d", rec.Code)
	}
}

func TestMiddlewareRejectsSignedMalformedClaimsBeforeHandler(t *testing.T) {
	iss := testIssuerFor(t)
	now := time.Now()
	for _, tc := range []struct {
		name string
		edit func(*Claims)
	}{
		{name: "empty org", edit: func(c *Claims) { c.OrgID = "" }},
		{name: "unknown role", edit: func(c *Claims) { c.Role = "root-secret-sentinel" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := Claims{
				UserID: testUserID, OrgID: testOrgID, Role: string(RoleViewer), AuthVersion: 1,
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer: testIssuer, Subject: testUserID,
					IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}
			tc.edit(&claims)
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(testSecret())
			if err != nil {
				t.Fatalf("sign token: %v", err)
			}
			called := false
			h := Middleware(iss)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || called {
				t.Fatalf("status/called = %d/%v, want 401/false", rec.Code, called)
			}
			if strings.Contains(rec.Body.String(), "root-secret-sentinel") {
				t.Fatalf("response leaked claims value: %s", rec.Body.String())
			}
		})
	}
}

func TestClaimsFromRejectsTypedNil(t *testing.T) {
	ctx := context.WithValue(context.Background(), claimsContextKey, (*Claims)(nil))
	if claims, ok := ClaimsFrom(ctx); ok || claims != nil {
		t.Fatalf("ClaimsFrom(typed nil) = %#v/%v, want nil/false", claims, ok)
	}
}

type fakeSessionVerifier struct {
	identity SessionIdentity
	err      error
	panic    bool
	calls    int
}

func (f *fakeSessionVerifier) VerifySession(_ context.Context, identity SessionIdentity) error {
	f.calls++
	f.identity = identity
	if f.panic {
		panic("session-verifier-secret")
	}
	return f.err
}

func TestSessionMiddlewareDefersOnlyCurrentTimeToDatabase(t *testing.T) {
	iss := testIssuerFor(t)
	issuedAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	token, expiresAt, err := iss.IssueSessionAt(testUserID, testOrgID, string(RoleViewer), 2,
		"33333333-3333-4333-8333-333333333333", issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.Before(time.Now()) {
		t.Fatalf("test token must be locally expired: %v", expiresAt)
	}

	verifier := &fakeSessionVerifier{}
	called := false
	h := SessionMiddleware(iss, verifier)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !called || verifier.calls != 1 {
		t.Fatalf("status=%d called=%v verifier_calls=%d", rec.Code, called, verifier.calls)
	}
	if !verifier.identity.IssuedAt.Equal(issuedAt) || !verifier.identity.NotBefore.Equal(issuedAt) ||
		!verifier.identity.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("database identity lost signed times: %#v", verifier.identity)
	}

	called = false
	rec = httptest.NewRecorder()
	Middleware(iss)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("local-clock middleware status/called=%d/%v, want 401/false", rec.Code, called)
	}
}

func TestSessionMiddlewareRejectsInvalidTokenBeforeDatabase(t *testing.T) {
	iss := testIssuerFor(t)
	valid, _, err := iss.Issue(testUserID, testOrgID, string(RoleViewer), 2)
	if err != nil {
		t.Fatal(err)
	}
	signatureStart := strings.LastIndexByte(valid, '.') + 1
	if signatureStart <= 0 || signatureStart >= len(valid) {
		t.Fatal("issued JWT has no signature segment")
	}
	replacement := byte('A')
	if valid[signatureStart] == replacement {
		replacement = 'B'
	}
	badSignature := valid[:signatureStart] + string(replacement) + valid[signatureStart+1:]
	now := time.Now().UTC().Truncate(time.Second)
	oversizedLifetime := Claims{
		UserID: testUserID, OrgID: testOrgID, Role: string(RoleViewer), AuthVersion: 2,
		SessionID: "33333333-3333-4333-8333-333333333333",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: testIssuer, Subject: testUserID, IssuedAt: jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Hour)),
		},
	}
	oversized, err := jwt.NewWithClaims(jwt.SigningMethodHS256, oversizedLifetime).SignedString(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{badSignature, oversized} {
		verifier := &fakeSessionVerifier{}
		called := false
		h := SessionMiddleware(iss, verifier)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || called || verifier.calls != 0 {
			t.Fatalf("status=%d called=%v verifier_calls=%d", rec.Code, called, verifier.calls)
		}
	}
}

func TestSessionMiddlewareRechecksAuthorizationVersion(t *testing.T) {
	iss := testIssuerFor(t)
	token, _, err := iss.Issue(testUserID, testOrgID, string(RoleAdmin), 7)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &fakeSessionVerifier{}
	called := false
	h := SessionMiddleware(iss, verifier)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !called || verifier.identity.AuthVersion != 7 || verifier.identity.Role != "admin" {
		t.Fatalf("status=%d called=%v identity=%#v", rec.Code, called, verifier.identity)
	}
}

func TestSessionMiddlewareFailsClosedOnMismatchAndDependencyFailure(t *testing.T) {
	iss := testIssuerFor(t)
	token, _, err := iss.Issue(testUserID, testOrgID, string(RoleViewer), 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		verifier *fakeSessionVerifier
		want     int
	}{
		{name: "stale", verifier: &fakeSessionVerifier{err: ErrSessionInvalid}, want: http.StatusUnauthorized},
		{name: "dependency", verifier: &fakeSessionVerifier{err: errors.New("database-secret")}, want: http.StatusServiceUnavailable},
		{name: "panic", verifier: &fakeSessionVerifier{panic: true}, want: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := SessionMiddleware(iss, tc.verifier)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want || called || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d called=%v body=%q", rec.Code, called, rec.Body.String())
			}
		})
	}
}

// RequireRole 若未接在 Middleware 之后(context 无 Claims),应回 401 而非 403。
func TestRequireRoleWithoutClaimsUnauthorized(t *testing.T) {
	h := RequireRole(string(RoleViewer))(okHandler(nil))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 Claims 时应 401,得到 %d", rec.Code)
	}
}

func TestRequireFullSessionRejectsPasswordChangePurpose(t *testing.T) {
	called := false
	h := RequireFullSession(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	for _, claims := range []*Claims{
		{MustChangePassword: true, Purpose: PasswordChangePurpose},
		{Purpose: PasswordChangePurpose},
	} {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req = req.WithContext(context.WithValue(req.Context(), claimsContextKey, claims))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || called {
			t.Fatalf("status=%d called=%v", rec.Code, called)
		}
	}
}
