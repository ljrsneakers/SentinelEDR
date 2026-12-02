package api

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

type fakeAlertPolicyStore struct {
	items        []storage.AlertChannelPolicy
	upserted     storage.AlertChannelPolicy
	listErr      error
	upsertErr    error
	panicValue   any
	listCalls    int
	upsertCalls  int
	listOrg      string
	writeOrg     string
	input        storage.AlertChannelPolicyInput
	actorUserID  string
	testResult   storage.AlertChannelTest
	testErr      error
	testCalls    int
	testGetCalls int
	testGetKind  string
	testOrg      string
	testActor    string
	testInput    storage.AlertChannelTestInput
	// testIgnoreKind 见 GetAlertChannelTestForKind。
	testIgnoreKind bool
}

type alertPolicyBodyReadSpy struct {
	reads int
}

func (s *alertPolicyBodyReadSpy) Read([]byte) (int, error) {
	s.reads++
	return 0, errors.New("alert policy body must not be read")
}

func validAPIAlertPolicy(kind, name string) storage.AlertChannelPolicy {
	created := time.Date(2026, 8, 11, 8, 0, 0, 0, time.UTC)
	id := "11111111-1111-4111-8111-111111111111"
	if kind == storage.AlertChannelWebhook {
		id = "22222222-2222-4222-8222-222222222222"
	}
	if kind == storage.AlertChannelEmail {
		id = "33333333-3333-4333-8333-333333333333"
	}
	return storage.AlertChannelPolicy{
		ID: id, Name: name, Kind: kind, MinSeverity: "high", Enabled: true,
		Version:   1,
		CreatedAt: created, UpdatedAt: created.Add(time.Minute),
	}
}

func (f *fakeAlertPolicyStore) ListAlertChannelPolicies(_ context.Context, orgID string) ([]storage.AlertChannelPolicy, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.listOrg = orgID
	return f.items, f.listErr
}

func (f *fakeAlertPolicyStore) UpsertAlertChannelPolicy(_ context.Context, orgID, actorUserID string, in storage.AlertChannelPolicyInput) (storage.AlertChannelPolicy, error) {
	f.upsertCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.writeOrg = orgID
	f.actorUserID = actorUserID
	f.input = in
	return f.upserted, f.upsertErr
}

func (f *fakeAlertPolicyStore) GetAlertPolicyDecision(_ context.Context, _, _ string) (storage.AlertPolicyDecision, error) {
	return storage.AlertPolicyDecision{}, nil
}

func (f *fakeAlertPolicyStore) CreateAlertChannelTest(_ context.Context, orgID, actorUserID string,
	in storage.AlertChannelTestInput,
) (storage.AlertChannelTest, error) {
	f.testCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.testOrg, f.testActor, f.testInput = orgID, actorUserID, in
	return f.testResult, f.testErr
}

// GetAlertChannelTestForKind 与 PostgreSQL 谓词同语义：结果 kind 与路径通道不符视为零行；
// testIgnoreKind 模拟忽略谓词的替代 Store，用于验证 API 侧 kind 复检的纵深防御。
func (f *fakeAlertPolicyStore) GetAlertChannelTestForKind(_ context.Context, orgID, actorUserID, kind, requestID string) (storage.AlertChannelTest, error) {
	f.testGetCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.testOrg, f.testActor, f.testGetKind = orgID, actorUserID, kind
	f.testInput.RequestID = requestID
	if f.testErr == nil && !f.testIgnoreKind && f.testResult.Kind != kind {
		return storage.AlertChannelTest{}, storage.ErrAlertChannelTestNotFound
	}
	return f.testResult, f.testErr
}

func newAlertPolicyMux(store *fakeAlertPolicyStore) *http.ServeMux {
	h := NewAlertChannelsHandler(store, discardLogger())
	mux := http.NewServeMux()
	h.RegisterRead(mux)
	h.RegisterWrite(mux)
	h.RegisterTest(mux)
	return mux
}

func validAPIAlertChannelTest(status string) storage.AlertChannelTest {
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	test := storage.AlertChannelTest{
		RequestID: "33333333-3333-4333-8333-333333333333", Kind: storage.AlertChannelTelegram,
		TestedVersion: 4, Status: status, RequestedAt: requested,
	}
	if status != storage.AlertChannelTestQueued && status != storage.AlertChannelTestStale {
		claimed := requested.Add(time.Second)
		test.ClaimedAt = &claimed
	}
	if status != storage.AlertChannelTestQueued && status != storage.AlertChannelTestRunning {
		completed := requested.Add(2 * time.Second)
		test.CompletedAt = &completed
	}
	return test
}

func TestAlertChannelConnectionTestCreateAndPoll(t *testing.T) {
	created := validAPIAlertChannelTest(storage.AlertChannelTestQueued)
	store := &fakeAlertPolicyStore{testResult: created}
	mux := newAlertPolicyMux(store)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleAdmin), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	guarded := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels/telegram/test",
		strings.NewReader(`{"request_id":"33333333-3333-4333-8333-333333333333","expected_version":4}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || store.testCalls != 1 ||
		store.testInput.Kind != storage.AlertChannelTelegram || store.testInput.ExpectedVersion != 4 ||
		store.testOrg != tenantOrgA || store.testActor != loginTestUserID {
		t.Fatalf("status=%d calls=%d input=%+v org=%q actor=%q body=%s",
			rec.Code, store.testCalls, store.testInput, store.testOrg, store.testActor, rec.Body.String())
	}

	completed := validAPIAlertChannelTest(storage.AlertChannelTestSucceeded)
	store.testResult = completed
	getReq := httptest.NewRequest(http.MethodGet,
		"/api/v1/alert-channels/telegram/test/33333333-3333-4333-8333-333333333333", nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	guarded.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || store.testGetCalls != 1 ||
		!strings.Contains(getRec.Body.String(), `"status":"succeeded"`) {
		t.Fatalf("status=%d calls=%d body=%s", getRec.Code, store.testGetCalls, getRec.Body.String())
	}
}

func TestAlertChannelConnectionTestRejectsAmbiguousInputBeforeStore(t *testing.T) {
	store := &fakeAlertPolicyStore{testResult: validAPIAlertChannelTest(storage.AlertChannelTestQueued)}
	tests := []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{name: "missing media", body: `{}`, want: http.StatusUnsupportedMediaType},
		{name: "duplicate key", contentType: "application/json", body: `{"request_id":"33333333-3333-4333-8333-333333333333","request_id":"33333333-3333-4333-8333-333333333333","expected_version":4}`, want: http.StatusBadRequest},
		{name: "unknown field", contentType: "application/json", body: `{"request_id":"33333333-3333-4333-8333-333333333333","expected_version":4,"message":"secret"}`, want: http.StatusBadRequest},
		{name: "zero version", contentType: "application/json", body: `{"request_id":"33333333-3333-4333-8333-333333333333","expected_version":0}`, want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels/telegram/test", strings.NewReader(tt.body))
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}
			rec := httptest.NewRecorder()
			newAlertPolicyMux(store).ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
	if store.testCalls != 0 {
		t.Fatalf("store calls=%d", store.testCalls)
	}
}

func TestAlertChannelConnectionTestStableErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want int
	}{
		{name: "conflict", err: storage.ErrAlertChannelTestConflict, want: http.StatusConflict},
		{name: "unauthorized", err: storage.ErrAlertChannelTestActorUnauthorized, want: http.StatusUnauthorized},
		{name: "internal", err: errors.New("provider-secret-sentinel"), want: http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeAlertPolicyStore{testErr: tt.err}
			rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPost,
				"/api/v1/alert-channels/telegram/test",
				`{"request_id":"33333333-3333-4333-8333-333333333333","expected_version":4}`)
			if rec.Code != tt.want || strings.Contains(rec.Body.String(), "sentinel") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAlertChannelConnectionTestViewerCannotReachStore(t *testing.T) {
	store := &fakeAlertPolicyStore{}
	h := NewAlertChannelsHandler(store, discardLogger())
	inner := http.NewServeMux()
	h.RegisterTest(inner)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatal(err)
	}
	guarded := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels/telegram/test",
		strings.NewReader(`{"request_id":"33333333-3333-4333-8333-333333333333","expected_version":4}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || store.testCalls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.testCalls, rec.Body.String())
	}
}

func alertPolicyRequest(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAlertChannelsRequiresUniqueJSONContentTypeBeforeBody(t *testing.T) {
	const body = `{"name":"ops","min_severity":"high","enabled":false,"expected_version":0}`
	tests := []struct {
		name   string
		values []string
		want   int
	}{
		{name: "missing", want: http.StatusUnsupportedMediaType},
		{name: "empty", values: []string{""}, want: http.StatusUnsupportedMediaType},
		{name: "text plain", values: []string{"text/plain; secret=alert-media-sentinel"}, want: http.StatusUnsupportedMediaType},
		{name: "form", values: []string{"application/x-www-form-urlencoded"}, want: http.StatusUnsupportedMediaType},
		{name: "vendor json", values: []string{"application/problem+json"}, want: http.StatusUnsupportedMediaType},
		{name: "wrong charset", values: []string{"application/json; charset=iso-8859-1"}, want: http.StatusUnsupportedMediaType},
		{name: "unknown parameter", values: []string{"application/json; profile=test"}, want: http.StatusUnsupportedMediaType},
		{name: "comma combined", values: []string{"application/json, text/plain"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate same", values: []string{"application/json", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate mixed", values: []string{"text/plain", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "json", values: []string{"application/json"}, want: http.StatusOK},
		{name: "case insensitive", values: []string{"Application/JSON"}, want: http.StatusOK},
		{name: "utf8 charset", values: []string{"application/json; charset=UTF-8"}, want: http.StatusOK},
		{name: "quoted utf8 charset", values: []string{`application/json; charset="utf-8"`}, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			upserted := validAPIAlertPolicy(storage.AlertChannelTelegram, "ops")
			upserted.Enabled = false
			store := &fakeAlertPolicyStore{upserted: upserted}
			mux := newAlertPolicyMux(store)
			spy := &alertPolicyBodyReadSpy{}
			req := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/telegram", spy)
			if tt.want == http.StatusOK {
				req = httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/telegram", strings.NewReader(body))
			}
			for _, value := range tt.values {
				req.Header.Add("Content-Type", value)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tt.want, rec.Body.String())
			}
			wantCalls := 0
			if tt.want == http.StatusOK {
				wantCalls = 1
			}
			if store.upsertCalls != wantCalls {
				t.Fatalf("store calls=%d want=%d", store.upsertCalls, wantCalls)
			}
			if tt.want == http.StatusUnsupportedMediaType {
				if spy.reads != 0 {
					t.Fatalf("body reads=%d want=0", spy.reads)
				}
				if rec.Body.String() != "{\"error\":\"content type must be application/json\"}\n" ||
					strings.Contains(rec.Body.String(), "alert-media-sentinel") {
					t.Fatalf("unexpected 415 body %q", rec.Body.String())
				}
			} else if store.input.Enabled {
				t.Fatal("explicit enabled=false was not preserved")
			}
		})
	}
}

func TestAlertChannelsInvalidKindPrecedesContentType(t *testing.T) {
	store := &fakeAlertPolicyStore{}
	spy := &alertPolicyBodyReadSpy{}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/sms", spy)
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	newAlertPolicyMux(store).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || spy.reads != 0 || store.upsertCalls != 0 {
		t.Fatalf("status=%d reads=%d calls=%d body=%s", rec.Code, spy.reads, store.upsertCalls, rec.Body.String())
	}
}

func TestAlertChannelsRecoversAfterRejectedContentType(t *testing.T) {
	upserted := validAPIAlertPolicy(storage.AlertChannelTelegram, "ops")
	upserted.Enabled = false
	store := &fakeAlertPolicyStore{upserted: upserted}
	mux := newAlertPolicyMux(store)
	rejected := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/telegram", strings.NewReader("alert-media-sentinel"))
	rejected.Header.Set("Content-Type", "text/plain")
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusUnsupportedMediaType || store.upsertCalls != 0 {
		t.Fatalf("rejected status/calls=%d/%d", rejectedRec.Code, store.upsertCalls)
	}

	healthy := alertPolicyRequest(t, mux, http.MethodPut, "/api/v1/alert-channels/telegram",
		`{"name":"ops","min_severity":"high","enabled":false,"expected_version":0}`)
	if healthy.Code != http.StatusOK || store.upsertCalls != 1 || store.input.Enabled {
		t.Fatalf("healthy status/calls/enabled=%d/%d/%v body=%s", healthy.Code, store.upsertCalls, store.input.Enabled, healthy.Body.String())
	}
}

func TestAlertChannelsListUsesTenantAndNeverExposesConfig(t *testing.T) {
	store := &fakeAlertPolicyStore{items: []storage.AlertChannelPolicy{
		validAPIAlertPolicy(storage.AlertChannelTelegram, "值班群"),
	}}
	h := NewAlertChannelsHandler(store, discardLogger())
	iss := newTestIssuer(t)
	inner := http.NewServeMux()
	h.RegisterRead(inner)
	guarded := auth.Middleware(iss)(auth.RequireRole(string(auth.RoleViewer))(inner))
	token, _, err := iss.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/alert-channels", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if store.listOrg != tenantOrgA {
		t.Fatalf("org = %q, want %q", store.listOrg, tenantOrgA)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("config")) || bytes.Contains(rec.Body.Bytes(), []byte("token")) {
		t.Fatalf("response leaked a credential-shaped field: %s", rec.Body.String())
	}
	var got alertPolicyListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Count != 1 || len(got.Items) != 1 || got.Items[0].Name != "值班群" {
		t.Fatalf("response = %+v", got)
	}
}

func TestAlertChannelsUpsertNormalizesAndScopes(t *testing.T) {
	upserted := validAPIAlertPolicy(storage.AlertChannelTelegram, "夜间值班")
	upserted.MinSeverity = "critical"
	upserted.Enabled = false
	store := &fakeAlertPolicyStore{upserted: upserted}
	h := NewAlertChannelsHandler(store, discardLogger())
	iss := newTestIssuer(t)
	inner := http.NewServeMux()
	h.RegisterWrite(inner)
	guarded := auth.Middleware(iss)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, err := iss.Issue(loginTestUserID, tenantOrgA, string(auth.RoleAdmin), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/telegram",
		strings.NewReader(`{"name":"  夜间值班  ","min_severity":"CRITICAL","enabled":false,"expected_version":0}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if store.writeOrg != tenantOrgA {
		t.Fatalf("org = %q, want %q", store.writeOrg, tenantOrgA)
	}
	if store.actorUserID != loginTestUserID || store.input.ExpectedVersion != 0 ||
		store.input.Name != "夜间值班" || store.input.MinSeverity != "critical" ||
		store.input.Kind != storage.AlertChannelTelegram {
		t.Fatalf("input = %+v", store.input)
	}
}

func TestAlertChannelsAcceptsWebhookPolicyWithoutCredentials(t *testing.T) {
	store := &fakeAlertPolicyStore{upserted: validAPIAlertPolicy(storage.AlertChannelWebhook, "SOC Webhook")}
	rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPut, "/api/v1/alert-channels/webhook",
		`{"name":"SOC Webhook","min_severity":"high","enabled":true,"expected_version":0}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if store.input.Kind != storage.AlertChannelWebhook || store.input.Name != "SOC Webhook" {
		t.Fatalf("input = %+v", store.input)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("secret")) || bytes.Contains(rec.Body.Bytes(), []byte("url")) {
		t.Fatalf("response leaked credential-shaped fields: %s", rec.Body.String())
	}
}

func TestDecodeEmailAlertCredentialsRequiresExactCompleteShape(t *testing.T) {
	body := `{"expected_version":4,"clear":false,"smtp_server":"smtp.example.com:587",` +
		`"smtp_username":"alerts@example.com","smtp_password":"replace-only-secret",` +
		`"from_address":"alerts@example.com","recipients":"soc@example.com,oncall@example.com"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/email/credentials", strings.NewReader(body))
	update, ok := decodeAlertCredentialUpdate(httptest.NewRecorder(), req, storage.AlertChannelEmail)
	if !ok || update.ExpectedVersion != 4 || update.SMTPServer != "smtp.example.com:587" ||
		update.SMTPUsername != "alerts@example.com" || update.SMTPPassword != "replace-only-secret" ||
		update.FromAddress != "alerts@example.com" || update.Recipients != "soc@example.com,oncall@example.com" {
		t.Fatalf("update=%+v ok=%v", update, ok)
	}
	for _, invalid := range []string{
		`{"expected_version":4,"clear":false,"smtp_server":"smtp.example.com:587"}`,
		`{"expected_version":4,"clear":true,"smtp_password":"must-not-be-present"}`,
		strings.TrimSuffix(body, "}") + `,"url":"https://example.com/hook"}`,
	} {
		req = httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/email/credentials", strings.NewReader(invalid))
		if _, accepted := decodeAlertCredentialUpdate(httptest.NewRecorder(), req, storage.AlertChannelEmail); accepted {
			t.Fatalf("accepted ambiguous email credential body: %s", invalid)
		}
	}
}

func TestAlertChannelsViewerCannotWrite(t *testing.T) {
	store := &fakeAlertPolicyStore{}
	h := NewAlertChannelsHandler(store, discardLogger())
	iss := newTestIssuer(t)
	inner := http.NewServeMux()
	h.RegisterWrite(inner)
	guarded := auth.Middleware(iss)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, err := iss.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/telegram",
		strings.NewReader(`{"name":"值班群","min_severity":"high","enabled":true,"expected_version":0}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if store.writeOrg != "" {
		t.Fatal("store must not be called when RBAC rejects the request")
	}
}

func TestAlertChannelsValidationRejectsBeforeStore(t *testing.T) {
	tests := []struct {
		name   string
		target string
		body   string
	}{
		{"unsupported kind", "/api/v1/alert-channels/sms", `{"name":"ops","min_severity":"high","enabled":true}`},
		{"empty name", "/api/v1/alert-channels/telegram", `{"name":" ","min_severity":"high","enabled":true}`},
		{"too long name", "/api/v1/alert-channels/telegram", `{"name":"` + strings.Repeat("😀", storage.MaxAlertChannelNameRunes+1) + `","min_severity":"high","enabled":true}`},
		{"control name", "/api/v1/alert-channels/telegram", `{"name":"ops\nteam","min_severity":"high","enabled":true}`},
		{"bad severity", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"urgent","enabled":true}`},
		{"missing expected version", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true}`},
		{"negative expected version", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"expected_version":-1}`},
		{"large expected version", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"expected_version":2147483647}`},
		{"duplicate expected version", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"expected_version":0,"expected_version":1}`},
		{"missing enabled", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high"}`},
		{"null enabled", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":null}`},
		{"missing name", "/api/v1/alert-channels/telegram", `{"min_severity":"high","enabled":true}`},
		{"null name", "/api/v1/alert-channels/telegram", `{"name":null,"min_severity":"high","enabled":true}`},
		{"missing severity", "/api/v1/alert-channels/telegram", `{"name":"ops","enabled":true}`},
		{"null severity", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":null,"enabled":true}`},
		{"duplicate enabled", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"enabled":false}`},
		{"duplicate enabled same value", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":false,"enabled":false}`},
		{"duplicate escaped enabled", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"en\u0061bled":false}`},
		{"duplicate name", "/api/v1/alert-channels/telegram", `{"name":"ops","name":"soc","min_severity":"high","enabled":true}`},
		{"duplicate severity", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","min_severity":"critical","enabled":true}`},
		{"duplicate escaped severity", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","min_sever\u0069ty":"critical","enabled":true}`},
		{"unknown field", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true,"token":"secret"}`},
		{"trailing document", "/api/v1/alert-channels/telegram", `{"name":"ops","min_severity":"high","enabled":true} {}`},
		{"malformed json", "/api/v1/alert-channels/telegram", `{`},
		{"empty body", "/api/v1/alert-channels/telegram", ``},
		{"whitespace body", "/api/v1/alert-channels/telegram", " \r\n\t"},
		{"top level null", "/api/v1/alert-channels/telegram", `null`},
		{"top level array", "/api/v1/alert-channels/telegram", `[]`},
		{"top level scalar", "/api/v1/alert-channels/telegram", `true`},
		{"invalid utf8", "/api/v1/alert-channels/telegram", "{\"name\":\"ops" + string([]byte{0xff}) + "\",\"min_severity\":\"high\",\"enabled\":true}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeAlertPolicyStore{}
			rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPut, tt.target, tt.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
			}
			if store.writeOrg != "" || store.upsertCalls != 0 {
				t.Fatal("store called for invalid request")
			}
			if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "urgent") {
				t.Fatalf("response leaked rejected input: %s", rec.Body.String())
			}
		})
	}
}

func TestAlertChannelsBodyBudgetAndRecovery(t *testing.T) {
	base := `{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`
	exact := base[:len(base)-1] + strings.Repeat(" ", maxAlertPolicyBodyBytes-len(base)) + `}`
	if len(exact) != maxAlertPolicyBodyBytes {
		t.Fatalf("exact body bytes = %d", len(exact))
	}

	store := &fakeAlertPolicyStore{upserted: validAPIAlertPolicy(storage.AlertChannelTelegram, "ops")}
	mux := newAlertPolicyMux(store)
	rec := alertPolicyRequest(t, mux, http.MethodPut, "/api/v1/alert-channels/telegram", exact)
	if rec.Code != http.StatusOK || store.upsertCalls != 1 {
		t.Fatalf("exact body status=%d calls=%d body=%s", rec.Code, store.upsertCalls, rec.Body.String())
	}

	rec = alertPolicyRequest(t, mux, http.MethodPut, "/api/v1/alert-channels/telegram", exact+" ")
	if rec.Code != http.StatusBadRequest || store.upsertCalls != 1 {
		t.Fatalf("overflow status=%d calls=%d body=%s", rec.Code, store.upsertCalls, rec.Body.String())
	}

	rec = alertPolicyRequest(t, mux, http.MethodPut, "/api/v1/alert-channels/telegram", base)
	if rec.Code != http.StatusOK || store.upsertCalls != 2 {
		t.Fatalf("healthy follow-up status=%d calls=%d body=%s", rec.Code, store.upsertCalls, rec.Body.String())
	}
}

func TestAlertChannelsDoesNotAddPostRoute(t *testing.T) {
	store := &fakeAlertPolicyStore{}
	rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPost, "/api/v1/alert-channels/telegram",
		`{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`)
	if rec.Code != http.StatusMethodNotAllowed || store.upsertCalls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.upsertCalls, rec.Body.String())
	}
}

func TestAlertChannelsStoreErrorsAreRedacted(t *testing.T) {
	store := &fakeAlertPolicyStore{listErr: errors.New("password=database-secret")}
	rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodGet, "/api/v1/alert-channels", "")
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database-secret") {
		t.Fatalf("list response = %d %s", rec.Code, rec.Body.String())
	}

	store = &fakeAlertPolicyStore{upsertErr: errors.New("password=database-secret")}
	rec = alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPut, "/api/v1/alert-channels/telegram",
		`{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database-secret") {
		t.Fatalf("write response = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAlertChannelsVersionAndActorConflictsAreStable(t *testing.T) {
	body := `{"name":"ops","min_severity":"high","enabled":true,"expected_version":3}`
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "stale version", err: storage.ErrAlertChannelPolicyVersionConflict, want: http.StatusConflict},
		{name: "actor revoked", err: storage.ErrAlertChannelPolicyActorUnauthorized, want: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &fakeAlertPolicyStore{upsertErr: test.err}
			rec := alertPolicyRequest(t, newAlertPolicyMux(store), http.MethodPut,
				"/api/v1/alert-channels/telegram", body)
			if rec.Code != test.want || store.upsertCalls != 1 || strings.Contains(rec.Body.String(), "3") {
				t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.upsertCalls, rec.Body.String())
			}
		})
	}
}

func TestNewAlertChannelsHandlerNilLogger(t *testing.T) {
	h := NewAlertChannelsHandler(&fakeAlertPolicyStore{}, nil)
	if h.log == nil {
		t.Fatal("expected default logger")
	}
}

func TestAlertChannelsRejectInvalidStoreSuccessAtomically(t *testing.T) {
	const sentinel = "alert-policy-success-sentinel"
	tests := []struct {
		name   string
		method string
		target string
		body   string
		store  *fakeAlertPolicyStore
	}{
		{
			name: "bad list second row", method: http.MethodGet, target: "/api/v1/alert-channels",
			store: func() *fakeAlertPolicyStore {
				good := validAPIAlertPolicy(storage.AlertChannelTelegram, "值班群")
				bad := validAPIAlertPolicy(storage.AlertChannelWebhook, sentinel+"\n")
				return &fakeAlertPolicyStore{items: []storage.AlertChannelPolicy{good, bad}}
			}(),
		},
		{
			name: "mismatched upsert", method: http.MethodPut, target: "/api/v1/alert-channels/telegram",
			body:  `{"name":"ops","min_severity":"high","enabled":true,"expected_version":0}`,
			store: &fakeAlertPolicyStore{upserted: validAPIAlertPolicy(storage.AlertChannelWebhook, sentinel)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := alertPolicyRequest(t, newAlertPolicyMux(tt.store), tt.method, tt.target, tt.body)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), sentinel) || strings.Contains(rec.Body.String(), `"items"`) {
				t.Fatalf("partial/leaked response: %s", rec.Body.String())
			}
		})
	}
}

func TestAlertChannelsNilListIsJSONArray(t *testing.T) {
	rec := alertPolicyRequest(t, newAlertPolicyMux(&fakeAlertPolicyStore{}), http.MethodGet, "/api/v1/alert-channels", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAlertPolicyJSONBufferExactAndOverflow(t *testing.T) {
	var exact alertPolicyJSONBuffer
	if n, err := exact.Write(bytes.Repeat([]byte{'a'}, maxAlertPolicyJSONBytes)); err != nil || n != maxAlertPolicyJSONBytes {
		t.Fatalf("exact n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'b'}); !errors.Is(err, errAlertPolicyResponseTooLarge) || n != 0 {
		t.Fatalf("overflow n=%d err=%v", n, err)
	}
}
