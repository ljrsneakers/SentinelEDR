package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/rules"
	"github.com/sentineledr/center/internal/storage"
)

type fakeSecurityRuleStore struct {
	items           []rules.Rule
	created         rules.Rule
	updated         rules.Rule
	listErr         error
	createErr       error
	updateErr       error
	panicValue      any
	listCalls       int
	createCalls     int
	updateCalls     int
	listOrg         string
	listQuery       storage.SecurityRuleQuery
	writeOrg        string
	actorUserID     string
	updatedID       string
	expectedVersion int
	input           rules.Input
}

type securityRuleBodyReadSpy struct {
	reads int
}

func (s *securityRuleBodyReadSpy) Read([]byte) (int, error) {
	s.reads++
	return 0, context.Canceled
}

func (f *fakeSecurityRuleStore) ListSecurityRules(_ context.Context, query storage.SecurityRuleQuery) ([]rules.Rule, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.listOrg, f.listQuery = query.OrgID, query
	return f.items, f.listErr
}
func (f *fakeSecurityRuleStore) ListEnabledSecurityRules(context.Context, string) ([]rules.Rule, error) {
	return nil, nil
}
func (f *fakeSecurityRuleStore) CreateSecurityRule(_ context.Context, orgID, actorUserID string, in rules.Input) (rules.Rule, error) {
	f.createCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.writeOrg, f.actorUserID, f.input = orgID, actorUserID, in
	return f.created, f.createErr
}
func (f *fakeSecurityRuleStore) UpdateSecurityRule(_ context.Context, orgID, actorUserID, id string, version int, in rules.Input) (rules.Rule, error) {
	f.updateCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.writeOrg, f.actorUserID, f.updatedID, f.expectedVersion, f.input = orgID, actorUserID, id, version, in
	return f.updated, f.updateErr
}

func securityRuleJSON(version string) string {
	return `{"name":"  SSH escalation  ","category":"SSH","conditions":{"min_source_score":60,"source_severities":["HIGH"],"required_entity_keys":["IP"],"data_equals":{"attack_type":"ssh_bruteforce"}},"score":85,"severity":"HIGH","enabled":true` + version + `}`
}

func securityRuleRequest(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestSecurityRulesRequireUniqueJSONContentTypeBeforeBody(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	tests := []struct {
		name   string
		values []string
		valid  bool
	}{
		{name: "missing"},
		{name: "empty", values: []string{""}},
		{name: "text plain", values: []string{"text/plain; secret=rule-media-sentinel"}},
		{name: "form", values: []string{"application/x-www-form-urlencoded"}},
		{name: "vendor json", values: []string{"application/problem+json"}},
		{name: "wrong charset", values: []string{"application/json; charset=iso-8859-1"}},
		{name: "unknown parameter", values: []string{"application/json; profile=test"}},
		{name: "comma combined", values: []string{"application/json, text/plain"}},
		{name: "duplicate same", values: []string{"application/json", "application/json"}},
		{name: "duplicate mixed", values: []string{"text/plain", "application/json"}},
		{name: "json", values: []string{"application/json"}, valid: true},
		{name: "case insensitive", values: []string{"Application/JSON"}, valid: true},
		{name: "utf8 charset", values: []string{"application/json; charset=UTF-8"}, valid: true},
		{name: "quoted utf8 charset", values: []string{`application/json; charset="utf-8"`}, valid: true},
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					created := validSecurityRuleResult()
					updated := validSecurityRuleResult()
					updated.Version = 2
					store := &fakeSecurityRuleStore{created: created, updated: updated}
					mux := http.NewServeMux()
					NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)

					path := "/api/v1/rules"
					body := securityRuleJSON("")
					wantStatus := http.StatusCreated
					if method == http.MethodPut {
						path += "/" + ruleID
						body = securityRuleJSON(`,"version":1`)
						wantStatus = http.StatusOK
					}
					spy := &securityRuleBodyReadSpy{}
					req := httptest.NewRequest(method, path, spy)
					if tt.valid {
						req = httptest.NewRequest(method, path, strings.NewReader(body))
					} else {
						wantStatus = http.StatusUnsupportedMediaType
					}
					for _, value := range tt.values {
						req.Header.Add("Content-Type", value)
					}
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, req)

					if rec.Code != wantStatus {
						t.Fatalf("status=%d want=%d body=%s", rec.Code, wantStatus, rec.Body.String())
					}
					wantCreate, wantUpdate := 0, 0
					if tt.valid && method == http.MethodPost {
						wantCreate = 1
					}
					if tt.valid && method == http.MethodPut {
						wantUpdate = 1
					}
					if store.createCalls != wantCreate || store.updateCalls != wantUpdate {
						t.Fatalf("store create/update=%d/%d want=%d/%d", store.createCalls, store.updateCalls, wantCreate, wantUpdate)
					}
					if !tt.valid {
						if spy.reads != 0 {
							t.Fatalf("body reads=%d want=0", spy.reads)
						}
						if rec.Body.String() != "{\"error\":\"content type must be application/json\"}\n" ||
							strings.Contains(rec.Body.String(), "rule-media-sentinel") {
							t.Fatalf("unexpected 415 body %q", rec.Body.String())
						}
					}
				})
			}
		})
	}
}

func TestSecurityRulesInvalidIDPrecedesContentType(t *testing.T) {
	store := &fakeSecurityRuleStore{}
	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	spy := &securityRuleBodyReadSpy{}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/rules/not-a-uuid", spy)
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || spy.reads != 0 || store.updateCalls != 0 {
		t.Fatalf("status=%d reads=%d calls=%d body=%s", rec.Code, spy.reads, store.updateCalls, rec.Body.String())
	}
}

func TestSecurityRulesRecoverAfterRejectedContentType(t *testing.T) {
	store := &fakeSecurityRuleStore{created: validSecurityRuleResult()}
	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	rejected := httptest.NewRequest(http.MethodPost, "/api/v1/rules", strings.NewReader("rule-media-sentinel"))
	rejected.Header.Set("Content-Type", "text/plain")
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusUnsupportedMediaType || store.createCalls != 0 {
		t.Fatalf("rejected status/calls=%d/%d", rejectedRec.Code, store.createCalls)
	}

	healthy := httptest.NewRecorder()
	mux.ServeHTTP(healthy, securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON(""))))
	if healthy.Code != http.StatusCreated || store.createCalls != 1 {
		t.Fatalf("healthy status/calls=%d/%d body=%s", healthy.Code, store.createCalls, healthy.Body.String())
	}
}

func validSecurityRuleResult() rules.Rule {
	now := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	return rules.Rule{
		ID: "11111111-1111-1111-1111-111111111111", Name: "SSH escalation",
		Category: "ssh", Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60},
		Score: 85, Severity: "high", Enabled: true, Version: 1, CreatedAt: now, UpdatedAt: now,
	}
}

func TestSecurityRulesCreateNormalizesAndScopes(t *testing.T) {
	store := &fakeSecurityRuleStore{created: validSecurityRuleResult()}
	handler := NewSecurityRulesHandler(store, discardLogger())
	inner := http.NewServeMux()
	handler.RegisterWrite(inner)
	issuer := newTestIssuer(t)
	guarded := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleAdmin), 1)
	if err != nil {
		t.Fatal(err)
	}
	req := securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON("")))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.writeOrg != tenantOrgA || store.actorUserID != loginTestUserID || store.input.Name != "SSH escalation" || store.input.Category != "ssh" || store.input.Severity != "high" {
		t.Fatalf("scope/input = %q %#v", store.writeOrg, store.input)
	}
	if store.input.Conditions.Schema != rules.SchemaEventV1 || store.input.Conditions.RequiredEntityKeys[0] != "ip" {
		t.Fatalf("conditions = %#v", store.input.Conditions)
	}
}

func TestSecurityRulesListPaginatesValidatesAndNormalizesEmpty(t *testing.T) {
	store := &fakeSecurityRuleStore{items: []rules.Rule{validSecurityRuleResult()}}
	handler := NewSecurityRulesHandler(store, discardLogger())
	mux := http.NewServeMux()
	handler.RegisterRead(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/rules?limit=999&offset=-5", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response securityRuleListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if store.listQuery.Limit != 999 || store.listQuery.Offset != 0 ||
		response.Limit != storage.MaxSecurityRuleLimit || response.Offset != 0 || response.Count != 1 {
		t.Fatalf("query=%#v response=%#v", store.listQuery, response)
	}

	store.items = nil
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil))
	if !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("nil list body=%s", rec.Body.String())
	}
}

func TestSecurityRulesRejectsMalformedStoreSuccessWithoutPartial2xx(t *testing.T) {
	bad := validSecurityRuleResult()
	bad.Conditions.SourceSeverities = []string{"low", "high"}
	store := &fakeSecurityRuleStore{items: []rules.Rule{validSecurityRuleResult(), bad}}
	handler := NewSecurityRulesHandler(store, discardLogger())
	mux := http.NewServeMux()
	handler.RegisterRead(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), bad.Name) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	store = &fakeSecurityRuleStore{created: rules.Rule{ID: "not-a-uuid", Name: "secret-sentinel"}}
	handler = NewSecurityRulesHandler(store, discardLogger())
	mux = http.NewServeMux()
	handler.RegisterWrite(mux)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON(""))))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret-sentinel") {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSecurityRulesRejectsDuplicateOrUnorderedStorePageAtomically(t *testing.T) {
	first := validSecurityRuleResult()
	second := validSecurityRuleResult()
	second.ID = "22222222-2222-4222-8222-222222222222"
	for _, test := range []struct {
		name  string
		items []rules.Rule
	}{
		{name: "duplicate", items: []rules.Rule{first, first}},
		{name: "unordered", items: []rules.Rule{second, first}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &fakeSecurityRuleStore{items: test.items}
			mux := http.NewServeMux()
			NewSecurityRulesHandler(store, discardLogger()).RegisterRead(mux)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil))
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), first.Name) ||
				strings.Contains(rec.Body.String(), `"items"`) {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSecurityRulesUpdateRequiresVersionAndMapsConflict(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	store := &fakeSecurityRuleStore{updateErr: storage.ErrSecurityRuleVersionConflict}
	handler := NewSecurityRulesHandler(store, discardLogger())
	mux := http.NewServeMux()
	handler.RegisterWrite(mux)

	req := securityRuleRequest(http.MethodPut, "/api/v1/rules/"+ruleID, strings.NewReader(securityRuleJSON("")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.writeOrg != "" {
		t.Fatalf("missing version status=%d store=%q", rec.Code, store.writeOrg)
	}

	req = securityRuleRequest(http.MethodPut, "/api/v1/rules/"+ruleID, strings.NewReader(securityRuleJSON(`,"version":3`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || store.expectedVersion != 3 || store.updatedID != ruleID {
		t.Fatalf("conflict status=%d version=%d id=%q", rec.Code, store.expectedVersion, store.updatedID)
	}
}

func TestSecurityRulesMapsEnabledCapacityWithoutLeakingCount(t *testing.T) {
	store := &fakeSecurityRuleStore{createErr: storage.ErrSecurityRuleEnabledCapacity}
	handler := NewSecurityRulesHandler(store, discardLogger())
	mux := http.NewServeMux()
	handler.RegisterWrite(mux)
	req := securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON("")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "enabled rule capacity reached") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSecurityRulesMapsInactiveActorToFixedUnauthorized(t *testing.T) {
	store := &fakeSecurityRuleStore{createErr: storage.ErrSecurityRuleActorUnauthorized}
	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON(""))))
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != "{\"error\":\"unauthorized\"}\n" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSecurityRulesRejectsUnknownFieldsAndViewerWrite(t *testing.T) {
	store := &fakeSecurityRuleStore{}
	handler := NewSecurityRulesHandler(store, discardLogger())
	inner := http.NewServeMux()
	handler.RegisterWrite(inner)

	req := securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(`{"name":"x","category":"ssh","conditions":{"min_source_score":0},"score":50,"severity":"high","enabled":true,"action":"allow"}`))
	rec := httptest.NewRecorder()
	inner.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.writeOrg != "" {
		t.Fatalf("unknown field status=%d", rec.Code)
	}

	req = securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(`{"name":"x","category":"ssh","conditions":{},"severity":"high","enabled":false}`))
	rec = httptest.NewRecorder()
	inner.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.writeOrg != "" {
		t.Fatalf("missing required numeric fields status=%d", rec.Code)
	}

	issuer := newTestIssuer(t)
	guarded := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatal(err)
	}
	req = securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(securityRuleJSON("")))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || store.writeOrg != "" {
		t.Fatalf("viewer status=%d store=%q", rec.Code, store.writeOrg)
	}
}

func TestSecurityRulesRejectsDuplicateKeysAtEveryObjectDepth(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	tests := []struct {
		name string
		body string
	}{
		{
			name: "top level escaped collision",
			body: `{"name":"x","category":"ssh","conditions":{"min_source_score":60},"score":50,"severity":"high","enabled":true,"en\u0061bled":false}`,
		},
		{
			name: "nested conditions",
			body: `{"name":"x","category":"ssh","conditions":{"min_source_score":60,"min\u005fsource_score":61},"score":50,"severity":"high","enabled":true}`,
		},
		{
			name: "nested data equals",
			body: `{"name":"x","category":"ssh","conditions":{"min_source_score":60,"data_equals":{"attack_type":"ssh","attack\u005ftype":"web"}},"score":50,"severity":"high","enabled":true}`,
		},
		{
			name: "same update version",
			body: `{"name":"x","category":"ssh","conditions":{"min_source_score":60},"score":50,"severity":"high","enabled":true,"version":1,"version":1}`,
		},
	}

	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					store := &fakeSecurityRuleStore{}
					mux := http.NewServeMux()
					NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
					path := "/api/v1/rules"
					if method == http.MethodPut {
						path += "/" + ruleID
					}
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, securityRuleRequest(method, path, strings.NewReader(tt.body)))
					if rec.Code != http.StatusBadRequest || store.createCalls != 0 || store.updateCalls != 0 {
						t.Fatalf("status=%d create=%d update=%d body=%s", rec.Code, store.createCalls, store.updateCalls, rec.Body.String())
					}
					if got := rec.Body.String(); got != "{\"error\":\"invalid request body\"}\n" || strings.Contains(got, "attack_type") {
						t.Fatalf("response=%q", got)
					}
				})
			}
		})
	}
}

func TestSecurityRulesPreservesOptionalNullCompatibility(t *testing.T) {
	store := &fakeSecurityRuleStore{created: validSecurityRuleResult()}
	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	body := `{"name":"x","category":"ssh","conditions":{"min_source_score":60,"source_severities":null,"required_entity_keys":null,"data_equals":null},"score":50,"severity":"high","enabled":true}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, securityRuleRequest(http.MethodPost, "/api/v1/rules", strings.NewReader(body)))
	if rec.Code != http.StatusCreated || store.createCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.createCalls, rec.Body.String())
	}
}

func TestSecurityRuleUniqueKeyScannerIsRecursiveAndDocumentBounded(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{name: "same key in separate objects", raw: `{"left":{"key":1},"right":{"key":2}}`, want: true},
		{name: "duplicate inside array object", raw: `{"items":[{"key":1,"k\u0065y":2}]}`, want: false},
		{name: "nested arrays", raw: `{"items":[[[{"key":1}]]]}`, want: true},
		{name: "top level array", raw: `[{"key":1}]`, want: false},
		{name: "trailing document", raw: `{"key":1}{"other":2}`, want: false},
		{name: "dangling key", raw: `{"key":}`, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasUniqueJSONObjectKeys([]byte(tt.raw)); got != tt.want {
				t.Fatalf("hasUniqueJSONObjectKeys()=%v want=%v", got, tt.want)
			}
		})
	}
}

func TestSecurityRulesRequestEnvelopeBudgetAndUTF8(t *testing.T) {
	base := securityRuleJSON("")
	exact := base[:len(base)-1] + strings.Repeat(" ", maxSecurityRuleBodyBytes-len(base)) + "}"
	invalidUTF8 := append([]byte(nil), []byte(base)...)
	invalidUTF8[len(invalidUTF8)-2] = 0xff

	tests := []struct {
		name string
		body []byte
		want int
	}{
		{name: "exact budget", body: []byte(exact), want: http.StatusCreated},
		{name: "budget plus one", body: append([]byte(exact), ' '), want: http.StatusBadRequest},
		{name: "invalid utf8", body: invalidUTF8, want: http.StatusBadRequest},
		{name: "empty", body: nil, want: http.StatusBadRequest},
		{name: "null", body: []byte("null"), want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeSecurityRuleStore{created: validSecurityRuleResult()}
			mux := http.NewServeMux()
			NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, securityRuleRequest(http.MethodPost, "/api/v1/rules", bytes.NewReader(tt.body)))
			if rec.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tt.want, rec.Body.String())
			}
			wantCalls := 0
			if tt.want == http.StatusCreated {
				wantCalls = 1
			}
			if store.createCalls != wantCalls {
				t.Fatalf("create calls=%d want=%d", store.createCalls, wantCalls)
			}
		})
	}
}
