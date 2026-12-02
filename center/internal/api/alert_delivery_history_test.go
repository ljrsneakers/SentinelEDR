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

type fakeAlertDeliveryStore struct {
	*fakeAlertPolicyStore
	items      []storage.AlertDeliveryHistoryItem
	err        error
	panicValue any
	query      storage.AlertDeliveryHistoryQuery
	retry      storage.AlertDeliveryRetry
	retryErr   error
	retryInput storage.AlertDeliveryRetryInput
	retryOrg   string
	retryID    string
	retryCalls int
	getCalls   int
}

func (f *fakeAlertDeliveryStore) CreateAlertDeliveryRetry(_ context.Context,
	in storage.AlertDeliveryRetryInput,
) (storage.AlertDeliveryRetry, error) {
	f.retryCalls++
	f.retryInput = in
	return f.retry, f.retryErr
}

func (f *fakeAlertDeliveryStore) GetAlertDeliveryRetry(_ context.Context, orgID, requestID string) (
	storage.AlertDeliveryRetry, error,
) {
	f.getCalls++
	f.retryOrg, f.retryID = orgID, requestID
	return f.retry, f.retryErr
}

func (f *fakeAlertDeliveryStore) ListAlertDeliveryHistory(_ context.Context, query storage.AlertDeliveryHistoryQuery) ([]storage.AlertDeliveryHistoryItem, error) {
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.query = query
	return f.items, f.err
}

func TestAlertDeliveryHistoryListIsTenantScopedAndSecretFree(t *testing.T) {
	now := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	done := now.Add(time.Second)
	store := &fakeAlertDeliveryStore{fakeAlertPolicyStore: &fakeAlertPolicyStore{}, items: []storage.AlertDeliveryHistoryItem{{
		ID: "22222222-2222-4222-8222-222222222222", FindingID: "33333333-3333-4333-8333-333333333333",
		Kind: storage.AlertChannelTelegram, Status: storage.AlertDeliveryAccepted,
		AttemptedAt: now, CompletedAt: &done,
	}}}
	handler := NewAlertChannelsHandler(store, discardLogger())
	mux := http.NewServeMux()
	handler.RegisterRead(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/alert-deliveries?kind=telegram&status=accepted&limit=1", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.query.OrgID != storage.DefaultOrgID || store.query.Kind != storage.AlertChannelTelegram ||
		store.query.Status != storage.AlertDeliveryAccepted || store.query.Limit != 1 {
		t.Fatalf("query=%+v", store.query)
	}
	for _, forbidden := range []string{"token", "secret", "url", "body", "error", "provider"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), forbidden) {
			t.Fatalf("response contains forbidden field %q: %s", forbidden, rec.Body.String())
		}
	}
	var response alertDeliveryHistoryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Count != 1 || response.NextBeforeID == "" {
		t.Fatalf("response=%+v err=%v", response, err)
	}
	if response.Contract != fixedAlertDeliveryHistoryContract {
		t.Fatalf("contract=%+v", response.Contract)
	}
}

func TestAlertDeliveryHistoryRejectsInvalidQueryBeforeStore(t *testing.T) {
	for _, target := range []string{
		"/api/v1/alert-deliveries?kind=sms",
		"/api/v1/alert-deliveries?status=failed",
		"/api/v1/alert-deliveries?before_id=11111111-1111-4111-8111-111111111111",
		"/api/v1/alert-deliveries?limit=bad",
		"/api/v1/alert-deliveries?limit=0",
		"/api/v1/alert-deliveries?kind=telegram&kind=webhook",
	} {
		store := &fakeAlertDeliveryStore{fakeAlertPolicyStore: &fakeAlertPolicyStore{}}
		handler := NewAlertChannelsHandler(store, discardLogger())
		mux := http.NewServeMux()
		handler.RegisterRead(mux)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest || store.query.OrgID != "" {
			t.Fatalf("target=%s status=%d query=%+v body=%s", target, rec.Code, store.query, rec.Body.String())
		}
	}
}

func TestAlertDeliveryHistoryRejectsBadStoreSuccessAndErrors(t *testing.T) {
	bad := storage.AlertDeliveryHistoryItem{
		ID: "22222222-2222-4222-8222-222222222222", FindingID: "33333333-3333-4333-8333-333333333333",
		Kind: storage.AlertChannelTelegram, Status: storage.AlertDeliveryAccepted, AttemptedAt: time.Now().UTC(),
	}
	for _, store := range []*fakeAlertDeliveryStore{
		{fakeAlertPolicyStore: &fakeAlertPolicyStore{}, items: []storage.AlertDeliveryHistoryItem{bad}},
		{fakeAlertPolicyStore: &fakeAlertPolicyStore{}, err: errors.New("database-secret")},
		{fakeAlertPolicyStore: &fakeAlertPolicyStore{}, panicValue: "database-panic-secret"},
	} {
		handler := NewAlertChannelsHandler(store, discardLogger())
		mux := http.NewServeMux()
		handler.RegisterRead(mux)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/alert-deliveries", nil))
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "database-secret") ||
			strings.Contains(rec.Body.String(), "database-panic-secret") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestAlertDeliveryRetryRequiresExplicitRiskAndReturnsBodyFreeState(t *testing.T) {
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	requestID := "44444444-4444-4444-8444-444444444444"
	sourceID := "22222222-2222-4222-8222-222222222222"
	store := &fakeAlertDeliveryStore{fakeAlertPolicyStore: &fakeAlertPolicyStore{},
		retry: storage.AlertDeliveryRetry{RequestID: requestID, SourceAttemptID: sourceID,
			AttemptID: requestID, Kind: storage.AlertChannelTelegram,
			Status: storage.AlertOutboxQueued, RequestedAt: requested}}
	handler := NewAlertChannelsHandler(store, discardLogger())
	inner := http.NewServeMux()
	handler.RegisterRetry(inner)
	issuer := newTestIssuer(t)
	guarded := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleAdmin), 1)
	if err != nil {
		t.Fatal(err)
	}

	denied := httptest.NewRequest(http.MethodPost, "/api/v1/alert-deliveries/"+sourceID+"/retry",
		strings.NewReader(`{"request_id":"`+requestID+`","confirm_duplicate_risk":false}`))
	denied.Header.Set("Content-Type", "application/json")
	denied.Header.Set("Authorization", "Bearer "+token)
	deniedRec := httptest.NewRecorder()
	guarded.ServeHTTP(deniedRec, denied)
	if deniedRec.Code != http.StatusBadRequest || store.retryCalls != 0 {
		t.Fatalf("denied status=%d calls=%d", deniedRec.Code, store.retryCalls)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/alert-deliveries/"+sourceID+"/retry",
		strings.NewReader(`{"request_id":"`+requestID+`","confirm_duplicate_risk":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	guarded.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted || store.retryCalls != 1 ||
		store.retryInput.OrgID != tenantOrgA || store.retryInput.ActorUserID != loginTestUserID ||
		store.retryInput.SourceAttemptID != sourceID || store.retryInput.RequestID != requestID {
		t.Fatalf("status=%d calls=%d input=%+v body=%s", recorder.Code,
			store.retryCalls, store.retryInput, recorder.Body.String())
	}
	for _, forbidden := range [][]byte{[]byte("ciphertext"), []byte("nonce"), []byte("body"), []byte("secret")} {
		if bytes.Contains(bytes.ToLower(recorder.Body.Bytes()), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, recorder.Body.String())
		}
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/alert-delivery-retries/"+requestID, nil)
	get.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	guarded.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK || store.getCalls != 1 || store.retryOrg != tenantOrgA ||
		store.retryID != requestID {
		t.Fatalf("get status=%d calls=%d org=%q id=%q", getRec.Code,
			store.getCalls, store.retryOrg, store.retryID)
	}
}

func TestAlertDeliveryRetryViewerCannotCreate(t *testing.T) {
	store := &fakeAlertDeliveryStore{fakeAlertPolicyStore: &fakeAlertPolicyStore{}}
	handler := NewAlertChannelsHandler(store, discardLogger())
	inner := http.NewServeMux()
	handler.RegisterRetry(inner)
	issuer := newTestIssuer(t)
	guarded := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAdmin))(inner))
	token, _, _ := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/alert-deliveries/22222222-2222-4222-8222-222222222222/retry",
		strings.NewReader(`{"request_id":"44444444-4444-4444-8444-444444444444","confirm_duplicate_risk":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || store.retryCalls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.retryCalls)
	}
}
