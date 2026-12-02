package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	hostResponseTestRequest = "95000000-0000-4000-8000-000000000001"
	hostResponseTestServer  = "95000000-0000-4000-8000-000000000002"
	hostResponseTestAgent   = "95000000-0000-4000-8000-000000000003"
	hostResponseTestHost    = "edge-01.example.internal"
)

type fakeHostResponseStore struct {
	candidate storage.HostResponseCandidate
	view      storage.HostResponseView
	prepare   storage.HostResponsePrepare
	restore   storage.HostRestorePrepare
	approval  storage.HostResponseApproval
	err       error
	calls     int
}

func (f *fakeHostResponseStore) GetHostResponseCandidate(_ context.Context, _ string, _ int64) (storage.HostResponseCandidate, error) {
	f.calls++
	return f.candidate, f.err
}

func (f *fakeHostResponseStore) PrepareHostResponse(_ context.Context, in storage.HostResponsePrepare) (storage.HostResponseJob, error) {
	f.calls++
	f.prepare = in
	return storage.HostResponseJob{}, f.err
}

func (f *fakeHostResponseStore) PrepareHostRestore(_ context.Context, in storage.HostRestorePrepare) (storage.HostResponseJob, error) {
	f.calls++
	f.restore = in
	return storage.HostResponseJob{}, f.err
}

func (f *fakeHostResponseStore) ApproveHostResponse(_ context.Context, in storage.HostResponseApproval) (storage.HostResponseJob, error) {
	f.calls++
	f.approval = in
	return storage.HostResponseJob{}, f.err
}

func (f *fakeHostResponseStore) GetHostResponse(_ context.Context, _ string, _ string) (storage.HostResponseView, error) {
	f.calls++
	return f.view, f.err
}

func (f *fakeHostResponseStore) ClaimHostResponse(context.Context, string) (*storage.HostResponseJob, error) {
	return nil, nil
}

func (f *fakeHostResponseStore) AckHostResponse(context.Context, string, storage.HostResponseAck) error {
	return nil
}

func validHostResponseAPIStore() *fakeHostResponseStore {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return &fakeHostResponseStore{
		candidate: storage.HostResponseCandidate{SourceEventID: 95, ServerID: hostResponseTestServer,
			AgentID: hostResponseTestAgent, Hostname: hostResponseTestHost,
			ObservedAt: now.Add(-time.Minute), TargetKind: "process", Action: storage.HostResponseTerminateProcess},
		view: storage.HostResponseView{ID: hostResponseTestRequest, SourceEventID: 95,
			ServerID: hostResponseTestServer, AgentID: hostResponseTestAgent, Hostname: hostResponseTestHost,
			Action: storage.HostResponseTerminateProcess, Status: storage.HostResponsePrepared,
			CreatedAt: now, ApprovalExpiresAt: now.Add(5 * time.Minute)},
	}
}

func hostResponseAPIHandler(t *testing.T, store *fakeHostResponseStore, role string) http.Handler {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("h"), 32), time.Hour, "host-response-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHostResponsesHandler(store, nil).Register(mux)
	guarded := auth.Middleware(issuer)(auth.RequireFullSession(auth.RequireRole("admin")(mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}

func TestHostResponseCandidateUsesTenantProjectionOnly(t *testing.T) {
	store := validHostResponseAPIStore()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/events/95/host-response-candidate", nil)
	rec := httptest.NewRecorder()
	hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.calls != 1 ||
		!strings.Contains(rec.Body.String(), `"hostname":"`+hostResponseTestHost+`"`) ||
		strings.Contains(rec.Body.String(), "relative_path") || strings.Contains(rec.Body.String(), `"pid"`) ||
		strings.Contains(rec.Body.String(), "sha256") {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
	}
}

func TestHostResponsePrepareAndApproveUseClaimsAndExactHostname(t *testing.T) {
	store := validHostResponseAPIStore()
	handler := hostResponseAPIHandler(t, store, "owner")
	prepare := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses", strings.NewReader(
		`{"request_id":"`+hostResponseTestRequest+`","event_id":95,"action":"terminate_process","escalate":false,"approval_ttl_seconds":300}`))
	prepare.Header.Set("Content-Type", "application/json")
	prepareRec := httptest.NewRecorder()
	handler.ServeHTTP(prepareRec, prepare)
	if prepareRec.Code != http.StatusCreated || store.prepare.OrgID != accountTestOrgID ||
		store.prepare.ActorUserID != accountTestUserID || store.prepare.RequestID != hostResponseTestRequest ||
		store.prepare.SourceEventID != 95 || store.calls != 2 {
		t.Fatalf("prepare status=%d calls=%d input=%#v body=%q", prepareRec.Code, store.calls, store.prepare, prepareRec.Body.String())
	}

	approve := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses/"+hostResponseTestRequest+"/approve",
		strings.NewReader(`{"confirm_hostname":"`+hostResponseTestHost+`"}`))
	approve.Header.Set("Content-Type", "application/json")
	approveRec := httptest.NewRecorder()
	handler.ServeHTTP(approveRec, approve)
	if approveRec.Code != http.StatusOK || store.approval.OrgID != accountTestOrgID ||
		store.approval.ActorUserID != accountTestUserID || store.approval.ConfirmHostname != hostResponseTestHost ||
		store.calls != 4 {
		t.Fatalf("approve status=%d calls=%d input=%#v body=%q", approveRec.Code, store.calls, store.approval, approveRec.Body.String())
	}
}

func TestHostRestorePrepareUsesSucceededLedgerReferenceOnly(t *testing.T) {
	store := validHostResponseAPIStore()
	store.view.Action = storage.HostResponseRestoreFile
	store.view.SourceRequestID = "95000000-0000-4000-8000-000000000009"
	handler := hostResponseAPIHandler(t, store, "admin")
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/host-responses/"+store.view.SourceRequestID+"/restore",
		strings.NewReader(`{"request_id":"`+hostResponseTestRequest+`","approval_ttl_seconds":300}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || store.restore.RequestID != hostResponseTestRequest ||
		store.restore.QuarantineRequestID != store.view.SourceRequestID ||
		store.restore.ActorUserID != accountTestUserID || store.calls != 2 ||
		strings.Contains(rec.Body.String(), "relative_path") || strings.Contains(rec.Body.String(), "sha256") {
		t.Fatalf("status=%d calls=%d input=%#v body=%q", rec.Code, store.calls, store.restore, rec.Body.String())
	}
}

func TestHostResponseRejectsAmbiguousBodyAndViewerBeforeStore(t *testing.T) {
	for _, body := range []string{
		`{"request_id":"` + hostResponseTestRequest + `","request_id":"` + hostResponseTestRequest + `","event_id":95,"action":"terminate_process","approval_ttl_seconds":300}`,
		`{"request_id":"` + hostResponseTestRequest + `","event_id":95,"action":"terminate_process","approval_ttl_seconds":300,"path":"/tmp/secret"}`,
	} {
		store := validHostResponseAPIStore()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
		}
	}
	store := validHostResponseAPIStore()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec := httptest.NewRecorder()
	hostResponseAPIHandler(t, store, "viewer").ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || store.calls != 0 {
		t.Fatalf("viewer status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
	}
}

func TestHostResponseStatusExecutionUnknownHasNoSensitiveIdentity(t *testing.T) {
	store := validHostResponseAPIStore()
	now := time.Now().UTC().Truncate(time.Microsecond)
	store.view.Status = storage.HostResponseExecutionUnknown
	store.view.ApprovedAt, store.view.DeliveredAt, store.view.ExecutingAt, store.view.CompletedAt = &now, &now, &now, &now
	req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec := httptest.NewRecorder()
	hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"execution_unknown"`) ||
		strings.Contains(rec.Body.String(), "relative_path") || strings.Contains(rec.Body.String(), `"pid"`) {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHostResponseConflictsAreFixed(t *testing.T) {
	store := validHostResponseAPIStore()
	store.err = storage.ErrHostResponseConflict
	req := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses/"+hostResponseTestRequest+"/approve",
		strings.NewReader(`{"confirm_hostname":"`+hostResponseTestHost+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "hostname") {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}

	store = validHostResponseAPIStore()
	store.err = errors.New("postgres://secret@db/body")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec = httptest.NewRecorder()
	hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}
