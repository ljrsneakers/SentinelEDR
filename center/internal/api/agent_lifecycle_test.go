package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const agentLifecycleTestID = "30000000-0000-4000-8000-000000000001"

type fakeAgentLifecycleStore struct {
	input  storage.RevokeAgentInput
	result storage.AgentRevocation
	err    error
	calls  int
}

func (f *fakeAgentLifecycleStore) RevokeAgent(_ context.Context, in storage.RevokeAgentInput) (storage.AgentRevocation, error) {
	f.calls++
	f.input = in
	return f.result, f.err
}

func agentLifecycleHandler(t *testing.T, store *fakeAgentLifecycleStore, role string) http.Handler {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("l"), 32), time.Hour, "agent-lifecycle-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewAgentLifecycleHandler(store, nil).Register(mux)
	guarded := auth.Middleware(issuer)(auth.RequireRole("owner")(mux))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}

func TestAgentLifecycleRevokeUsesClaimsAndVersion(t *testing.T) {
	revokedAt := time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC)
	store := &fakeAgentLifecycleStore{result: storage.AgentRevocation{
		ID: agentLifecycleTestID, ServerID: "40000000-0000-4000-8000-000000000001",
		Status: "revoked", LifecycleVersion: 2, RevokedAt: revokedAt,
	}}
	handler := agentLifecycleHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentLifecycleTestID+"/revoke",
		strings.NewReader(`{"expected_lifecycle_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.calls != 1 || store.input.OrgID != accountTestOrgID ||
		store.input.ActorUserID != accountTestUserID || store.input.AgentID != agentLifecycleTestID ||
		store.input.ExpectedLifecycleVersion != 1 || strings.Contains(rec.Body.String(), "cert") {
		t.Fatalf("status=%d calls=%d input=%#v body=%q", rec.Code, store.calls, store.input, rec.Body.String())
	}
}

func TestAgentLifecycleRevokeRequiresOwnerBeforeStore(t *testing.T) {
	store := &fakeAgentLifecycleStore{}
	handler := agentLifecycleHandler(t, store, "admin")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentLifecycleTestID+"/revoke",
		strings.NewReader(`{"expected_lifecycle_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || store.calls != 0 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
	}
}

func TestAgentLifecycleRevokeRejectsAmbiguousBody(t *testing.T) {
	store := &fakeAgentLifecycleStore{}
	handler := agentLifecycleHandler(t, store, "owner")
	for _, body := range []string{
		`{"expected_lifecycle_version":1,"expected_lifecycle_version":2}`,
		`{"expected_lifecycle_version":1,"extra":true}`,
		`{"expected_lifecycle_version":0}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentLifecycleTestID+"/revoke", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body=%q status=%d response=%q", body, rec.Code, rec.Body.String())
		}
	}
	if store.calls != 0 {
		t.Fatalf("store calls=%d, want 0", store.calls)
	}
}

func TestAgentLifecycleRevokeMapsConflictAndNotFound(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want int
	}{
		{storage.ErrAgentLifecycleVersionConflict, http.StatusConflict},
		{storage.ErrNotFound, http.StatusNotFound},
		{storage.ErrAgentLifecycleActorUnauthorized, http.StatusUnauthorized},
	} {
		store := &fakeAgentLifecycleStore{err: tt.err}
		handler := agentLifecycleHandler(t, store, "owner")
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentLifecycleTestID+"/revoke",
			strings.NewReader(`{"expected_lifecycle_version":1}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Fatalf("err=%v status=%d body=%q", tt.err, rec.Code, rec.Body.String())
		}
	}
}
