package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeOwnSessionStore struct {
	*fakeAccountSecurityStore
	items               []storage.AccountSession
	revoked             string
	revokeOthersCurrent string
	namedID             string
	name                string
}

func (f *fakeOwnSessionStore) CreateLoginSession(context.Context, storage.LoginSessionInput) (storage.LoginSessionResult, error) {
	return storage.LoginSessionResult{}, nil
}
func (f *fakeOwnSessionStore) ListOwnSessions(context.Context, string, string, int) ([]storage.AccountSession, error) {
	return f.items, nil
}
func (f *fakeOwnSessionStore) RevokeOwnSession(_ context.Context, _, _, id string) error {
	f.revoked = id
	return nil
}
func (f *fakeOwnSessionStore) RevokeOtherOwnSessions(_ context.Context, _, _, currentID string) error {
	f.revokeOthersCurrent = currentID
	return nil
}
func (f *fakeOwnSessionStore) SetOwnSessionDisplayName(_ context.Context, _, _, id, name string) error {
	f.namedID, f.name = id, name
	return nil
}

func TestOwnSessionsMarksCurrentAndRevokesExactID(t *testing.T) {
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "session-api-test")
	if err != nil {
		t.Fatal(err)
	}
	current := "33333333-3333-4333-8333-333333333333"
	other := "44444444-4444-4444-8444-444444444444"
	token, _, err := issuer.IssueSession(accountTestUserID, accountTestOrgID, "viewer", 1, current)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 21, 4, 0, 0, 0, time.UTC)
	store := &fakeOwnSessionStore{fakeAccountSecurityStore: &fakeAccountSecurityStore{}, items: []storage.AccountSession{
		{ID: other, OrgID: accountTestOrgID, UserID: accountTestUserID, Generation: 2, SessionKind: storage.LoginSessionFull, AuthMethod: storage.LoginMethodPasswordRecovery, DisplayName: "值班终端", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: current, OrgID: accountTestOrgID, UserID: accountTestUserID, Generation: 1, SessionKind: storage.LoginSessionFull, AuthMethod: storage.AccountSessionAuthMethodUnknown, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
	}}
	mux := http.NewServeMux()
	NewAccountHandler(store, slog.New(slog.NewTextHandler(io.Discard, nil))).WithSessions(store).Register(mux)
	handler := auth.Middleware(issuer)(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response accountSessionsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Count != 2 ||
		response.Items[0].Current || response.Items[0].DisplayName != "值班终端" ||
		response.Items[0].AuthMethod != storage.LoginMethodPasswordRecovery ||
		response.Items[1].AuthMethod != storage.AccountSessionAuthMethodUnknown || !response.Items[1].Current {
		t.Fatalf("response=%#v error=%v", response, err)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/account/sessions/"+other, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || store.revoked != other {
		t.Fatalf("status=%d revoked=%q body=%q", rec.Code, store.revoked, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/account/sessions/revoke-others", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || store.revokeOthersCurrent != current {
		t.Fatalf("status=%d current=%q body=%q", rec.Code, store.revokeOthersCurrent, rec.Body.String())
	}
	store.revokeOthersCurrent = ""
	req = httptest.NewRequest(http.MethodPost, "/api/v1/account/sessions/revoke-others",
		bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.revokeOthersCurrent != "" {
		t.Fatalf("body status=%d current=%q response=%q", rec.Code, store.revokeOthersCurrent, rec.Body.String())
	}
}

func TestOwnSessionsRejectsInvalidAuthMethodBeforeSuccessResponse(t *testing.T) {
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "session-method-test")
	if err != nil {
		t.Fatal(err)
	}
	current := "33333333-3333-4333-8333-333333333333"
	token, _, err := issuer.IssueSession(accountTestUserID, accountTestOrgID, "viewer", 1, current)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 21, 4, 0, 0, 0, time.UTC)
	store := &fakeOwnSessionStore{fakeAccountSecurityStore: &fakeAccountSecurityStore{}, items: []storage.AccountSession{{
		ID: current, OrgID: accountTestOrgID, UserID: accountTestUserID, Generation: 1,
		SessionKind: storage.LoginSessionFull, AuthMethod: "recovery_trusted", CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}}}
	mux := http.NewServeMux()
	NewAccountHandler(store, slog.New(slog.NewTextHandler(io.Discard, nil))).WithSessions(store).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Length") != "" ||
		bytes.Contains(rec.Body.Bytes(), []byte("recovery_trusted")) {
		t.Fatalf("status=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestCurrentSessionDisplayNameIsStrictAndBoundToSID(t *testing.T) {
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "session-name-test")
	if err != nil {
		t.Fatal(err)
	}
	current := "33333333-3333-4333-8333-333333333333"
	token, _, err := issuer.IssueSession(accountTestUserID, accountTestOrgID, "viewer", 1, current)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeOwnSessionStore{fakeAccountSecurityStore: &fakeAccountSecurityStore{}}
	mux := http.NewServeMux()
	NewAccountHandler(store, slog.New(slog.NewTextHandler(io.Discard, nil))).WithSessions(store).Register(mux)
	handler := auth.Middleware(issuer)(mux)

	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/account/sessions/current/name", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := request(`{"display_name":"值班终端"}`); rec.Code != http.StatusNoContent ||
		store.namedID != current || store.name != "值班终端" {
		t.Fatalf("status=%d id=%q name=%q body=%q", rec.Code, store.namedID, store.name, rec.Body.String())
	}
	store.namedID, store.name = "", ""
	for _, body := range []string{
		`{}`, `{"display_name":null}`, `{"display_name":" a "}`,
		`{"display_name":"a\n"}`, `{"display_name":"a\u202eb"}`,
		`{"display_name":"a","display_name":"b"}`, `{"display_name":"a"} {}`,
	} {
		if rec := request(body); rec.Code != http.StatusBadRequest || store.namedID != "" {
			t.Fatalf("body=%q status=%d called=%q response=%q", body, rec.Code, store.namedID, rec.Body.String())
		}
	}
	if rec := request(`{"display_name":""}`); rec.Code != http.StatusNoContent || store.name != "" {
		t.Fatalf("clear status=%d name=%q body=%q", rec.Code, store.name, rec.Body.String())
	}
}
