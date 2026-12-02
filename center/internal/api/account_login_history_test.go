package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeLoginHistoryStore struct {
	calls      int
	orgID      string
	userID     string
	before     int64
	limit      int
	items      []storage.LoginHistoryEntry
	err        error
	panicValue any
}

func (f *fakeLoginHistoryStore) RecordSuccessfulLogin(context.Context, storage.LoginHistoryInput) (storage.LoginHistoryEntry, error) {
	return storage.LoginHistoryEntry{}, errors.New("not used")
}

func (f *fakeLoginHistoryStore) ListOwnLoginHistory(_ context.Context, orgID, userID string, before int64, limit int) ([]storage.LoginHistoryEntry, error) {
	f.calls++
	f.orgID, f.userID, f.before, f.limit = orgID, userID, before, limit
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.items, f.err
}

func serveOwnLoginHistory(t *testing.T, history *fakeLoginHistoryStore, target string) *httptest.ResponseRecorder {
	t.Helper()
	accountStore := &fakeAccountSecurityStore{user: storage.UserRow{
		ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin",
		PasswordHash: "unused", Role: "owner", IsActive: true, AuthVersion: 1,
	}}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("h"), 32), time.Hour, "login-history-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewAccountHandler(accountStore, slog.New(slog.NewTextHandler(io.Discard, nil))).WithLoginHistory(history).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireFullSession(auth.RequireRole("viewer")(mux)))
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func loginHistoryFact(generation int64) storage.LoginHistoryEntry {
	return storage.LoginHistoryEntry{OrgID: accountTestOrgID, UserID: accountTestUserID,
		Generation: generation, Method: storage.LoginMethodPasswordTOTP,
		SessionKind: storage.LoginSessionFull, OccurredAt: time.Date(2026, 8, 21, 1, 2, 3, 4, time.UTC)}
}

func TestOwnLoginHistoryReturnsBoundedPageAndCursor(t *testing.T) {
	history := &fakeLoginHistoryStore{items: []storage.LoginHistoryEntry{loginHistoryFact(9)}}
	rec := serveOwnLoginHistory(t, history, "/api/v1/account/login-history?limit=1&before_generation=10")
	if rec.Code != http.StatusOK || history.calls != 1 || history.orgID != accountTestOrgID ||
		history.userID != accountTestUserID || history.before != 10 || history.limit != 1 ||
		!strings.Contains(rec.Body.String(), `"generation":"9"`) ||
		!strings.Contains(rec.Body.String(), `"next_before_generation":"9"`) {
		t.Fatalf("status=%d history=%#v body=%s", rec.Code, history, rec.Body.String())
	}
	if rec.Header().Get("Content-Length") == "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers=%v", rec.Header())
	}
}

func TestOwnLoginHistoryRejectsBadSelectorsBeforeStore(t *testing.T) {
	for _, target := range []string{
		"/api/v1/account/login-history?limit=0",
		"/api/v1/account/login-history?limit=101",
		"/api/v1/account/login-history?limit=01",
		"/api/v1/account/login-history?before_generation=01",
		"/api/v1/account/login-history?before_generation=1&before_generation=2",
	} {
		history := &fakeLoginHistoryStore{}
		rec := serveOwnLoginHistory(t, history, target)
		if rec.Code != http.StatusBadRequest || history.calls != 0 {
			t.Fatalf("target=%s status=%d calls=%d", target, rec.Code, history.calls)
		}
	}
}

func TestOwnLoginHistoryRejectsBadDependencyWithoutPartialSuccess(t *testing.T) {
	bad := loginHistoryFact(2)
	bad.Method = "secret-invalid-method"
	for name, history := range map[string]*fakeLoginHistoryStore{
		"error": {err: errors.New("secret database failure")},
		"panic": {panicValue: "secret panic"},
		"bad":   {items: []storage.LoginHistoryEntry{bad}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveOwnLoginHistory(t, history, "/api/v1/account/login-history")
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") ||
				rec.Header().Get("Content-Length") != "" {
				t.Fatalf("status=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
			}
		})
	}
}

func TestOwnLoginHistoryRejectsSuccessOutsideRequestedCursor(t *testing.T) {
	history := &fakeLoginHistoryStore{items: []storage.LoginHistoryEntry{loginHistoryFact(10)}}
	rec := serveOwnLoginHistory(t, history,
		"/api/v1/account/login-history?limit=20&before_generation=10")
	if rec.Code != http.StatusInternalServerError || history.calls != 1 || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("status=%d calls=%d headers=%v body=%q", rec.Code, history.calls, rec.Header(), rec.Body.String())
	}
}
