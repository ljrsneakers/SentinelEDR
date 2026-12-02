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

const (
	accountTestUserID = "20000000-0000-4000-8000-000000000001"
	accountTestOrgID  = "10000000-0000-4000-8000-000000000001"
)

type fakeAccountSecurityStore struct {
	user        storage.UserRow
	changedHash string
	calls       int
	revokeCalls int
	userCalls   int
}

func (s *fakeAccountSecurityStore) RevokeOwnSessions(_ context.Context, orgID, userID, expected string, version int64) (int64, error) {
	s.revokeCalls++
	if orgID != s.user.OrgID || userID != s.user.ID || expected != s.user.PasswordHash || version != s.user.AuthVersion {
		return 0, storage.ErrAccountPasswordConflict
	}
	return version + 1, nil
}

func (s *fakeAccountSecurityStore) UserByID(_ context.Context, orgID, userID string) (storage.UserRow, error) {
	s.userCalls++
	if orgID != s.user.OrgID || userID != s.user.ID {
		return storage.UserRow{}, storage.ErrNotFound
	}
	return s.user, nil
}

func (s *fakeAccountSecurityStore) ChangeOwnPassword(_ context.Context, orgID, userID, expected, next string) error {
	s.calls++
	if orgID != s.user.OrgID || userID != s.user.ID || expected != s.user.PasswordHash {
		return storage.ErrAccountPasswordConflict
	}
	s.changedHash = next
	return nil
}

func newTestAccountHandler(store storage.AccountSecurityStore, log *slog.Logger) *AccountHandler {
	h := NewAccountHandler(store, log)
	h.admission = newLoginAdmission(maxConcurrentLoginWork)
	h.rate = newLoginRateLimiter(1_000, time.Hour, time.Now)
	return h
}

func TestAccountProfileReturnsOnlyBoundedRecoveryCodeCount(t *testing.T) {
	user := storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin",
		Role: "owner", IsActive: true, AuthVersion: 1, MFAEnabled: true,
		MFARecoveryCodesRemaining: 3, MFASecretCiphertext: make([]byte, 36), MFASecretNonce: make([]byte, 12),
		MFASecretKeyIdentity: make([]byte, 32), MFARecoveryKeyIdentity: make([]byte, 32)}
	store := &fakeAccountSecurityStore{user: user}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := request()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	var profile accountProfile
	if err := json.Unmarshal(rec.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.MFARecoveryCodesRemaining != 3 {
		t.Fatalf("MFARecoveryCodesRemaining=%d, want 3", profile.MFARecoveryCodesRemaining)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("mfa_secret")) || bytes.Contains(rec.Body.Bytes(), []byte("recovery_hash")) {
		t.Fatalf("profile exposed MFA secret material: %q", rec.Body.String())
	}

	store.user.MFARecoveryCodesRemaining = 9
	rec = request()
	if rec.Code != http.StatusUnauthorized || bytes.Contains(rec.Body.Bytes(), []byte("\"mfa_recovery_codes_remaining\"")) {
		t.Fatalf("invalid success status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestAccountPasswordChangeRequiresCurrentPasswordAndWritesOnlyHash(t *testing.T) {
	current := "Current123!"
	hash, err := auth.HashPassword(current)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 1}}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	newTestAccountHandler(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole("viewer")(mux))
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password",
		bytes.NewBufferString(`{"current_password":"Current123!","new_password":"NextPassword456!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || store.calls != 1 || store.changedHash == "" {
		t.Fatalf("status=%d calls=%d hash=%t body=%q", rec.Code, store.calls, store.changedHash != "", rec.Body.String())
	}
	if ok, err := auth.VerifyPassword(store.changedHash, "NextPassword456!"); err != nil || !ok {
		t.Fatalf("new hash verification = %v, %v", ok, err)
	}
}

func TestAccountPasswordRejectsWrongCurrentWithoutWrite(t *testing.T) {
	hash, _ := auth.HashPassword("Current123!")
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 1}}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password",
		bytes.NewBufferString(`{"current_password":"Wrong123!","new_password":"NextPassword456!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || store.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.calls)
	}
}

func TestAccountSessionRevocationRequiresPasswordAndAdvancesVersion(t *testing.T) {
	hash, _ := auth.HashPassword("Current123!")
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 7}}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/sessions/revoke",
		bytes.NewBufferString(`{"current_password":"Current123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || store.revokeCalls != 1 || rec.Body.Len() != 0 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.revokeCalls, rec.Body.String())
	}
}

func TestAccountSessionRevocationRejectsWrongPasswordBeforeStoreMutation(t *testing.T) {
	hash, _ := auth.HashPassword("Current123!")
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 7}}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/sessions/revoke",
		bytes.NewBufferString(`{"current_password":"Wrong123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || store.revokeCalls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.revokeCalls)
	}
}

func TestAccountPasswordProofEndpointsShareSustainedRateBudget(t *testing.T) {
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 7}}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_700_000_000, 0)
	h := newTestAccountHandler(store, nil)
	h.rate = newLoginRateLimiter(1, time.Second, func() time.Time { return now })
	verifyCalls := 0
	h.passwords.verify = func(encoded, plain string) (bool, error) {
		verifyCalls++
		return auth.VerifyPassword(encoded, plain)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	handler := auth.Middleware(issuer)(mux)
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	first := serve(http.MethodPut, "/api/v1/account/password",
		`{"current_password":"Wrong123!","new_password":"NextPassword456!"}`)
	if first.Code != http.StatusUnprocessableEntity || store.userCalls != 1 || verifyCalls != 1 {
		t.Fatalf("first status=%d user_calls=%d verify_calls=%d", first.Code, store.userCalls, verifyCalls)
	}
	second := serve(http.MethodPost, "/api/v1/account/sessions/revoke",
		`{"current_password":"Current123!"}`)
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") != accountPasswordRetryAfterSeconds ||
		store.userCalls != 1 || store.revokeCalls != 0 || verifyCalls != 1 {
		t.Fatalf("second status=%d retry=%q user_calls=%d revoke_calls=%d verify_calls=%d", second.Code,
			second.Header().Get("Retry-After"), store.userCalls, store.revokeCalls, verifyCalls)
	}

	now = now.Add(time.Second)
	third := serve(http.MethodPost, "/api/v1/account/sessions/revoke",
		`{"current_password":"Current123!"}`)
	if third.Code != http.StatusNoContent || store.userCalls != 2 || store.revokeCalls != 1 || verifyCalls != 2 {
		t.Fatalf("third status=%d user_calls=%d revoke_calls=%d verify_calls=%d", third.Code, store.userCalls,
			store.revokeCalls, verifyCalls)
	}
}

func TestAccountPasswordAdmissionSaturationDoesNotConsumeRateBudget(t *testing.T) {
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAccountSecurityStore{user: storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID,
		Username: "admin", PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 7}}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	if err != nil {
		t.Fatal(err)
	}
	h := newTestAccountHandler(store, nil)
	h.admission = newLoginAdmission(1)
	h.rate = newLoginRateLimiter(1, time.Hour, time.Now)
	verifyCalls := 0
	h.passwords.verify = func(encoded, plain string) (bool, error) {
		verifyCalls++
		return auth.VerifyPassword(encoded, plain)
	}
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		t.Fatal("failed to reserve the only admission slot")
	}
	defer release()
	mux := http.NewServeMux()
	h.Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/sessions/revoke",
		bytes.NewBufferString(`{"current_password":"Current123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	h.rate.mu.Lock()
	tokens, initialized := h.rate.tokens, h.rate.initialized
	h.rate.mu.Unlock()
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != loginRetryAfterSeconds ||
		store.userCalls != 0 || verifyCalls != 0 || tokens != 1 || initialized {
		t.Fatalf("status=%d retry=%q user_calls=%d verify_calls=%d tokens=%d initialized=%t", rec.Code,
			rec.Header().Get("Retry-After"), store.userCalls, verifyCalls, tokens, initialized)
	}
}
