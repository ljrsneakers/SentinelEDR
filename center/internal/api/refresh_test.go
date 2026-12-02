package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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

const refreshAPIOrgID = "00000000-0000-4000-8000-000000000001"
const refreshAPIUserID = "11111111-1111-4111-8111-111111111111"
const refreshAPISessionID = "33333333-3333-4333-8333-333333333333"

type fakeRefreshStore struct {
	result      storage.RefreshRotationResult
	err         error
	rotation    storage.RefreshRotationInput
	rotateCalls int
	revokeCalls int
	revokedID   string
	revokedCSRF []byte
}

func (f *fakeRefreshStore) RotateRefreshSession(_ context.Context, in storage.RefreshRotationInput,
	_ time.Duration) (storage.RefreshRotationResult, error) {
	f.rotateCalls++
	f.rotation = in
	return f.result, f.err
}

func (f *fakeRefreshStore) RevokeRefreshSession(_ context.Context, id string, csrf []byte) error {
	f.revokeCalls++
	f.revokedID = id
	f.revokedCSRF = bytes.Clone(csrf)
	return f.err
}

func newRefreshAPIHarness(t *testing.T) (*RefreshHandler, *fakeRefreshStore, auth.RefreshIssue, time.Time) {
	t.Helper()
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x61}, 32))
	service, err := auth.NewRefreshService(key)
	if err != nil {
		t.Fatal(err)
	}
	issue, err := service.NewFamily(refreshAPISessionID)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte{0x72}, 32), 15*time.Minute, "refresh-api-test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	store := &fakeRefreshStore{result: storage.RefreshRotationResult{
		OrgID: refreshAPIOrgID, UserID: refreshAPIUserID, Role: "viewer", AuthVersion: 3,
		SessionKind: storage.LoginSessionFull, Generation: 2,
		Disposition: storage.RefreshDispositionRotated,
		IssuedAt:    now, AccessExpiresAt: now.Add(15 * time.Minute),
		RefreshExpiresAt: now.Add(24 * time.Hour),
	}}
	handler, err := NewRefreshHandler(store, issuer, service, RefreshHTTPConfig{
		PublicOrigin: "http://127.0.0.1:8081", CookieSecure: false,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return handler, store, issue, now
}

func refreshAPIRequest(issue auth.RefreshIssue) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/api/v1/auth/refresh", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8081")
	req.Header.Set(refreshCSRFHeader, issue.CSRFToken)
	req.AddCookie(&http.Cookie{Name: refreshCookieName, Value: issue.Token})
	return req
}

func TestRefreshRotatesCookieAndReturnsBoundAccessToken(t *testing.T) {
	handler, store, issue, _ := newRefreshAPIHarness(t)
	rec := httptest.NewRecorder()
	handler.refresh(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusOK || store.rotateCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.rotateCalls, rec.Body.String())
	}
	var response loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil ||
		response.SessionID != refreshAPISessionID || response.CSRFToken != issue.CSRFToken {
		t.Fatalf("response=%#v error=%v", response, err)
	}
	claims, err := handler.issuer.Verify(response.Token)
	if err != nil || claims.SessionID != refreshAPISessionID {
		t.Fatalf("claims=%#v error=%v", claims, err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != refreshCookieName || !cookies[0].HttpOnly ||
		cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode ||
		cookies[0].Value == issue.Token || !strings.HasPrefix(cookies[0].Value, "sr1.") ||
		cookies[0].MaxAge != 24*60*60 {
		t.Fatalf("cookies=%#v", cookies)
	}
	if len(store.rotation.PresentedHash) != 32 || len(store.rotation.SuccessorHash) != 32 ||
		!bytes.Equal(store.rotation.KeyIdentity, issue.KeyIdentity) ||
		store.rotation.PresentedGeneration != 1 || store.rotation.AccessTTL != 15*time.Minute {
		t.Fatalf("rotation=%#v", store.rotation)
	}
}

func TestRefreshRejectsMissingStoreAuthorityBeforeCredentialResponse(t *testing.T) {
	handler, store, issue, _ := newRefreshAPIHarness(t)
	store.result.IssuedAt = time.Time{}
	rec := httptest.NewRecorder()
	handler.refresh(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusServiceUnavailable || store.rotateCalls != 1 ||
		strings.Contains(rec.Body.String(), "eyJ") || strings.Contains(rec.Header().Get("Set-Cookie"), "sr1.") {
		t.Fatalf("status=%d calls=%d cookie=%q body=%q", rec.Code, store.rotateCalls,
			rec.Header().Get("Set-Cookie"), rec.Body.String())
	}
}

func TestRefreshRejectsOriginBeforeStoreAndClearsReusedFamily(t *testing.T) {
	handler, store, issue, _ := newRefreshAPIHarness(t)
	tampered := issue
	last := len(tampered.Token) - 1
	if tampered.Token[last] == 'A' {
		tampered.Token = tampered.Token[:last] + "B"
	} else {
		tampered.Token = tampered.Token[:last] + "A"
	}
	rec := httptest.NewRecorder()
	handler.refresh(rec, refreshAPIRequest(tampered))
	if rec.Code != http.StatusUnauthorized || store.rotateCalls != 0 {
		t.Fatalf("tampered status=%d calls=%d", rec.Code, store.rotateCalls)
	}

	req := refreshAPIRequest(issue)
	req.Header.Set("Origin", "http://localhost:8081")
	rec = httptest.NewRecorder()
	handler.refresh(rec, req)
	if rec.Code != http.StatusForbidden || store.rotateCalls != 0 {
		t.Fatalf("origin status=%d calls=%d", rec.Code, store.rotateCalls)
	}

	store.err = storage.ErrRefreshSessionReuse
	rec = httptest.NewRecorder()
	handler.refresh(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusUnauthorized || store.rotateCalls != 1 ||
		!strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("reuse status=%d calls=%d cookie=%q", rec.Code, store.rotateCalls,
			rec.Header().Get("Set-Cookie"))
	}
}

func TestRefreshLogoutIsIdempotentAndNeverReturnsCredential(t *testing.T) {
	handler, store, issue, _ := newRefreshAPIHarness(t)
	rec := httptest.NewRecorder()
	handler.logout(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusNoContent || store.revokeCalls != 1 ||
		store.revokedID != refreshAPISessionID || rec.Body.Len() != 0 {
		t.Fatalf("status=%d calls=%d id=%q body=%q", rec.Code, store.revokeCalls,
			store.revokedID, rec.Body.String())
	}
	store.err = storage.ErrNotFound
	rec = httptest.NewRecorder()
	handler.logout(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("idempotent status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestRefreshConfigurationFailsClosed(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x61}, 32))
	service, _ := auth.NewRefreshService(key)
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte{0x72}, 32), time.Minute, "refresh-api-test")
	store := &fakeRefreshStore{}
	for _, test := range []struct {
		origin string
		secure bool
	}{
		{"", false}, {"https://example.com", false}, {"http://example.com", false},
		{"http://127.0.0.1:8081", true}, {"https://example.com/path", true},
	} {
		if _, err := NewRefreshHandler(store, issuer, service, RefreshHTTPConfig{
			PublicOrigin: test.origin, CookieSecure: test.secure,
		}, nil); !errors.Is(err, ErrRefreshHTTPConfiguration) {
			t.Fatalf("origin=%q secure=%v error=%v", test.origin, test.secure, err)
		}
	}
}

func TestRefreshAndLogoutKeepPreviousKeyFamilyBoundToOriginalDomains(t *testing.T) {
	oldKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x61}, 32))
	newKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x62}, 32))
	oldService, err := auth.NewRefreshService(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	issue, err := oldService.NewFamily(refreshAPISessionID)
	if err != nil {
		t.Fatal(err)
	}
	expectedSuccessor, err := oldService.Successor(issue.Parsed)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := auth.NewRefreshService(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte{0x72}, 32), 15*time.Minute, "refresh-api-test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	store := &fakeRefreshStore{result: storage.RefreshRotationResult{
		OrgID: refreshAPIOrgID, UserID: refreshAPIUserID, Role: "viewer", AuthVersion: 3,
		SessionKind: storage.LoginSessionFull, Generation: 2,
		Disposition: storage.RefreshDispositionRotated, IssuedAt: now,
		AccessExpiresAt:  now.Add(15 * time.Minute),
		RefreshExpiresAt: now.Add(24 * time.Hour),
	}}
	handler, err := NewRefreshHandler(store, issuer, rotated, RefreshHTTPConfig{
		PublicOrigin: "http://127.0.0.1:8081",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.refresh(rec, refreshAPIRequest(issue))
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusOK || store.rotateCalls != 1 || len(cookies) != 1 ||
		cookies[0].Value != expectedSuccessor.Token ||
		!bytes.Equal(store.rotation.PresentedHash, issue.Digest) ||
		!bytes.Equal(store.rotation.SuccessorHash, expectedSuccessor.Digest) ||
		!bytes.Equal(store.rotation.CSRFHash, issue.CSRFDigest) ||
		!bytes.Equal(store.rotation.KeyIdentity, issue.KeyIdentity) {
		t.Fatalf("status=%d calls=%d cookies=%#v rotation=%#v", rec.Code,
			store.rotateCalls, cookies, store.rotation)
	}

	store.rotateCalls = 0
	rec = httptest.NewRecorder()
	handler.logout(rec, refreshAPIRequest(issue))
	if rec.Code != http.StatusNoContent || store.revokeCalls != 1 ||
		!bytes.Equal(store.revokedCSRF, issue.CSRFDigest) {
		t.Fatalf("status=%d calls=%d csrf=%x", rec.Code, store.revokeCalls, store.revokedCSRF)
	}
}
