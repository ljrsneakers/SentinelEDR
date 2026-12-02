package api

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type admissionNotFoundReader struct {
	calls atomic.Int32
}

func (r *admissionNotFoundReader) UserByUsername(context.Context, string, string) (storage.UserRow, error) {
	r.calls.Add(1)
	return storage.UserRow{}, storage.ErrNotFound
}

func serveLoginHandler(h *LoginHandler, body string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestLoginRejectsDuplicateContentTypeHeaderLinesOverHTTP(t *testing.T) {
	users := &admissionNotFoundReader{}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
	h.admission = newLoginAdmission(maxConcurrentLoginWork)
	server := httptest.NewServer(http.HandlerFunc(h.login))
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
	body := `{"username":"alice","password":"work"}`
	if _, err := fmt.Fprintf(conn,
		"POST /api/v1/auth/login HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body); err != nil {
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
	if response.StatusCode != http.StatusUnsupportedMediaType || users.calls.Load() != 0 {
		t.Fatalf("status/calls=%d/%d, want 415/0", response.StatusCode, users.calls.Load())
	}
}

func waitLoginStarts(t *testing.T, started <-chan struct{}, count int) {
	t.Helper()
	for range count {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for admitted login work")
		}
	}
}

func TestLoginAdmissionBoundsUnknownPasswordWork(t *testing.T) {
	users := &admissionNotFoundReader{}
	var logs bytes.Buffer
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), slog.New(slog.NewTextHandler(&logs, nil))))
	h.admission = newLoginAdmission(maxConcurrentLoginWork)

	started := make(chan struct{}, maxConcurrentLoginWork)
	releaseWork := make(chan struct{})
	var active atomic.Int32
	var maximum atomic.Int32
	h.passwords.hash = func(string) (string, error) {
		current := active.Add(1)
		for {
			old := maximum.Load()
			if current <= old || maximum.CompareAndSwap(old, current) {
				break
			}
		}
		started <- struct{}{}
		<-releaseWork
		active.Add(-1)
		return "", nil
	}

	statuses := make(chan int, maxConcurrentLoginWork)
	for range maxConcurrentLoginWork {
		go func() {
			rec := serveLoginHandler(h, `{"username":"missing","password":"bounded-work"}`)
			statuses <- rec.Code
		}()
	}
	waitLoginStarts(t, started, maxConcurrentLoginWork)

	const usernameSentinel = "admission-user-secret"
	const passwordSentinel = "admission-password-secret"
	overflow := serveLoginHandler(h, `{"username":"`+usernameSentinel+`","password":"`+passwordSentinel+`"}`)
	if overflow.Code != http.StatusTooManyRequests {
		t.Fatalf("overflow status = %d, want 429", overflow.Code)
	}
	if got := overflow.Header().Get("Retry-After"); got != loginRetryAfterSeconds {
		t.Fatalf("Retry-After = %q, want %q", got, loginRetryAfterSeconds)
	}
	if users.calls.Load() != maxConcurrentLoginWork {
		t.Fatalf("store calls while saturated = %d, want %d", users.calls.Load(), maxConcurrentLoginWork)
	}
	if strings.Contains(overflow.Body.String(), usernameSentinel) || strings.Contains(overflow.Body.String(), passwordSentinel) {
		t.Fatal("429 response leaked login input")
	}
	if strings.Contains(logs.String(), usernameSentinel) || strings.Contains(logs.String(), passwordSentinel) {
		t.Fatal("429 diagnostic leaked login input")
	}

	close(releaseWork)
	for range maxConcurrentLoginWork {
		select {
		case status := <-statuses:
			if status != http.StatusUnauthorized {
				t.Fatalf("admitted status = %d, want 401", status)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("admitted login did not finish after release")
		}
	}
	if maximum.Load() != maxConcurrentLoginWork {
		t.Fatalf("maximum password work = %d, want %d", maximum.Load(), maxConcurrentLoginWork)
	}

	recovered := serveLoginHandler(h, `{"username":"missing","password":"after-release"}`)
	if recovered.Code != http.StatusUnauthorized {
		t.Fatalf("status after release = %d, want 401", recovered.Code)
	}
}

func TestLoginAdmissionPrecedesIdentityLookup(t *testing.T) {
	users := &admissionNotFoundReader{}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
	h.admission = newLoginAdmission(1)
	release, ok := h.admission.tryAcquire()
	if !ok {
		t.Fatal("failed to occupy test admission slot")
	}
	defer release()

	for _, body := range []string{
		`{"username":"unknown","password":"one"}`,
		`{"username":"known-wrong","password":"two"}`,
		`{"username":"known-correct","password":"three"}`,
	} {
		rec := serveLoginHandler(h, body)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want identity-independent 429", rec.Code)
		}
	}
	if users.calls.Load() != 0 {
		t.Fatalf("store calls = %d, want 0 before admission", users.calls.Load())
	}
}

func TestLoginPasswordPanicIsSyntheticAndReleasesAdmission(t *testing.T) {
	users := &admissionNotFoundReader{}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
	h.admission = newLoginAdmission(1)
	var calls atomic.Int32
	h.passwords.hash = func(string) (string, error) {
		calls.Add(1)
		panic("password-work-secret")
	}

	for range 2 {
		rec := serveLoginHandler(h, `{"username":"missing","password":"panic-path"}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("password work calls = %d, want 2 (slot must be released)", calls.Load())
	}
}

func TestLoginRejectsUnboundedPHCAndReleasesAdmission(t *testing.T) {
	const hashSentinel = "password-hash-success-secret"
	users := &fakeAccountReader{
		user: storage.UserRow{
			ID:           loginTestUserID,
			OrgID:        storage.DefaultOrgID,
			Username:     "alice",
			PasswordHash: "$argon2id$v=19$m=4294967295,t=4,p=8$" + hashSentinel + "$" + hashSentinel,
			Role:         "viewer",
			IsActive:     true,
			AuthVersion:  1,
		},
		matchOrg: storage.DefaultOrgID,
	}
	var logs bytes.Buffer
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), slog.New(slog.NewTextHandler(&logs, nil))))
	h.admission = newLoginAdmission(1)

	rejected := serveLoginHandler(h, `{"username":"alice","password":"attempt"}`)
	if rejected.Code != http.StatusUnauthorized {
		t.Fatalf("unbounded PHC status = %d, want 401", rejected.Code)
	}
	if strings.Contains(rejected.Body.String(), hashSentinel) || strings.Contains(logs.String(), hashSentinel) {
		t.Fatal("unbounded PHC leaked into response or diagnostics")
	}

	// 同一个槽位随后必须可被健康请求复用；畸形成功值不能形成永久 admission 泄漏。
	users.user = makeUser(t, storage.DefaultOrgID)
	healthy := serveLoginHandler(h, `{"username":"alice","password":"`+loginTestPassword+`"}`)
	if healthy.Code != http.StatusOK {
		t.Fatalf("healthy status after malformed PHC = %d, want 200", healthy.Code)
	}
}
