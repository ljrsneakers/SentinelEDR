package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

func withPermissiveLoginRate(h *LoginHandler) *LoginHandler {
	h.rate = newLoginRateLimiter(1<<20, time.Second, time.Now)
	return h
}

func TestLoginRateLimiterRefillCapAndRollback(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	now := base
	limiter := newLoginRateLimiter(loginRateBurst, loginRateRefillEvery, func() time.Time { return now })

	for i := range loginRateBurst {
		if !limiter.allow() {
			t.Fatalf("initial token %d rejected", i)
		}
	}
	if limiter.allow() {
		t.Fatal("request beyond initial burst was allowed")
	}
	now = base.Add(999 * time.Millisecond)
	if limiter.allow() {
		t.Fatal("partial refill interval minted a token")
	}
	now = base.Add(time.Second)
	if !limiter.allow() || limiter.allow() {
		t.Fatal("one full interval must mint exactly one token")
	}

	now = base.Add(101 * time.Second)
	for i := range loginRateBurst {
		if !limiter.allow() {
			t.Fatalf("forward-jump token %d rejected", i)
		}
	}
	if limiter.allow() {
		t.Fatal("large forward jump accumulated credit beyond burst")
	}
	now = base.Add(100 * time.Second)
	if limiter.allow() {
		t.Fatal("clock rollback minted a token")
	}
	now = base.Add(102 * time.Second)
	if !limiter.allow() || limiter.allow() {
		t.Fatal("clock recovery must mint exactly one token from the preserved watermark")
	}
}

func TestLoginRateClockPanicFailsClosedWithoutStateChange(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	limiter := newLoginRateLimiter(1, time.Second, func() time.Time {
		panic("login-clock-secret")
	})
	if limiter.allow() {
		t.Fatal("panicking clock must fail closed")
	}
	limiter.now = func() time.Time { return base }
	if !limiter.allow() {
		t.Fatal("clock panic changed the untouched initial token state")
	}
	if limiter.allow() {
		t.Fatal("single token was not consumed")
	}
}

func TestLoginRateSharedAcrossHandlersAndRejectsBeforeDependencies(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	rate := newLoginRateLimiter(2, time.Hour, func() time.Time { return base })
	admission := newLoginAdmission(maxConcurrentLoginWork)
	users := &admissionNotFoundReader{}
	var hashes atomic.Int32
	var logs bytes.Buffer
	newHandler := func() *LoginHandler {
		h := NewLoginHandler(users, newTestIssuer(t), slog.New(slog.NewTextHandler(&logs, nil)))
		h.rate = rate
		h.admission = admission
		h.passwords.hash = func(string) (string, error) {
			hashes.Add(1)
			return "", nil
		}
		return h
	}
	h1, h2 := newHandler(), newHandler()
	for i, h := range []*LoginHandler{h1, h2} {
		if got := serveLoginHandler(h, `{"username":"missing","password":"work"}`).Code; got != http.StatusUnauthorized {
			t.Fatalf("admitted status[%d] = %d, want 401", i, got)
		}
	}

	const userSentinel = "rate-user-secret"
	const passwordSentinel = "rate-password-secret"
	rejected := serveLoginHandler(h1, `{"username":"`+userSentinel+`","password":"`+passwordSentinel+`"}`)
	if rejected.Code != http.StatusTooManyRequests || rejected.Header().Get("Retry-After") != loginRetryAfterSeconds {
		t.Fatalf("rate rejection = status:%d retry:%q", rejected.Code, rejected.Header().Get("Retry-After"))
	}
	if users.calls.Load() != 2 || hashes.Load() != 2 {
		t.Fatalf("dependency calls after rate reject = store:%d hash:%d, want 2/2", users.calls.Load(), hashes.Load())
	}
	if strings.Contains(rejected.Body.String(), userSentinel) || strings.Contains(rejected.Body.String(), passwordSentinel) ||
		strings.Contains(logs.String(), userSentinel) || strings.Contains(logs.String(), passwordSentinel) {
		t.Fatal("rate rejection leaked login input")
	}
}

func TestLoginAdmissionOverflowDoesNotConsumeRateToken(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	users := &admissionNotFoundReader{}
	h := NewLoginHandler(users, newTestIssuer(t), discardLogger())
	h.rate = newLoginRateLimiter(1, time.Hour, func() time.Time { return base })
	h.admission = newLoginAdmission(1)
	h.passwords.hash = func(string) (string, error) { return "", nil }

	release, ok := h.admission.tryAcquire()
	if !ok {
		t.Fatal("failed to occupy admission slot")
	}
	if got := serveLoginHandler(h, `{"username":"missing","password":"overflow"}`).Code; got != http.StatusTooManyRequests {
		t.Fatalf("admission overflow status = %d, want 429", got)
	}
	release()
	if got := serveLoginHandler(h, `{"username":"missing","password":"uses-token"}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("preserved token status = %d, want 401", got)
	}
	if got := serveLoginHandler(h, `{"username":"missing","password":"empty"}`).Code; got != http.StatusTooManyRequests {
		t.Fatalf("post-consumption status = %d, want 429", got)
	}
	if users.calls.Load() != 1 {
		t.Fatalf("store calls = %d, want 1", users.calls.Load())
	}
}

func TestLoginRateChargesUnknownWrongAndSuccessfulEqually(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	rate := newLoginRateLimiter(3, time.Hour, func() time.Time { return base })
	admission := newLoginAdmission(maxConcurrentLoginWork)
	makeHandler := func(reader *fakeAccountReader) *LoginHandler {
		h := NewLoginHandler(reader, newTestIssuer(t), discardLogger())
		h.rate = rate
		h.admission = admission
		return h
	}

	unknownStore := &fakeAccountReader{err: storage.ErrNotFound}
	unknown := makeHandler(unknownStore)
	unknown.passwords.hash = func(string) (string, error) { return "", nil }
	wrongStore := &fakeAccountReader{user: storage.UserRow{ID: loginTestUserID, OrgID: storage.DefaultOrgID, Username: "identity", Role: "viewer", IsActive: true, AuthVersion: 1}}
	wrong := makeHandler(wrongStore)
	wrong.passwords.verify = func(string, string) (bool, error) { return false, nil }
	correctStore := &fakeAccountReader{user: storage.UserRow{ID: loginTestUserID, OrgID: storage.DefaultOrgID, Username: "identity", Role: "viewer", IsActive: true, AuthVersion: 1}}
	correct := makeHandler(correctStore)
	correct.passwords.verify = func(string, string) (bool, error) { return true, nil }

	for i, test := range []struct {
		h    *LoginHandler
		want int
	}{{unknown, http.StatusUnauthorized}, {wrong, http.StatusUnauthorized}, {correct, http.StatusOK}} {
		if got := serveLoginHandler(test.h, `{"username":"identity","password":"same-budget"}`).Code; got != test.want {
			t.Fatalf("identity status[%d] = %d, want %d", i, got, test.want)
		}
	}
	if got := serveLoginHandler(correct, `{"username":"identity","password":"exhausted"}`).Code; got != http.StatusTooManyRequests {
		t.Fatalf("fourth identity status = %d, want 429", got)
	}
	if unknownStore.calls != 1 || wrongStore.calls != 1 || correctStore.calls != 1 {
		t.Fatalf("store calls = unknown:%d wrong:%d correct:%d", unknownStore.calls, wrongStore.calls, correctStore.calls)
	}
}

type canceledLoginReader struct {
	calls atomic.Int32
}

func (r *canceledLoginReader) UserByUsername(ctx context.Context, _, _ string) (storage.UserRow, error) {
	r.calls.Add(1)
	return storage.UserRow{}, ctx.Err()
}

func TestLoginRateDoesNotRefundDependencyFailurePanicOrCancellation(t *testing.T) {
	tests := []struct {
		name      string
		firstCall func(t *testing.T, h *LoginHandler) int
		reader    storage.AccountReader
		prepare   func(h *LoginHandler)
	}{
		{
			name:   "store error",
			reader: &fakeAccountReader{err: errors.New("store failure")},
			firstCall: func(t *testing.T, h *LoginHandler) int {
				t.Helper()
				return serveLoginHandler(h, `{"username":"alice","password":"work"}`).Code
			},
		},
		{
			name:   "KDF panic",
			reader: &fakeAccountReader{err: storage.ErrNotFound},
			prepare: func(h *LoginHandler) {
				h.passwords.hash = func(string) (string, error) { panic("kdf-secret") }
			},
			firstCall: func(t *testing.T, h *LoginHandler) int {
				t.Helper()
				return serveLoginHandler(h, `{"username":"alice","password":"work"}`).Code
			},
		},
		{
			name:   "canceled request",
			reader: &canceledLoginReader{},
			firstCall: func(t *testing.T, h *LoginHandler) int {
				t.Helper()
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				mux := http.NewServeMux()
				h.Register(mux)
				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"work"}`)).WithContext(ctx)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				return rec.Code
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := time.Unix(1_700_000_000, 0)
			h := NewLoginHandler(test.reader, newTestIssuer(t), discardLogger())
			h.rate = newLoginRateLimiter(1, time.Hour, func() time.Time { return base })
			h.admission = newLoginAdmission(1)
			if test.prepare != nil {
				test.prepare(h)
			}
			first := test.firstCall(t, h)
			if first != http.StatusInternalServerError && first != http.StatusUnauthorized {
				t.Fatalf("first status = %d, want 500 or 401", first)
			}
			if got := serveLoginHandler(h, `{"username":"alice","password":"retry"}`).Code; got != http.StatusTooManyRequests {
				t.Fatalf("retry status = %d, want 429 (token must not refund)", got)
			}
			release, ok := h.admission.tryAcquire()
			if !ok {
				t.Fatal("admission slot leaked after completed attempt")
			}
			release()
		})
	}
}
