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

type fakeMFAProgressReader struct {
	progress storage.MFARewrapProgress
	err      error
	panicV   any
	orgID    string
}

func (f *fakeMFAProgressReader) MFARewrapProgress(_ context.Context, orgID string, _, _ []byte) (storage.MFARewrapProgress, error) {
	f.orgID = orgID
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.progress, f.err
}

func rotationHandler(t *testing.T, reader *fakeMFAProgressReader, source []byte,
	enabled bool, logs *bytes.Buffer,
) http.Handler {
	t.Helper()
	var logger *slog.Logger
	if logs == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	} else {
		logger = slog.New(slog.NewTextHandler(logs, nil))
	}
	h, err := NewMFAKeyRotationHandler(reader, bytes.Repeat([]byte{1}, 32), source, enabled, logger)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "rotation-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	protected := auth.Middleware(issuer)(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		protected.ServeHTTP(w, r)
	})
}

func TestMFAKeyRotationStatusIsOrganizationScopedAndOmitsIdentities(t *testing.T) {
	reader := &fakeMFAProgressReader{progress: storage.MFARewrapProgress{
		Phase: storage.MFARewrapActivePrevious, PreviousTOTP: 3, PreviousRecoverySets: 2}}
	handler := rotationHandler(t, reader, bytes.Repeat([]byte{2}, 32), true, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/mfa-key-rotation", nil))
	if rec.Code != http.StatusOK || reader.orgID != accountTestOrgID {
		t.Fatalf("status=%d org=%q body=%q", rec.Code, reader.orgID, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{`"scope":"organization"`, `"phase":"active_previous"`,
		`"automation_enabled":true`, `"previous_totp_remaining":3`,
		`"previous_recovery_sets_remaining":2`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, "identity") || strings.Contains(body, "user_id") {
		t.Fatalf("response exposed rotation internals: %s", body)
	}
}

func TestMFAKeyRotationSingleKeyDoesNotReadStore(t *testing.T) {
	reader := &fakeMFAProgressReader{panicV: "must-not-call"}
	handler := rotationHandler(t, reader, nil, false, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/mfa-key-rotation", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"phase":"single_key"`) {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestMFAKeyRotationFailureIsSynthetic(t *testing.T) {
	const sentinel = "rotation-secret-sentinel"
	for _, reader := range []*fakeMFAProgressReader{{err: errors.New(sentinel)}, {panicV: sentinel},
		{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapMismatch}},
		{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapPrepared, PreviousTOTP: 1}}} {
		var logs bytes.Buffer
		handler := rotationHandler(t, reader, bytes.Repeat([]byte{2}, 32), false, &logs)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/mfa-key-rotation", nil))
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(logs.String(), sentinel) ||
			strings.Contains(rec.Body.String(), sentinel) {
			t.Fatalf("status=%d logs=%q body=%q", rec.Code, logs.String(), rec.Body.String())
		}
	}
}
