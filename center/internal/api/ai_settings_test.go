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

	"github.com/sentineledr/center/internal/analysis/aiconfig"
	"github.com/sentineledr/center/internal/auth"
)

type fakeAISettingsService struct {
	update              aiconfig.Update
	calls               int
	actor               string
	err                 error
	testCalls           int
	testExpectedVersion int64
	testResult          aiconfig.ConnectionTestResult
	testErr             error
}

func (s *fakeAISettingsService) TestConnection(_ context.Context, _ string, expectedVersion int64) (aiconfig.ConnectionTestResult, error) {
	s.testCalls++
	s.testExpectedVersion = expectedVersion
	if s.testErr != nil {
		return aiconfig.ConnectionTestResult{}, s.testErr
	}
	if s.testResult.Status == "" {
		return aiconfig.ConnectionTestResult{Status: "ok", TestedVersion: expectedVersion}, nil
	}
	return s.testResult, nil
}

func (s *fakeAISettingsService) Settings(_ context.Context, _ string) (aiconfig.View, error) {
	return aiconfig.View{Enabled: true, Provider: "deepseek", HasAPIKey: true, Source: "database"}, nil
}

func (s *fakeAISettingsService) Update(_ context.Context, _, actor string, update aiconfig.Update) (aiconfig.View, error) {
	s.calls++
	s.actor = actor
	s.update = update
	if s.err != nil {
		return aiconfig.View{}, s.err
	}
	return aiconfig.View{Enabled: update.Enabled, Provider: update.Provider, Model: update.Model,
		Endpoint: update.Endpoint, HasAPIKey: update.APIKey != nil && *update.APIKey != "",
		Source: "database", Version: update.ExpectedVersion + 1,
		UpdatedAt: time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)}, nil
}

func TestAISettingsUpdateTreatsAPIKeyAsWriteOnly(t *testing.T) {
	service := &fakeAISettingsService{}
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewAISettingsHandler(service, slog.New(slog.NewTextHandler(io.Discard, nil))).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole("admin")(mux))
	secret := "sk-secret-never-returned"
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/ai", strings.NewReader(
		`{"enabled":true,"provider":"deepseek","model":"deepseek-chat","endpoint":"","api_key":"`+secret+`","expected_version":0}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || service.calls != 1 || service.actor != accountTestUserID ||
		service.update.ExpectedVersion != 0 || service.update.APIKey == nil || *service.update.APIKey != secret {
		t.Fatalf("status=%d calls=%d update=%#v body=%q", rec.Code, service.calls, service.update, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "cipher") {
		t.Fatalf("response leaked secret material: %q", rec.Body.String())
	}
}

func TestAISettingsRejectsDuplicateKeysBeforeService(t *testing.T) {
	service := &fakeAISettingsService{}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	mux := http.NewServeMux()
	NewAISettingsHandler(service, nil).Register(mux)
	handler := auth.Middleware(issuer)(mux)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/ai", strings.NewReader(
		`{"enabled":true,"enabled":false,"provider":"none","model":"","endpoint":"","expected_version":0}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || service.calls != 0 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, service.calls, rec.Body.String())
	}
}

func TestAISettingsRequiresVersionAndMapsConflicts(t *testing.T) {
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	serve := func(service *fakeAISettingsService, body string) *httptest.ResponseRecorder {
		t.Helper()
		mux := http.NewServeMux()
		NewAISettingsHandler(service, nil).Register(mux)
		handler := auth.Middleware(issuer)(mux)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/ai", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	missing := &fakeAISettingsService{}
	rec := serve(missing, `{"enabled":false,"provider":"none","model":"","endpoint":""}`)
	if rec.Code != http.StatusBadRequest || missing.calls != 0 {
		t.Fatalf("missing version status=%d calls=%d body=%s", rec.Code, missing.calls, rec.Body.String())
	}

	conflict := &fakeAISettingsService{err: aiconfig.ErrVersionConflict}
	rec = serve(conflict, `{"enabled":false,"provider":"none","model":"","endpoint":"","expected_version":7}`)
	if rec.Code != http.StatusConflict || conflict.calls != 1 || strings.Contains(rec.Body.String(), "7") {
		t.Fatalf("conflict status=%d calls=%d body=%s", rec.Code, conflict.calls, rec.Body.String())
	}
}

func TestAIConnectionTestUsesOnlyExpectedSavedVersion(t *testing.T) {
	service := &fakeAISettingsService{}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	mux := http.NewServeMux()
	h := NewAISettingsHandler(service, nil)
	h.connectionAdmission = newAIConnectionAdmission(4, time.Now)
	h.Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole("admin")(mux))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/test", strings.NewReader(`{"expected_version":7}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || service.testCalls != 1 || service.testExpectedVersion != 7 ||
		rec.Body.String() != "{\"status\":\"ok\",\"tested_version\":7}\n" {
		t.Fatalf("status=%d calls=%d version=%d body=%q", rec.Code, service.testCalls,
			service.testExpectedVersion, rec.Body.String())
	}
	for _, forbidden := range []string{"provider", "model", "endpoint", "api_key", "prompt"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("response exposed %s: %q", forbidden, rec.Body.String())
		}
	}
}

func TestAIConnectionTestRejectsUntrustedBodiesBeforeService(t *testing.T) {
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	tests := []string{
		`{}`,
		`{"expected_version":0}`,
		`{"expected_version":1,"expected_version":1}`,
		`{"expected_version":1,"api_key":"browser-secret"}`,
		`{"expected_version":1} {"expected_version":1}`,
	}
	for _, body := range tests {
		service := &fakeAISettingsService{}
		mux := http.NewServeMux()
		h := NewAISettingsHandler(service, nil)
		h.connectionAdmission = newAIConnectionAdmission(4, time.Now)
		h.Register(mux)
		handler := auth.Middleware(issuer)(mux)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/test", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || service.testCalls != 0 || strings.Contains(rec.Body.String(), "browser-secret") {
			t.Fatalf("body=%q status=%d calls=%d response=%q", body, rec.Code, service.testCalls, rec.Body.String())
		}
	}
}

func TestAIConnectionTestMapsFailuresWithoutLeakingDependencyText(t *testing.T) {
	const secret = "provider-secret-response"
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	tests := []struct {
		err  error
		code int
		body string
	}{
		{err: aiconfig.ErrVersionConflict, code: http.StatusConflict, body: "AI settings were changed"},
		{err: aiconfig.ErrConnectionNotTestable, code: http.StatusConflict, body: "saved AI settings are not testable"},
		{err: errors.New(secret), code: http.StatusServiceUnavailable, body: "AI connection test failed"},
	}
	for _, tt := range tests {
		service := &fakeAISettingsService{testErr: tt.err}
		var logs strings.Builder
		mux := http.NewServeMux()
		h := NewAISettingsHandler(service, slog.New(slog.NewTextHandler(&logs, nil)))
		h.connectionAdmission = newAIConnectionAdmission(4, time.Now)
		h.Register(mux)
		handler := auth.Middleware(issuer)(mux)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/test", strings.NewReader(`{"expected_version":1}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tt.code || !strings.Contains(rec.Body.String(), tt.body) ||
			strings.Contains(rec.Body.String(), secret) || strings.Contains(logs.String(), secret) {
			t.Fatalf("status=%d body=%q logs=%q", rec.Code, rec.Body.String(), logs.String())
		}
	}
}

func TestAIConnectionTestCooldownRejectsBeforeSecondProviderCall(t *testing.T) {
	now := time.Date(2026, 8, 26, 1, 2, 3, 0, time.UTC)
	service := &fakeAISettingsService{}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	mux := http.NewServeMux()
	h := NewAISettingsHandler(service, nil)
	h.connectionAdmission = newAIConnectionAdmission(4, func() time.Time { return now })
	h.Register(mux)
	handler := auth.Middleware(issuer)(mux)
	serve := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/test", strings.NewReader(`{"expected_version":1}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if first := serve(); first.Code != http.StatusOK {
		t.Fatalf("first status=%d body=%q", first.Code, first.Body.String())
	}
	second := serve()
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") != aiConnectionTestRetryAfter ||
		service.testCalls != 1 {
		t.Fatalf("second status=%d retry=%q calls=%d body=%q", second.Code,
			second.Header().Get("Retry-After"), service.testCalls, second.Body.String())
	}
}

func TestAIConnectionTestRoleGuardRejectsViewer(t *testing.T) {
	service := &fakeAISettingsService{}
	issuer, _ := auth.NewIssuer(bytes.Repeat([]byte("a"), 32), time.Hour, "ai-settings-test")
	token, _, _ := issuer.Issue(accountTestUserID, accountTestOrgID, "viewer", 1)
	mux := http.NewServeMux()
	h := NewAISettingsHandler(service, nil)
	h.connectionAdmission = newAIConnectionAdmission(4, time.Now)
	h.Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole("admin")(mux))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/test", strings.NewReader(`{"expected_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || service.testCalls != 0 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, service.testCalls, rec.Body.String())
	}
}
