package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

func encodedJSONRequest(method, target string, body *trackedReportBody, encodings []string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/json")
	for _, encoding := range encodings {
		req.Header.Add("Content-Encoding", encoding)
	}
	return req
}

func TestJSONWriteHandlersRejectContentEncodingBeforeBodyAndDependency(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	tests := []struct {
		name     string
		method   string
		target   string
		exercise func(*testing.T, *http.Request) (int, int, string)
	}{
		{
			name: "login", method: http.MethodPost, target: "/api/v1/auth/login",
			exercise: func(t *testing.T, req *http.Request) (int, int, string) {
				users := &fakeAccountReader{err: storage.ErrNotFound}
				h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()))
				h.admission = newLoginAdmission(maxConcurrentLoginWork)
				mux := http.NewServeMux()
				h.Register(mux)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				return rec.Code, users.calls, rec.Body.String()
			},
		},
		{
			name: "command", method: http.MethodPost, target: "/api/v1/commands",
			exercise: func(_ *testing.T, req *http.Request) (int, int, string) {
				store := &fakeCommandStore{}
				rec := httptest.NewRecorder()
				newCommandsMux(store).ServeHTTP(rec, req)
				return rec.Code, store.calls, rec.Body.String()
			},
		},
		{
			name: "alert policy", method: http.MethodPut, target: "/api/v1/alert-channels/telegram",
			exercise: func(_ *testing.T, req *http.Request) (int, int, string) {
				store := &fakeAlertPolicyStore{}
				rec := httptest.NewRecorder()
				newAlertPolicyMux(store).ServeHTTP(rec, req)
				return rec.Code, store.upsertCalls, rec.Body.String()
			},
		},
		{
			name: "create rule", method: http.MethodPost, target: "/api/v1/rules",
			exercise: func(_ *testing.T, req *http.Request) (int, int, string) {
				store := &fakeSecurityRuleStore{}
				mux := http.NewServeMux()
				NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				return rec.Code, store.createCalls, rec.Body.String()
			},
		},
		{
			name: "update rule", method: http.MethodPut, target: "/api/v1/rules/" + ruleID,
			exercise: func(_ *testing.T, req *http.Request) (int, int, string) {
				store := &fakeSecurityRuleStore{}
				mux := http.NewServeMux()
				NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				return rec.Code, store.updateCalls, rec.Body.String()
			},
		},
		{
			name: "report", method: http.MethodPost, target: "/api/v1/reports",
			exercise: func(_ *testing.T, req *http.Request) (int, int, string) {
				service := &fakeReportService{}
				rec := httptest.NewRecorder()
				newReportsMux(service).ServeHTTP(rec, req)
				return rec.Code, service.genCalls, rec.Body.String()
			},
		},
	}

	encodings := []struct {
		name   string
		values []string
	}{
		{name: "empty", values: []string{""}},
		{name: "identity", values: []string{"identity"}},
		{name: "gzip", values: []string{"gzip"}},
		{name: "gzip case variant", values: []string{"GZip"}},
		{name: "brotli", values: []string{"br"}},
		{name: "deflate", values: []string{"deflate"}},
		{name: "comma combined", values: []string{"gzip, br"}},
		{name: "duplicate same", values: []string{"gzip", "gzip"}},
		{name: "duplicate mixed", values: []string{"gzip", "identity"}},
	}

	for _, endpoint := range tests {
		for _, encoding := range encodings {
			t.Run(endpoint.name+"/"+encoding.name, func(t *testing.T) {
				body := &trackedReportBody{}
				req := encodedJSONRequest(endpoint.method, endpoint.target, body, encoding.values)
				status, calls, response := endpoint.exercise(t, req)
				if status != http.StatusUnsupportedMediaType || calls != 0 || body.reads.Load() != 0 {
					t.Fatalf("status/calls/reads=%d/%d/%d, want 415/0/0", status, calls, body.reads.Load())
				}
				if response != "{\"error\":\"content encoding is not supported\"}\n" {
					t.Fatalf("response=%q, want fixed content-encoding failure", response)
				}
			})
		}
	}
}

func TestContentTypePrecedesContentEncoding(t *testing.T) {
	store := &fakeCommandStore{}
	body := &trackedReportBody{}
	req := encodedJSONRequest(http.MethodPost, "/api/v1/commands", body, []string{"gzip"})
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	newCommandsMux(store).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType || store.calls != 0 || body.reads.Load() != 0 {
		t.Fatalf("status/calls/reads=%d/%d/%d, want 415/0/0", rec.Code, store.calls, body.reads.Load())
	}
	if got := rec.Body.String(); got != "{\"error\":\"content type must be application/json\"}\n" {
		t.Fatalf("response=%q, want existing content-type failure", got)
	}
}

func TestReportDuplicateQueryPrecedesContentEncoding(t *testing.T) {
	service := &fakeReportService{}
	body := &trackedReportBody{}
	req := encodedJSONRequest(http.MethodPost, "/api/v1/reports?format=html&format=html", body, []string{"gzip"})
	rec := httptest.NewRecorder()
	newReportsMux(service).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || service.genCalls != 0 || body.reads.Load() != 0 {
		t.Fatalf("status/calls/reads=%d/%d/%d, want 400/0/0", rec.Code, service.genCalls, body.reads.Load())
	}
	if got := rec.Body.String(); got != "{\"error\":\"duplicate query parameter\"}\n" {
		t.Fatalf("response=%q, want existing duplicate-query failure", got)
	}
}

func TestContentEncodingRejectionDoesNotConsumeLoginOrReportBudget(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		users := &fakeAccountReader{err: storage.ErrNotFound}
		h := NewLoginHandler(users, newTestIssuer(t), discardLogger())
		h.admission = newLoginAdmission(1)
		h.rate = newLoginRateLimiter(1, time.Hour, time.Now)
		mux := http.NewServeMux()
		h.Register(mux)

		body := &trackedReportBody{}
		rejected := encodedJSONRequest(http.MethodPost, "/api/v1/auth/login", body, []string{"gzip"})
		rejectedRec := httptest.NewRecorder()
		mux.ServeHTTP(rejectedRec, rejected)
		if rejectedRec.Code != http.StatusUnsupportedMediaType || users.calls != 0 || body.reads.Load() != 0 {
			t.Fatalf("rejected status/calls/reads=%d/%d/%d, want 415/0/0", rejectedRec.Code, users.calls, body.reads.Load())
		}

		healthy := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"wrong"}`))
		healthy.Header.Set("Content-Type", "application/json")
		healthyRec := httptest.NewRecorder()
		mux.ServeHTTP(healthyRec, healthy)
		if healthyRec.Code != http.StatusUnauthorized || users.calls != 1 {
			t.Fatalf("healthy status/calls=%d/%d, rejected encoding consumed admission or rate", healthyRec.Code, users.calls)
		}
	})

	t.Run("report", func(t *testing.T) {
		service := &fakeReportService{}
		h := NewReportsHandler(service, discardLogger())
		h.admission = newReportGenerationAdmission(1)
		h.rate = newReportGenerationRate(1, time.Hour, time.Now)
		mux := http.NewServeMux()
		h.RegisterWrite(mux)

		body := &trackedReportBody{}
		rejected := encodedJSONRequest(http.MethodPost, "/api/v1/reports", body, []string{"gzip"})
		rejectedRec := httptest.NewRecorder()
		mux.ServeHTTP(rejectedRec, rejected)
		if rejectedRec.Code != http.StatusUnsupportedMediaType || service.genCalls != 0 || body.reads.Load() != 0 {
			t.Fatalf("rejected status/calls/reads=%d/%d/%d, want 415/0/0", rejectedRec.Code, service.genCalls, body.reads.Load())
		}

		service.stored = storage.StoredReport{
			ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
			Content:    "ok",
		}
		healthy := doPost(mux, "/api/v1/reports")
		if healthy.Code != http.StatusCreated || service.genCalls != 1 {
			t.Fatalf("healthy status/calls=%d/%d, rejected encoding consumed admission or rate", healthy.Code, service.genCalls)
		}
	})
}

func TestSecurityRuleInvalidIDPrecedesContentEncoding(t *testing.T) {
	store := &fakeSecurityRuleStore{}
	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	body := &trackedReportBody{}
	req := encodedJSONRequest(http.MethodPut, "/api/v1/rules/not-a-uuid", body, []string{"gzip"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.updateCalls != 0 || body.reads.Load() != 0 {
		t.Fatalf("status/calls/reads=%d/%d/%d, want 400/0/0", rec.Code, store.updateCalls, body.reads.Load())
	}
}

func TestAlertKindPrecedesContentEncoding(t *testing.T) {
	store := &fakeAlertPolicyStore{}
	body := &trackedReportBody{}
	req := encodedJSONRequest(http.MethodPut, "/api/v1/alert-channels/not-a-kind", body, []string{"gzip"})
	rec := httptest.NewRecorder()
	newAlertPolicyMux(store).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.upsertCalls != 0 || body.reads.Load() != 0 {
		t.Fatalf("status/calls/reads=%d/%d/%d, want 400/0/0", rec.Code, store.upsertCalls, body.reads.Load())
	}
}
