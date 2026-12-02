package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeFindingWorkloadReader struct {
	value      storage.FindingWorkload
	err        error
	panicValue any
	calls      int
	orgID      string
	userID     string
}

func (f *fakeFindingWorkloadReader) GetFindingWorkload(_ context.Context, orgID, userID string) (storage.FindingWorkload, error) {
	f.calls++
	f.orgID = orgID
	f.userID = userID
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.value, f.err
}

func serveFindingWorkload(t *testing.T, reader *fakeFindingWorkloadReader) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	findings := &fakeReader{}
	h := NewFindingsHandler(findings, discardLogger()).WithWorkloadReader(reader)
	inner := http.NewServeMux()
	h.Register(inner)
	h.RegisterWorkload(inner)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleViewer))(inner))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/findings/workload", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if findings.calls != 0 {
		t.Fatalf("literal workload route called generic finding reader %d times", findings.calls)
	}
	return rec
}

func TestFindingWorkloadUsesVerifiedClaimsAndAtomicJSON(t *testing.T) {
	reader := &fakeFindingWorkloadReader{value: storage.FindingWorkload{MyActive: 17, UnassignedActive: 23}}
	rec := serveFindingWorkload(t, reader)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if reader.calls != 1 || reader.orgID != tenantOrgA || reader.userID != loginTestUserID {
		t.Fatalf("reader = calls:%d org:%q user:%q", reader.calls, reader.orgID, reader.userID)
	}
	var got findingWorkloadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.MyActive != 17 || got.UnassignedActive != 23 {
		t.Fatalf("response = %#v", got)
	}
	if rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("headers = %#v", rec.Header())
	}
}

func TestFindingWorkloadRequiresClaimsBeforeStore(t *testing.T) {
	reader := &fakeFindingWorkloadReader{}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithWorkloadReader(reader)
	mux := http.NewServeMux()
	h.RegisterWorkload(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/findings/workload", nil))
	if rec.Code != http.StatusUnauthorized || reader.calls != 0 {
		t.Fatalf("status/calls = %d/%d", rec.Code, reader.calls)
	}
}

func TestFindingWorkloadIsNotMountedByGenericDevRegistration(t *testing.T) {
	reader := &fakeFindingWorkloadReader{}
	findings := &fakeReader{}
	h := NewFindingsHandler(findings, discardLogger()).WithWorkloadReader(reader)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/findings/workload", nil))
	if rec.Code != http.StatusBadRequest || reader.calls != 0 || findings.calls != 0 {
		t.Fatalf("status/workload/finding calls = %d/%d/%d", rec.Code, reader.calls, findings.calls)
	}
}

func TestFindingWorkloadRejectsDependencyFailuresAndInvalidSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reader *fakeFindingWorkloadReader
	}{
		{name: "error", reader: &fakeFindingWorkloadReader{err: errors.New("secret store error")}},
		{name: "panic", reader: &fakeFindingWorkloadReader{panicValue: "secret panic"}},
		{name: "negative", reader: &fakeFindingWorkloadReader{value: storage.FindingWorkload{MyActive: -1}}},
		{name: "overflow", reader: &fakeFindingWorkloadReader{value: storage.FindingWorkload{UnassignedActive: storage.MaxFindingWorkloadCount + 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveFindingWorkload(t, tc.reader)
			if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Length") != "" {
				t.Fatalf("status/headers = %d/%#v", rec.Code, rec.Header())
			}
			if body := rec.Body.String(); body == "" || body == "secret store error" || body == "secret panic" {
				t.Fatalf("unsafe body %q", body)
			}
		})
	}
}
