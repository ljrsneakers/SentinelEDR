package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

func validVulnerabilityForAPI() storage.Vulnerability {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	return storage.Vulnerability{
		ID: "11111111-1111-4111-8111-111111111111", ServerID: "22222222-2222-4222-8222-222222222222",
		Source: "osv", AdvisoryID: "DSA-1", Category: "system", Component: "openssl",
		Version: "3.0.1", Severity: "high", Detail: map[string]any{"summary": "issue"},
		CreatedAt: now, LastSeenAt: now,
	}
}

type fakeVulnerabilityReader struct {
	items      []storage.Vulnerability
	query      storage.VulnerabilityQuery
	err        error
	panicValue any
	calls      int
}

func (f *fakeVulnerabilityReader) ListVulnerabilities(_ context.Context, query storage.VulnerabilityQuery) ([]storage.Vulnerability, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.query = query
	return f.items, f.err
}

func TestListVulnerabilitiesDefaultsToActiveTenantScope(t *testing.T) {
	reader := &fakeVulnerabilityReader{items: []storage.Vulnerability{validVulnerabilityForAPI()}}
	handler := NewVulnerabilitiesHandler(reader, nil)
	mux := http.NewServeMux()
	handler.Register(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?severity=high&limit=25", nil)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	if reader.query.OrgID != storage.DefaultOrgID || reader.query.Fixed == nil || *reader.query.Fixed {
		t.Fatalf("query=%#v, want default org and fixed=false", reader.query)
	}
	if reader.query.Limit != 25 || len(reader.query.Severity) != 1 || reader.query.Severity[0] != "high" {
		t.Fatalf("query=%#v", reader.query)
	}
	var body vulnerabilityListResponse
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || body.Limit != 25 {
		t.Fatalf("body=%#v", body)
	}
}

func TestListVulnerabilitiesFixedAllAndValidation(t *testing.T) {
	reader := &fakeVulnerabilityReader{}
	handler := NewVulnerabilitiesHandler(reader, nil)
	mux := http.NewServeMux()
	handler.Register(mux)

	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?fixed=all", nil))
	if res.Code != http.StatusOK || reader.query.Fixed != nil {
		t.Fatalf("status=%d fixed=%v", res.Code, reader.query.Fixed)
	}

	res = httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?fixed=maybe", nil))
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", res.Code)
	}
}

func TestListVulnerabilitiesRejectsMalformedStorePageBeforeWritingSuccess(t *testing.T) {
	first := validVulnerabilityForAPI()
	second := validVulnerabilityForAPI()
	second.ID = "33333333-3333-4333-8333-333333333333"
	second.Source = "SENTINEL\n"
	reader := &fakeVulnerabilityReader{items: []storage.Vulnerability{first, second}}
	handler := NewVulnerabilitiesHandler(reader, nil)
	mux := http.NewServeMux()
	handler.Register(mux)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities", nil))
	if res.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) || bytes.Contains(res.Body.Bytes(), []byte("SENTINEL")) {
		t.Fatalf("partial or secret response: %q", res.Body.String())
	}
}

func TestListVulnerabilitiesRejectsDuplicateOrUnorderedStorePage(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	first := validVulnerabilityForAPI()
	first.ID = "11111111-1111-4111-8111-111111111111"
	second := validVulnerabilityForAPI()
	second.ID = "22222222-2222-4222-8222-222222222222"

	tests := map[string][]storage.Vulnerability{
		"duplicate": {first, first},
		"ascending id": {
			first,
			second,
		},
		"ascending time": {
			func() storage.Vulnerability {
				item := second
				item.CreatedAt = now.Add(-2 * time.Second)
				item.LastSeenAt = now.Add(-time.Second)
				return item
			}(),
			first,
		},
	}
	for name, items := range tests {
		t.Run(name, func(t *testing.T) {
			reader := &fakeVulnerabilityReader{items: items}
			handler := NewVulnerabilitiesHandler(reader, nil)
			mux := http.NewServeMux()
			handler.Register(mux)
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities", nil))
			if res.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
			if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) ||
				bytes.Contains(res.Body.Bytes(), []byte(first.ID)) ||
				bytes.Contains(res.Body.Bytes(), []byte(second.ID)) {
				t.Fatalf("partial response: %q", res.Body.String())
			}
		})
	}
}

func TestListVulnerabilitiesRejectsOverLimitStorePage(t *testing.T) {
	item := validVulnerabilityForAPI()
	items := make([]storage.Vulnerability, storage.MaxVulnerabilityLimit+1)
	for i := range items {
		items[i] = item
	}
	reader := &fakeVulnerabilityReader{items: items}
	handler := NewVulnerabilitiesHandler(reader, nil)
	mux := http.NewServeMux()
	handler.Register(mux)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?limit=999", nil))
	if res.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestCloneVulnerabilityListDeepCopiesAliases(t *testing.T) {
	item := validVulnerabilityForAPI()
	aliases := []string{"CVE-1"}
	item.Detail = map[string]any{"summary": "issue", "aliases": aliases}
	cloned := cloneVulnerabilityList([]storage.Vulnerability{item})
	aliases[0] = "mutated"
	item.Detail["summary"] = "mutated"
	gotAliases, ok := cloned[0].Detail["aliases"].([]string)
	if !ok || gotAliases[0] != "CVE-1" || cloned[0].Detail["summary"] != "issue" {
		t.Fatalf("clone=%#v", cloned[0].Detail)
	}
}

func TestVulnerabilityListJSONBufferExactBoundary(t *testing.T) {
	var exact vulnerabilityListJSONBuffer
	if n, err := exact.Write(make([]byte, maxVulnerabilityListJSONBytes)); err != nil || n != maxVulnerabilityListJSONBytes {
		t.Fatalf("exact write n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); err != errVulnerabilityListResponseTooLarge || n != 0 {
		t.Fatalf("overflow n=%d err=%v", n, err)
	}
}

func TestWriteBoundedVulnerabilityListJSONIsAtomic(t *testing.T) {
	response := vulnerabilityListResponse{
		Items: []storage.Vulnerability{{Source: string(bytes.Repeat([]byte{'x'}, maxVulnerabilityListJSONBytes))}},
	}
	res := httptest.NewRecorder()
	if err := writeBoundedVulnerabilityListJSON(res, response); err != errVulnerabilityListResponseTooLarge {
		t.Fatalf("err=%v", err)
	}
	if res.Body.Len() != 0 || res.Header().Get("Content-Type") != "" {
		t.Fatalf("body=%d headers=%v", res.Body.Len(), res.Header())
	}
}
