package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

const apiSelectorUUID = "12345678-1234-4abc-8def-1234567890ab"

func TestNormalizeUUIDSelector(t *testing.T) {
	t.Parallel()
	upper := strings.ToUpper(apiSelectorUUID)
	for _, tt := range []struct {
		name     string
		raw      string
		optional bool
		want     string
		ok       bool
	}{
		{name: "canonical", raw: apiSelectorUUID, want: apiSelectorUUID, ok: true},
		{name: "uppercase and spaces", raw: "  " + upper + "  ", want: apiSelectorUUID, ok: true},
		{name: "empty optional", optional: true, ok: true},
		{name: "empty required"},
		{name: "brace", raw: "{" + apiSelectorUUID + "}"},
		{name: "compact", raw: strings.ReplaceAll(apiSelectorUUID, "-", "")},
		{name: "bad hex", raw: "12345678-1234-4abc-8def-1234567890ag"},
		{name: "trailing data", raw: apiSelectorUUID + "sentinel"},
		{name: "extra hyphen keeps required positions", raw: "12345678---34-4abc-8def-1234567890ab"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := normalizeUUIDSelector(tt.raw, tt.optional)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("normalizeUUIDSelector()=(%q,%v), want (%q,%v)", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestUUIDSelectorQueriesRejectBeforeDependency(t *testing.T) {
	t.Parallel()
	type route struct {
		name string
		run  func(string) (int, int, string)
	}
	routes := []route{
		{name: "findings server", run: func(raw string) (int, int, string) {
			fake := &fakeReader{}
			res := do(t, newMux(fake), "/api/v1/findings?server_id="+url.QueryEscape(raw))
			return res.Code, fake.calls, fake.lastQuery.ServerID
		}},
		{name: "vulnerabilities server", run: func(raw string) (int, int, string) {
			fake := &fakeVulnerabilityReader{}
			mux := http.NewServeMux()
			NewVulnerabilitiesHandler(fake, discardLogger()).Register(mux)
			res := do(t, mux, "/api/v1/vulnerabilities?server_id="+url.QueryEscape(raw))
			return res.Code, fake.calls, fake.query.ServerID
		}},
		{name: "agents server", run: func(raw string) (int, int, string) {
			fake := &fakeAssetStore{}
			res := do(t, newServersMux(fake), "/api/v1/agents?server_id="+url.QueryEscape(raw))
			return res.Code, fake.listCalls, fake.lastQuery.ServerID
		}},
		{name: "chains server", run: func(raw string) (int, int, string) {
			fake := &fakeChainReader{}
			res := do(t, newChainsMux(fake), "/api/v1/chains?server_id="+url.QueryEscape(raw))
			return res.Code, fake.listCalls, fake.lastQuery.ServerID
		}},
		{name: "recordings server", run: func(raw string) (int, int, string) {
			fake := &fakeRecordingStore{}
			res := do(t, newRecordingsMux(fake), "/api/v1/recordings?server_id="+url.QueryEscape(raw))
			return res.Code, fake.listCalls, fake.gotQuery.ServerID
		}},
		{name: "commands agent", run: func(raw string) (int, int, string) {
			fake := &fakeCommandReader{}
			res := do(t, newCommandsReadMux(fake), "/api/v1/commands?agent_id="+url.QueryEscape(raw))
			return res.Code, fake.calls, fake.lastQuery.AgentID
		}},
	}
	badValues := []string{
		"not-a-uuid",
		"{" + apiSelectorUUID + "}",
		strings.ReplaceAll(apiSelectorUUID, "-", ""),
		"12345678-1234-4abc-8def-1234567890ag",
		"12345678---34-4abc-8def-1234567890ab",
	}
	for _, route := range routes {
		route := route
		t.Run(route.name, func(t *testing.T) {
			for _, bad := range badValues {
				code, calls, _ := route.run(bad)
				if code != http.StatusBadRequest || calls != 0 {
					t.Fatalf("selector=%q status=%d calls=%d, want 400/0", bad, code, calls)
				}
			}
			code, calls, got := route.run(strings.ToUpper(apiSelectorUUID))
			if code != http.StatusOK || calls != 1 || got != apiSelectorUUID {
				t.Fatalf("uppercase status=%d calls=%d selector=%q", code, calls, got)
			}
			code, calls, got = route.run("")
			if code != http.StatusOK || calls != 1 || got != "" {
				t.Fatalf("empty status=%d calls=%d selector=%q", code, calls, got)
			}
		})
	}
}

func TestUUIDSelectorPathsRejectBeforeDependency(t *testing.T) {
	t.Parallel()
	type route struct {
		name string
		run  func(string) (int, int, string)
	}
	routes := []route{
		{name: "server detail", run: func(raw string) (int, int, string) {
			fake := &fakeAssetStore{getErr: storage.ErrNotFound}
			res := do(t, newServersMux(fake), "/api/v1/servers/"+raw)
			return res.Code, fake.getCalls, fake.lastGetID
		}},
		{name: "chain detail", run: func(raw string) (int, int, string) {
			fake := &fakeChainReader{getErr: storage.ErrNotFound}
			res := do(t, newChainsMux(fake), "/api/v1/chains/"+raw)
			return res.Code, fake.getCalls, fake.lastChainID
		}},
		{name: "recording detail", run: func(raw string) (int, int, string) {
			fake := &fakeRecordingStore{getErr: storage.ErrNotFound}
			res := do(t, newRecordingsMux(fake), "/api/v1/recordings/"+raw)
			return res.Code, fake.getCalls, fake.gotID
		}},
		{name: "recording replay", run: func(raw string) (int, int, string) {
			fake := &fakeRecordingStore{getErr: storage.ErrNotFound}
			res := do(t, newRecordingsMux(fake), "/api/v1/recordings/"+raw+"/replay")
			return res.Code, fake.getCalls, fake.gotID
		}},
		{name: "report detail", run: func(raw string) (int, int, string) {
			fake := &fakeReportService{getErr: storage.ErrNotFound}
			res := do(t, newReportsMux(fake), "/api/v1/reports/"+raw)
			return res.Code, fake.getCalls, fake.gotID
		}},
		{name: "report raw", run: func(raw string) (int, int, string) {
			fake := &fakeReportService{getErr: storage.ErrNotFound}
			res := do(t, newReportsMux(fake), "/api/v1/reports/"+raw+"/raw")
			return res.Code, fake.getCalls, fake.gotID
		}},
	}
	badValues := []string{
		"not-a-uuid",
		"%7B" + apiSelectorUUID + "%7D",
		strings.ReplaceAll(apiSelectorUUID, "-", ""),
		"12345678-1234-4abc-8def-1234567890ag",
		"12345678---34-4abc-8def-1234567890ab",
	}
	for _, route := range routes {
		route := route
		t.Run(route.name, func(t *testing.T) {
			for _, bad := range badValues {
				code, calls, _ := route.run(bad)
				if code != http.StatusBadRequest || calls != 0 {
					t.Fatalf("selector=%q status=%d calls=%d, want 400/0", bad, code, calls)
				}
			}
			code, calls, got := route.run(strings.ToUpper(apiSelectorUUID))
			if code != http.StatusNotFound || calls != 1 || got != apiSelectorUUID {
				t.Fatalf("uppercase status=%d calls=%d selector=%q", code, calls, got)
			}
		})
	}
}

func TestServersListStillIgnoresServerIDSelector(t *testing.T) {
	t.Parallel()
	fake := &fakeAssetStore{}
	res := do(t, newServersMux(fake), "/api/v1/servers?server_id=not-a-uuid")
	if res.Code != http.StatusOK || fake.listCalls != 1 || fake.lastQuery.ServerID != "not-a-uuid" {
		t.Fatalf("status=%d calls=%d selector=%q", res.Code, fake.listCalls, fake.lastQuery.ServerID)
	}
}

func TestUUIDSelectorErrorDoesNotEchoInput(t *testing.T) {
	t.Parallel()
	const sentinel = "12345678-1234-4abc-8def-secret-sentinel"
	fake := &fakeCommandReader{}
	res := do(t, newCommandsReadMux(fake), "/api/v1/commands?agent_id="+url.QueryEscape(sentinel))
	if res.Code != http.StatusBadRequest || fake.calls != 0 || strings.Contains(res.Body.String(), sentinel) {
		t.Fatalf("status=%d calls=%d body=%q", res.Code, fake.calls, res.Body.String())
	}
}

func TestUUIDSelectorPathDoesNotCommitSuccessHeaders(t *testing.T) {
	t.Parallel()
	fake := &fakeReportService{}
	res := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/not-a-uuid", nil)
	newReportsMux(fake).ServeHTTP(res, req)
	if res.Code != http.StatusBadRequest || fake.getCalls != 0 || res.Header().Get("Content-Length") != "" {
		t.Fatalf("status=%d calls=%d headers=%v", res.Code, fake.getCalls, res.Header())
	}
}
