package api

import (
	"net/http"
	"strings"
	"testing"
)

type singletonQueryEndpoint struct {
	name   string
	path   string
	keys   []string
	invoke func(*testing.T, string) (status, calls int)
}

func singletonQueryEndpoints() []singletonQueryEndpoint {
	return []singletonQueryEndpoint{
		{
			name: "findings", path: "/api/v1/findings", keys: []string{"limit", "before", "before_id", "server_id"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeReader{}
				return do(t, newMux(store), rawURL).Code, store.calls
			},
		},
		{
			name: "vulnerabilities", path: "/api/v1/vulnerabilities", keys: []string{"limit", "offset", "server_id", "fixed"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeVulnerabilityReader{}
				mux := http.NewServeMux()
				NewVulnerabilitiesHandler(store, discardLogger()).Register(mux)
				return do(t, mux, rawURL).Code, store.calls
			},
		},
		{
			name: "servers", path: "/api/v1/servers", keys: []string{"limit", "offset"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeAssetStore{}
				return do(t, newServersMux(store), rawURL).Code, store.listCalls
			},
		},
		{
			name: "agents", path: "/api/v1/agents", keys: []string{"limit", "offset", "server_id"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeAssetStore{}
				return do(t, newServersMux(store), rawURL).Code, store.listCalls
			},
		},
		{
			name: "commands", path: "/api/v1/commands", keys: []string{"limit", "offset", "before", "before_id", "agent_id"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeCommandReader{}
				return do(t, newCommandsReadMux(store), rawURL).Code, store.calls
			},
		},
		{
			name: "rules", path: "/api/v1/rules", keys: []string{"limit", "offset"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeSecurityRuleStore{}
				mux := http.NewServeMux()
				NewSecurityRulesHandler(store, discardLogger()).RegisterRead(mux)
				return do(t, mux, rawURL).Code, store.listCalls
			},
		},
		{
			name: "chains", path: "/api/v1/chains", keys: []string{"limit", "offset", "server_id"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeChainReader{}
				return do(t, newChainsMux(store), rawURL).Code, store.listCalls
			},
		},
		{
			name: "reports", path: "/api/v1/reports", keys: []string{"limit", "offset", "before", "before_id", "server_id", "kind"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeReportService{}
				return do(t, newReportsMux(store), rawURL).Code, store.listCalls
			},
		},
		{
			name: "recordings", path: "/api/v1/recordings", keys: []string{"limit", "offset", "before", "before_id", "server_id", "trace_key", "session_kind"},
			invoke: func(t *testing.T, rawURL string) (int, int) {
				store := &fakeRecordingStore{}
				return do(t, newRecordingsMux(store), rawURL).Code, store.listCalls
			},
		},
	}
}

func singletonQueryEndpointNamed(t *testing.T, name string) singletonQueryEndpoint {
	t.Helper()
	for _, endpoint := range singletonQueryEndpoints() {
		if endpoint.name == name {
			return endpoint
		}
	}
	t.Fatalf("unknown singleton query endpoint %q", name)
	return singletonQueryEndpoint{}
}

func TestListEndpointsRejectDuplicateSingletonQueriesBeforeStore(t *testing.T) {
	for _, endpoint := range singletonQueryEndpoints() {
		for _, key := range endpoint.keys {
			t.Run(endpoint.name+"/"+key, func(t *testing.T) {
				rawURL := endpoint.path + "?" + key + "=sentinel&" + key + "=sentinel"
				status, calls := endpoint.invoke(t, rawURL)
				if status != http.StatusBadRequest || calls != 0 {
					t.Fatalf("status/calls=%d/%d, want 400/0", status, calls)
				}
			})
		}
	}
}

func TestListSingletonQueryRejectsAllDuplicateShapes(t *testing.T) {
	endpoint := singletonQueryEndpointNamed(t, "findings")
	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "different values", query: "limit=1&limit=2"},
		{name: "two empty values", query: "limit=&limit="},
		{name: "percent decoded key", query: "li%6dit=1&limit=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, calls := endpoint.invoke(t, endpoint.path+"?"+tc.query)
			if status != http.StatusBadRequest || calls != 0 {
				t.Fatalf("status/calls=%d/%d, want 400/0", status, calls)
			}
		})
	}
}

func TestListEndpointsPreserveDeclaredMultiValueFilters(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		invoke func(*testing.T, string) (status, calls int)
	}{
		{name: "findings severity status", path: "/api/v1/findings?severity=high&severity=critical&status=open&status=resolved", invoke: singletonQueryEndpointNamed(t, "findings").invoke},
		{name: "vulnerabilities severity", path: "/api/v1/vulnerabilities?severity=high&severity=critical", invoke: singletonQueryEndpointNamed(t, "vulnerabilities").invoke},
		{name: "servers status", path: "/api/v1/servers?status=online&status=offline", invoke: singletonQueryEndpointNamed(t, "servers").invoke},
		{name: "agents status", path: "/api/v1/agents?status=online&status=offline", invoke: singletonQueryEndpointNamed(t, "agents").invoke},
		{name: "commands action status", path: "/api/v1/commands?action=block_ip&action=unblock_ip&status=pending&status=acked", invoke: singletonQueryEndpointNamed(t, "commands").invoke},
		{name: "chains severity status", path: "/api/v1/chains?severity=high&severity=critical&status=open&status=resolved", invoke: singletonQueryEndpointNamed(t, "chains").invoke},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, calls := tt.invoke(t, tt.path)
			if status != http.StatusOK || calls != 1 {
				t.Fatalf("status/calls=%d/%d, want 200/1", status, calls)
			}
		})
	}
}

func TestListEndpointsPreserveUnknownQueryCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     string
		endpoint string
	}{
		{name: "unknown duplicate", path: "/api/v1/findings?future=a&future=b", endpoint: "findings"},
		{name: "servers still ignore server_id", path: "/api/v1/servers?server_id=a&server_id=b", endpoint: "servers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := singletonQueryEndpointNamed(t, tc.endpoint)
			status, calls := endpoint.invoke(t, tc.path)
			if status != http.StatusOK || calls != 1 {
				t.Fatalf("status/calls=%d/%d, want 200/1", status, calls)
			}
		})
	}
}

func TestDuplicateSingletonQueryErrorDoesNotReflectInput(t *testing.T) {
	endpoint := singletonQueryEndpointNamed(t, "findings")
	store := &fakeReader{}
	recorder := do(t, newMux(store), endpoint.path+"?limit=secret-a&limit=secret-b")
	if recorder.Code != http.StatusBadRequest || store.calls != 0 {
		t.Fatalf("status/calls=%d/%d, want 400/0", recorder.Code, store.calls)
	}
	if got := recorder.Body.String(); got != "{\"error\":\"duplicate query parameter\"}\n" || strings.Contains(got, "secret-") {
		t.Fatalf("failure body=%q, want fixed non-reflective response", got)
	}
}
