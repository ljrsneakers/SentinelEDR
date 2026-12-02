package api

// ServersHandler 的 HTTP 层测试。复用 findings_test.go 里已定义的 discardLogger 与 do
// (同包),仅新增一个实现 storage.AssetReader 的伪 store 与专用 mux 构造器。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// fakeAssetStore 是 storage.AssetReader 的测试替身:记录收到的查询,返回预设结果或错误。
type fakeAssetStore struct {
	servers       []storage.Server
	agents        []storage.Agent
	server        storage.Server
	agent         storage.Agent
	getErr        error
	getAgentErr   error
	listErr       error
	panicValue    any
	listCalls     int
	getCalls      int
	getAgentCalls int

	lastQuery         storage.AssetQuery
	lastGetOrgID      string // 记录 GetServer 收到的 org，供租户作用域测试断言 get-by-id 隔离
	lastGetID         string
	lastGetAgentOrgID string
	lastGetAgentID    string
	called            bool
}

func (f *fakeAssetStore) ListServers(_ context.Context, q storage.AssetQuery) ([]storage.Server, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastQuery = q
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.servers, nil
}

func (f *fakeAssetStore) GetServer(_ context.Context, orgID, id string) (storage.Server, error) {
	f.getCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastGetOrgID = orgID
	f.lastGetID = id
	if f.getErr != nil {
		return storage.Server{}, f.getErr
	}
	return f.server, nil
}

func (f *fakeAssetStore) ListAgents(_ context.Context, q storage.AssetQuery) ([]storage.Agent, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastQuery = q
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.agents, nil
}

func (f *fakeAssetStore) GetAgent(_ context.Context, orgID, id string) (storage.Agent, error) {
	f.getAgentCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastGetAgentOrgID = orgID
	f.lastGetAgentID = id
	if f.getAgentErr != nil {
		return storage.Agent{}, f.getAgentErr
	}
	return f.agent, nil
}

// serversEnvelope 镜像 assetListResponse,用于在测试里解码列表响应。
type serversEnvelope struct {
	Items        []storage.Server `json:"items"`
	Count        int              `json:"count"`
	Limit        int              `json:"limit"`
	Offset       int              `json:"offset"`
	NextBefore   string           `json:"next_before"`
	NextBeforeID string           `json:"next_before_id"`
}

// newServersMux 为给定伪 store 构建被测 mux。
func newServersMux(fs *fakeAssetStore) *http.ServeMux {
	h := NewServersHandler(fs, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

func sampleServers(n int) []storage.Server {
	base := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	out := make([]storage.Server, n)
	for i := 0; i < n; i++ {
		out[i] = storage.Server{
			ID:         fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1),
			Hostname:   "host",
			Status:     "online",
			RiskScore:  10,
			AgentCount: 1,
			CreatedAt:  base.Add(-time.Duration(i) * time.Minute),
		}
	}
	return out
}

func TestServers_ListHappyPath(t *testing.T) {
	fs := &fakeAssetStore{servers: sampleServers(2)}
	rec := do(t, newServersMux(fs), "/api/v1/servers")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var resp serversEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Count != 2 || len(resp.Items) != 2 {
		t.Errorf("count = %d, len(items) = %d, want 2/2", resp.Count, len(resp.Items))
	}
	if resp.Limit != storage.DefaultAssetLimit {
		t.Errorf("limit = %d, want default %d", resp.Limit, storage.DefaultAssetLimit)
	}
	if resp.Offset != 0 {
		t.Errorf("offset = %d, want 0", resp.Offset)
	}
	// handler 在 JWT 落地前恒注入默认 org。
	if fs.lastQuery.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want %q", fs.lastQuery.OrgID, storage.DefaultOrgID)
	}
}

func TestServers_ListStatusFilterAndPaging(t *testing.T) {
	fs := &fakeAssetStore{servers: sampleServers(1)}
	rec := do(t, newServersMux(fs), "/api/v1/servers?status=online,offline&limit=17&offset=5")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	q := fs.lastQuery
	if !reflect.DeepEqual(q.Status, []string{"online", "offline"}) {
		t.Errorf("Status = %#v, want [online offline]", q.Status)
	}
	if q.Limit != 17 {
		t.Errorf("Limit = %d, want raw 17 passthrough", q.Limit)
	}
	if q.Offset != 5 {
		t.Errorf("Offset = %d, want 5", q.Offset)
	}
}

func TestServers_CompositeCursorAndNextPair(t *testing.T) {
	items := sampleServers(2)
	fs := &fakeAssetStore{servers: items}
	before := time.Date(2026, 8, 18, 8, 0, 0, 0, time.UTC)
	upperID := strings.ToUpper(items[0].ID)
	rec := do(t, newServersMux(fs), fmt.Sprintf(
		"/api/v1/servers?limit=2&before=%s&before_id=%s", before.Format(time.RFC3339Nano), upperID))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if !fs.lastQuery.Before.Equal(before) || fs.lastQuery.BeforeID != items[0].ID || fs.lastQuery.Offset != 0 {
		t.Fatalf("query cursor=%v/%q offset=%d", fs.lastQuery.Before, fs.lastQuery.BeforeID, fs.lastQuery.Offset)
	}
	var response serversEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	last := items[len(items)-1]
	if response.NextBefore != last.CreatedAt.Format(time.RFC3339Nano) || response.NextBeforeID != last.ID {
		t.Fatalf("next cursor=%q/%q", response.NextBefore, response.NextBeforeID)
	}

	fs.servers = sampleServers(1)
	rec = do(t, newServersMux(fs), "/api/v1/servers?limit=2")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "next_before") {
		t.Fatalf("short page advertised cursor: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAgents_CompositeCursorAndNextPair(t *testing.T) {
	created := time.Date(2026, 8, 18, 8, 0, 0, 0, time.UTC)
	items := []storage.Agent{
		{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web02", Status: "online", LifecycleVersion: 1, CreatedAt: created},
		{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online", LifecycleVersion: 1, CreatedAt: created},
	}
	fs := &fakeAssetStore{agents: items}
	rec := do(t, newServersMux(fs), "/api/v1/agents?limit=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var response struct {
		NextBefore   string `json:"next_before"`
		NextBeforeID string `json:"next_before_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.NextBefore != created.Format(time.RFC3339Nano) || response.NextBeforeID != items[1].ID {
		t.Fatalf("next cursor=%q/%q", response.NextBefore, response.NextBeforeID)
	}
}

func TestServers_EmptyResultIsArrayNotNull(t *testing.T) {
	fs := &fakeAssetStore{servers: nil}
	rec := do(t, newServersMux(fs), "/api/v1/servers")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got := string(raw["items"]); got != "[]" {
		t.Errorf("items = %s, want []", got)
	}
}

func TestServers_BadRequests(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"invalid status", "/api/v1/servers?status=bogus"},
		{"invalid status within csv", "/api/v1/servers?status=online,bogus"},
		{"invalid limit", "/api/v1/servers?limit=abc"},
		{"invalid offset", "/api/v1/servers?offset=xyz"},
		{"half cursor time", "/api/v1/servers?before=2026-08-18T08:00:00Z"},
		{"half cursor id", "/api/v1/servers?before_id=11111111-1111-4111-8111-111111111111"},
		{"invalid cursor time", "/api/v1/servers?before=bad&before_id=11111111-1111-4111-8111-111111111111"},
		{"invalid cursor id", "/api/v1/servers?before=2026-08-18T08:00:00Z&before_id=bad"},
		{"cursor with explicit zero offset", "/api/v1/servers?before=2026-08-18T08:00:00Z&before_id=11111111-1111-4111-8111-111111111111&offset=0"},
		{"duplicate cursor", "/api/v1/servers?before=2026-08-18T08:00:00Z&before=2026-08-18T07:00:00Z&before_id=11111111-1111-4111-8111-111111111111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeAssetStore{servers: sampleServers(1)}
			rec := do(t, newServersMux(fs), tt.url)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if fs.called {
				t.Error("store should not be called on a validation failure")
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if body["error"] == "" {
				t.Errorf("expected non-empty error message, got %v", body)
			}
		})
	}
}

func TestServers_ListAgents(t *testing.T) {
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	fs := &fakeAssetStore{agents: []storage.Agent{
		{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online", LifecycleVersion: 1, CreatedAt: created},
		{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ServerID: "22222222-2222-4222-8222-222222222222", Hostname: "db01", Status: "enrolling", LifecycleVersion: 1, CreatedAt: created.Add(-time.Minute)},
	}}
	rec := do(t, newServersMux(fs), "/api/v1/agents?status=online")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	// agents 端点复用同一信封;这里只断言条数与状态过滤透传。
	var resp struct {
		Items []storage.Agent `json:"items"`
		Count int             `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Count != 2 || len(resp.Items) != 2 {
		t.Errorf("count = %d, len(items) = %d, want 2/2", resp.Count, len(resp.Items))
	}
	if !reflect.DeepEqual(fs.lastQuery.Status, []string{"online"}) {
		t.Errorf("Status = %#v, want [online]", fs.lastQuery.Status)
	}
}

func TestServers_ListAgentsServerFilter(t *testing.T) {
	// parseAssetQuery 必须把 ?server_id= 透传进 AssetQuery.ServerID(仅 agents 端点消费),
	// 让 store 层据此把探针约束到单台服务器,避免全局窗口截断漏掉本机探针(M2.6t 修复 #3)。
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	fs := &fakeAssetStore{agents: []storage.Agent{
		{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online", LifecycleVersion: 1, CreatedAt: created},
	}}
	rec := do(t, newServersMux(fs), "/api/v1/agents?server_id=11111111-1111-4111-8111-111111111111")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if fs.lastQuery.ServerID != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("ServerID = %q, want canonical passthrough", fs.lastQuery.ServerID)
	}
}

func TestAgents_GetHit(t *testing.T) {
	agent := validAPIAssetAgent()
	fs := &fakeAssetStore{agent: agent}
	rec := do(t, newServersMux(fs), "/api/v1/agents/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var got storage.Agent
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.ID != agent.ID || got.ServerID != agent.ServerID || got.LifecycleVersion != 1 {
		t.Fatalf("agent = %+v", got)
	}
	if fs.lastGetAgentOrgID != storage.DefaultOrgID || fs.lastGetAgentID != agent.ID {
		t.Fatalf("GetAgent scope/id = %q/%q", fs.lastGetAgentOrgID, fs.lastGetAgentID)
	}
}

func TestAgents_GetNotFound(t *testing.T) {
	fs := &fakeAssetStore{getAgentErr: storage.ErrNotFound}
	rec := do(t, newServersMux(fs), "/api/v1/agents/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "agent not found") {
		t.Fatalf("status/body = %d/%s, want 404", rec.Code, rec.Body.String())
	}
}

func TestAgents_GetRejectsInvalidSelectorBeforeStore(t *testing.T) {
	fs := &fakeAssetStore{}
	rec := do(t, newServersMux(fs), "/api/v1/agents/not-an-id")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if fs.getAgentCalls != 0 || fs.called {
		t.Fatal("invalid selector reached Store")
	}
}

func TestServers_ListServersIgnoresServerFilter(t *testing.T) {
	// servers 列表与 agents 共用 parseAssetQuery,故 ServerID 仍会被解析进 query;但 servers
	// 端点(及其 store)刻意忽略它 —— 这里断言解析不报错、正常返回,守住"共用解析、各取所需"。
	fs := &fakeAssetStore{servers: sampleServers(1)}
	rec := do(t, newServersMux(fs), "/api/v1/servers?server_id=s1")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	// 解析层无条件填充 ServerID(消费与否由端点决定);这里只确认它被解析,不影响 servers 列表。
	if fs.lastQuery.ServerID != "s1" {
		t.Errorf("ServerID = %q, want parsed %q", fs.lastQuery.ServerID, "s1")
	}
}

func TestServers_GetHit(t *testing.T) {
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	fs := &fakeAssetStore{server: storage.Server{
		ID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online", AgentCount: 1, CreatedAt: created,
	}}
	rec := do(t, newServersMux(fs), "/api/v1/servers/11111111-1111-4111-8111-111111111111")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var got storage.Server
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.ID != "11111111-1111-4111-8111-111111111111" || got.Hostname != "web01" || got.AgentCount != 1 {
		t.Errorf("server = %+v", got)
	}
}

func TestServers_GetNotFound(t *testing.T) {
	fs := &fakeAssetStore{getErr: storage.ErrNotFound}
	rec := do(t, newServersMux(fs), "/api/v1/servers/22222222-2222-4222-8222-222222222222")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if body["error"] == "" {
		t.Errorf("expected non-empty error message, got %v", body)
	}
}

func TestServers_MethodNotAllowed(t *testing.T) {
	fs := &fakeAssetStore{servers: sampleServers(1)}
	mux := newServersMux(fs)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
	if fs.called {
		t.Error("store should not be called for a rejected method")
	}
}

func TestServers_RejectInvalidStoreSuccessWithoutPartial200(t *testing.T) {
	tests := []struct {
		name  string
		store *fakeAssetStore
		path  string
	}{
		{
			name: "bad later server",
			store: &fakeAssetStore{servers: func() []storage.Server {
				items := sampleServers(2)
				items[1].Hostname = "ASSET_SECRET_SENTINEL\n"
				return items
			}()},
			path: "/api/v1/servers",
		},
		{
			name: "too many servers",
			store: &fakeAssetStore{
				servers: sampleServers(storage.MaxAssetLimit + 1),
			},
			path: "/api/v1/servers?limit=200",
		},
		{
			name: "bad agent",
			store: &fakeAssetStore{agents: []storage.Agent{{
				ID: "bad-agent", ServerID: "11111111-1111-4111-8111-111111111111",
				Hostname: "ASSET_SECRET_SENTINEL", Status: "online",
				CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
			}}},
			path: "/api/v1/agents",
		},
		{
			name: "unsorted agents",
			store: &fakeAssetStore{agents: []storage.Agent{
				{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online", CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)},
				{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ServerID: "11111111-1111-4111-8111-111111111111", Hostname: "web02", Status: "online", CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)},
			}},
			path: "/api/v1/agents",
		},
		{
			name: "bad detail",
			store: &fakeAssetStore{server: storage.Server{
				ID: "bad-server", Hostname: "ASSET_SECRET_SENTINEL", Status: "online",
				CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
			}},
			path: "/api/v1/servers/11111111-1111-4111-8111-111111111111",
		},
		{
			name: "bad agent detail",
			store: &fakeAssetStore{agent: storage.Agent{
				ID: "bad-agent", ServerID: "11111111-1111-4111-8111-111111111111",
				Hostname: "ASSET_SECRET_SENTINEL", Status: "online", LifecycleVersion: 1,
				CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
			}},
			path: "/api/v1/agents/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, newServersMux(tt.store), tt.path)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500 (body %s)", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "ASSET_SECRET_SENTINEL") {
				t.Fatalf("response leaked Store success value: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), `"items"`) {
				t.Fatalf("response contains partial success envelope: %s", rec.Body.String())
			}
		})
	}
}

func TestCloneAssetsDetachesTimePointers(t *testing.T) {
	server := sampleServers(1)[0]
	seen := server.CreatedAt.Add(time.Minute)
	server.LastSeenAt = &seen
	serverClone := cloneServerList([]storage.Server{server})
	*server.LastSeenAt = server.CreatedAt.Add(2 * time.Minute)
	if serverClone[0].LastSeenAt.Equal(*server.LastSeenAt) {
		t.Fatal("server clone retained mutable LastSeenAt pointer")
	}

	agent := validAPIAssetAgent()
	agentClone := cloneAgentList([]storage.Agent{agent})
	*agent.LastHeartbeat = agent.CreatedAt.Add(2 * time.Minute)
	*agent.EnrolledAt = agent.CreatedAt.Add(3 * time.Minute)
	if agentClone[0].LastHeartbeat.Equal(*agent.LastHeartbeat) ||
		agentClone[0].EnrolledAt.Equal(*agent.EnrolledAt) {
		t.Fatal("agent clone retained mutable time pointer")
	}
}

func TestAssetJSONBufferExactAndOverflow(t *testing.T) {
	var exact assetJSONBuffer
	if n, err := exact.Write(bytes.Repeat([]byte{'x'}, maxAssetJSONBytes)); err != nil || n != maxAssetJSONBytes {
		t.Fatalf("exact write = %d, %v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); err != errAssetResponseTooLarge || n != 0 {
		t.Fatalf("overflow write = %d, %v, want 0/errAssetResponseTooLarge", n, err)
	}
}

func TestWriteAssetJSONOverflowDoesNotCommitResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	if writeAssetJSON(rec, strings.Repeat("<", maxAssetJSONBytes)) {
		t.Fatal("writeAssetJSON accepted an escaped response above the envelope")
	}
	if rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("overflow committed response body/headers: len=%d headers=%v", rec.Body.Len(), rec.Header())
	}
}

func validAPIAssetAgent() storage.Agent {
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	beat := created.Add(time.Minute)
	enrolled := created
	return storage.Agent{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ServerID: "11111111-1111-4111-8111-111111111111",
		Hostname: "web01", Version: "v1", Status: "online", CreatedAt: created,
		LifecycleVersion: 1, LastHeartbeat: &beat, EnrolledAt: &enrolled,
	}
}
