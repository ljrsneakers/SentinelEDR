package api

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

// M4.506a / D-45：主机响应与 Agent 吊销的 Store 坏成功值（ErrInvalidHostResponse /
// ErrInvalidAssetResult）在每条路由都已由 API 先完成同一输入验证，到达 Handler 只可能是
// 服务端错误；修复前被映射为 400，现固定 500 + 固定类别。

func TestHostResponseStoreBadSuccessValueIs500OnEveryRoute(t *testing.T) {
	for _, route := range []struct {
		name, method, path, body string
	}{
		{name: "candidate", method: http.MethodGet, path: "/api/v1/events/95/host-response-candidate"},
		{name: "prepare", method: http.MethodPost, path: "/api/v1/host-responses",
			body: `{"request_id":"` + hostResponseTestRequest + `","event_id":95,"action":"terminate_process","escalate":false,"approval_ttl_seconds":300}`},
		{name: "status", method: http.MethodGet, path: "/api/v1/host-responses/" + hostResponseTestRequest},
		{name: "approve", method: http.MethodPost, path: "/api/v1/host-responses/" + hostResponseTestRequest + "/approve",
			body: `{"confirm_hostname":"` + hostResponseTestHost + `"}`},
		{name: "restore", method: http.MethodPost, path: "/api/v1/host-responses/95000000-0000-4000-8000-000000000009/restore",
			body: `{"request_id":"` + hostResponseTestRequest + `","approval_ttl_seconds":300}`},
	} {
		for _, storeErr := range []error{storage.ErrInvalidHostResponse,
			fmt.Errorf("storage: prepare host response: %w", storage.ErrInvalidHostResponse)} {
			t.Run(route.name, func(t *testing.T) {
				store := validHostResponseAPIStore()
				store.err = storeErr
				req := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
				if route.method == http.MethodPost {
					req.Header.Set("Content-Type", "application/json")
				}
				rec := httptest.NewRecorder()
				hostResponseAPIHandler(t, store, "admin").ServeHTTP(rec, req)
				if rec.Code != http.StatusInternalServerError || store.calls != 1 ||
					rec.Body.String() != "{\"error\":\"internal error\"}\n" {
					t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
				}
			})
		}
	}
}

func TestHostResponseJSONEncodingFailureIs500NotEmpty200(t *testing.T) {
	var logs bytes.Buffer
	h := NewHostResponsesHandler(validHostResponseAPIStore(), slog.New(slog.NewTextHandler(&logs, nil)))
	for name, value := range map[string]any{
		"oversized":   map[string]string{"hostname": strings.Repeat("x", maxHostResponseJSONBytes)},
		"unencodable": map[string]any{"bad": make(chan int)},
	} {
		t.Run(name, func(t *testing.T) {
			logs.Reset()
			rec := httptest.NewRecorder()
			h.respondHostResponseJSON(rec, http.StatusCreated, value, apiFailureGetHostResponse)
			if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" ||
				!strings.Contains(logs.String(), "category=get_host_response") {
				t.Fatalf("status=%d body=%q logs=%q", rec.Code, rec.Body.String(), logs.String())
			}
		})
	}
	rec := httptest.NewRecorder()
	h.respondHostResponseJSON(rec, http.StatusCreated, map[string]string{"status": "prepared"}, apiFailureGetHostResponse)
	if rec.Code != http.StatusCreated || rec.Body.String() != "{\"status\":\"prepared\"}\n" ||
		rec.Header().Get("Content-Length") == "" {
		t.Fatalf("healthy status=%d body=%q headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
}

func TestAgentLifecycleRevokeBadStoreSuccessValueIs500(t *testing.T) {
	store := &fakeAgentLifecycleStore{err: storage.ErrInvalidAssetResult}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentLifecycleTestID+"/revoke",
		strings.NewReader(`{"expected_lifecycle_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	agentLifecycleHandler(t, store, "owner").ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || store.calls != 1 ||
		rec.Body.String() != "{\"error\":\"internal error\"}\n" {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
	}
}
