package api

import (
	"net/http"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

// M4.510a：三条控制任务入队路由对 Store 冲突/未找到哨兵的 HTTP 映射。Store 侧已不再把“已有
// 活动任务”伪装成零行 ErrNotFound（真实库证明见 storage/control_job_conflict_integration_test.go
// 与本包 control_job_conflict_http_integration_test.go）；这里锁定 Handler 把各自 Conflict 固定
// 映射为 409、ErrNotFound 映射为 404，正文为固定类别且每次恰好一次 Store 调用。
func TestControlJobEnqueueConflictAndNotFoundStatus(t *testing.T) {
	enqueueRoutes := map[string]struct {
		conflict                   error
		conflictBody, notFoundBody string
	}{
		"enqueue upgrade": {storage.ErrAgentUpgradeConflict,
			"{\"error\":\"agent already has an active upgrade\"}\n",
			"{\"error\":\"agent or release not found\"}\n"},
		"enqueue config": {storage.ErrAgentConfigConflict,
			"{\"error\":\"agent already has an active control task\"}\n",
			"{\"error\":\"agent or config not found\"}\n"},
		"enqueue maintenance upgrade": {storage.ErrMaintenanceUpgradeConflict,
			"{\"error\":\"agent already has an active control job\"}\n",
			"{\"error\":\"agent or maintenance release not found\"}\n"},
	}
	seen := 0
	for _, route := range controlPlaneRoutes(t) {
		want, ok := enqueueRoutes[route.name]
		if !ok {
			continue
		}
		seen++
		for _, tc := range []struct {
			name   string
			err    error
			status int
			body   string
		}{
			{"conflict", want.conflict, http.StatusConflict, want.conflictBody},
			{"not found", storage.ErrNotFound, http.StatusNotFound, want.notFoundBody},
		} {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				store := &controlPlaneTestStore{err: tc.err}
				rec := serveControlPlane(t, controlPlaneMux(t, store, &controlPlaneTestVerifier{}, discardLogger()), route)
				if rec.Code != tc.status || rec.Body.String() != tc.body || store.calls != 1 {
					t.Fatalf("status=%d body=%q calls=%d, want %d %q once", rec.Code, rec.Body.String(), store.calls,
						tc.status, tc.body)
				}
			})
		}
	}
	if seen != len(enqueueRoutes) {
		t.Fatalf("matched %d enqueue routes, want %d", seen, len(enqueueRoutes))
	}
}
