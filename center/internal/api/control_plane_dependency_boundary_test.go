package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// M4.506a / D-45：daemon 升级、签名配置与维护 CLI 三组控制面 Handler 曾直接调用 Store 与
// 校验器、并以裸 errors.Is 分类受控 sentinel，违反 #91/#112。以下测试锁定：任意 Store/校验器
// panic、或自定义 Is 方法 panic，都在调用点合成为固定 500 + 固定类别，recovered value 不进入
// 日志或响应；登记 201 不再回显 Go 零值 created_at。

const controlPlaneSecret = "postgres://operator:secret-material@db/panic"

// controlPlaneTestStore 同时实现三组控制面 Store 接口；panicValue 非空时每个方法都 panic。
type controlPlaneTestStore struct {
	panicValue any
	err        error
	calls      int
}

func (s *controlPlaneTestStore) step() error {
	s.calls++
	if s.panicValue != nil {
		panic(s.panicValue)
	}
	return s.err
}

func (s *controlPlaneTestStore) RegisterAgentRelease(context.Context, storage.AgentRelease) error {
	return s.step()
}
func (s *controlPlaneTestStore) ListAgentReleases(context.Context) ([]storage.AgentRelease, error) {
	return nil, s.step()
}
func (s *controlPlaneTestStore) EnqueueAgentUpgrade(context.Context, storage.AgentUpgradeRequest) (storage.AgentUpgradeJob, error) {
	return storage.AgentUpgradeJob{}, s.step()
}
func (s *controlPlaneTestStore) ListAgentUpgrades(context.Context, string) ([]storage.AgentUpgradeJob, error) {
	return nil, s.step()
}
func (*controlPlaneTestStore) PendingAgentUpgrade(context.Context, string) (*storage.AgentUpgradeJob, error) {
	return nil, nil
}
func (*controlPlaneTestStore) AckAgentUpgrade(context.Context, string, string, storage.AgentUpgradeAck) error {
	return nil
}
func (*controlPlaneTestStore) AuthorizeAgentRelease(context.Context, string, string) (bool, error) {
	return false, nil
}
func (s *controlPlaneTestStore) RegisterAgentConfig(context.Context, storage.AgentConfigBundle) error {
	return s.step()
}
func (s *controlPlaneTestStore) ListAgentConfigs(context.Context) ([]storage.AgentConfigBundle, error) {
	return nil, s.step()
}
func (s *controlPlaneTestStore) EnqueueAgentConfig(context.Context, storage.AgentConfigRequest) (storage.AgentConfigJob, error) {
	return storage.AgentConfigJob{}, s.step()
}
func (s *controlPlaneTestStore) ListAgentConfigJobs(context.Context, string) ([]storage.AgentConfigJob, error) {
	return nil, s.step()
}
func (*controlPlaneTestStore) PendingAgentConfig(context.Context, string) (*storage.AgentConfigJob, error) {
	return nil, nil
}
func (*controlPlaneTestStore) AckAgentConfig(context.Context, string, storage.AgentConfigAck) error {
	return nil
}
func (*controlPlaneTestStore) AuthorizeAgentConfig(context.Context, string, string) (bool, error) {
	return false, nil
}
func (s *controlPlaneTestStore) RegisterMaintenanceRelease(context.Context, storage.MaintenanceRelease) error {
	return s.step()
}
func (s *controlPlaneTestStore) ListMaintenanceReleases(context.Context) ([]storage.MaintenanceRelease, error) {
	return nil, s.step()
}
func (s *controlPlaneTestStore) EnqueueMaintenanceUpgrade(context.Context, storage.MaintenanceUpgradeRequest) (storage.MaintenanceUpgradeJob, error) {
	return storage.MaintenanceUpgradeJob{}, s.step()
}
func (s *controlPlaneTestStore) ListMaintenanceUpgrades(context.Context, string) ([]storage.MaintenanceUpgradeJob, error) {
	return nil, s.step()
}
func (*controlPlaneTestStore) PendingMaintenanceUpgrade(context.Context, string) (*storage.MaintenanceUpgradeJob, error) {
	return nil, nil
}
func (*controlPlaneTestStore) AckMaintenanceUpgrade(context.Context, string, storage.MaintenanceUpgradeAck) error {
	return nil
}
func (*controlPlaneTestStore) AuthorizeMaintenanceRelease(context.Context, string, string) (bool, error) {
	return false, nil
}

// controlPlaneTestVerifier 同时实现三种发行/配置校验器。
type controlPlaneTestVerifier struct {
	panicValue any
	calls      int
}

func (v *controlPlaneTestVerifier) step() error {
	v.calls++
	if v.panicValue != nil {
		panic(v.panicValue)
	}
	return nil
}

type agentReleaseVerifierFunc func(context.Context, storage.AgentRelease) error

func (f agentReleaseVerifierFunc) Verify(ctx context.Context, release storage.AgentRelease) error {
	return f(ctx, release)
}

type agentConfigVerifierFunc func(context.Context, storage.AgentConfigBundle) error

func (f agentConfigVerifierFunc) Verify(ctx context.Context, bundle storage.AgentConfigBundle) error {
	return f(ctx, bundle)
}

type maintenanceReleaseVerifierFunc func(context.Context, storage.MaintenanceRelease) error

func (f maintenanceReleaseVerifierFunc) Verify(ctx context.Context, release storage.MaintenanceRelease) error {
	return f(ctx, release)
}

func testAgentConfigManifest() storage.AgentConfigBundle {
	return storage.AgentConfigBundle{ID: "prod-r7", Revision: 7, SHA256: strings.Repeat("c", 64),
		Size: 4096, Signature: strings.Repeat("d", 86)}
}

func controlPlaneMux(t *testing.T, store *controlPlaneTestStore, verifier *controlPlaneTestVerifier, log *slog.Logger) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	NewAgentUpgradesHandler(store, log).WithReleaseVerifier(agentReleaseVerifierFunc(
		func(context.Context, storage.AgentRelease) error { return verifier.step() })).Register(mux)
	NewAgentConfigsHandler(store, log).WithVerifier(agentConfigVerifierFunc(
		func(context.Context, storage.AgentConfigBundle) error { return verifier.step() })).Register(mux)
	NewMaintenanceUpgradesHandler(store, log).WithReleaseVerifier(maintenanceReleaseVerifierFunc(
		func(context.Context, storage.MaintenanceRelease) error { return verifier.step() })).Register(mux)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleOwner), 1)
	if err != nil {
		t.Fatal(err)
	}
	guarded := auth.Middleware(issuer)(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}

type controlPlaneRoute struct {
	name, method, path, body string
	verifies                 bool
}

func controlPlaneRoutes(t *testing.T) []controlPlaneRoute {
	t.Helper()
	marshal := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	const agentID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	return []controlPlaneRoute{
		{name: "list releases", method: http.MethodGet, path: "/api/v1/agent-releases"},
		{name: "list upgrades", method: http.MethodGet, path: "/api/v1/agent-upgrades"},
		{name: "register release", method: http.MethodPost, path: "/api/v1/agent-releases",
			body: marshal(testAgentRelease()), verifies: true},
		{name: "enqueue upgrade", method: http.MethodPost, path: "/api/v1/agent-upgrades",
			body: `{"agent_id":"` + agentID + `","release_id":"v2-linux-amd64"}`},
		{name: "list configs", method: http.MethodGet, path: "/api/v1/agent-configs"},
		{name: "list config jobs", method: http.MethodGet, path: "/api/v1/agent-config-jobs"},
		{name: "register config", method: http.MethodPost, path: "/api/v1/agent-configs",
			body: marshal(testAgentConfigManifest()), verifies: true},
		{name: "enqueue config", method: http.MethodPost, path: "/api/v1/agent-config-jobs",
			body: `{"agent_id":"` + agentID + `","config_id":"prod-r7"}`},
		{name: "list maintenance releases", method: http.MethodGet, path: "/api/v1/agent-maintenance-releases"},
		{name: "list maintenance upgrades", method: http.MethodGet, path: "/api/v1/agent-maintenance-upgrades"},
		{name: "register maintenance release", method: http.MethodPost, path: "/api/v1/agent-maintenance-releases",
			body: marshal(testMaintenanceRelease()), verifies: true},
		{name: "enqueue maintenance upgrade", method: http.MethodPost, path: "/api/v1/agent-maintenance-upgrades",
			body: `{"agent_id":"` + agentID + `","release_id":"quarantinekeyctl-m4405a"}`},
	}
}

// serveControlPlane 在测试侧兜住逃逸的 panic，使“未隔离”表现为确定的测试失败而非进程崩溃。
func serveControlPlane(t *testing.T, handler http.Handler, route controlPlaneRoute) (rec *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
	if route.method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	rec = httptest.NewRecorder()
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("%s: dependency panic escaped the handler boundary", route.name)
		}
	}()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertControlPlaneSynthetic500(t *testing.T, route controlPlaneRoute, rec *httptest.ResponseRecorder, logs *bytes.Buffer) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" {
		t.Fatalf("%s: status=%d body=%q, want fixed 500", route.name, rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "category=") {
		t.Fatalf("%s: dependency failure must leave a fixed category: %q", route.name, logs.String())
	}
	// 后两者是共享 panickingIsError（diagnostic_boundary_test.go）的 Error 正文与 panic 值。
	for _, leaked := range []string{"secret-material", "must not be logged", "error classification secret"} {
		if strings.Contains(logs.String(), leaked) || strings.Contains(rec.Body.String(), leaked) {
			t.Fatalf("%s: %q leaked: logs=%q body=%q", route.name, leaked, logs.String(), rec.Body.String())
		}
	}
}

func TestControlPlaneStorePanicIsSyntheticAtCallSite(t *testing.T) {
	for _, route := range controlPlaneRoutes(t) {
		t.Run(route.name, func(t *testing.T) {
			var logs bytes.Buffer
			store := &controlPlaneTestStore{panicValue: controlPlaneSecret}
			verifier := &controlPlaneTestVerifier{}
			rec := serveControlPlane(t, controlPlaneMux(t, store, verifier, slog.New(slog.NewTextHandler(&logs, nil))), route)
			if store.calls != 1 {
				t.Fatalf("store calls=%d, want 1", store.calls)
			}
			assertControlPlaneSynthetic500(t, route, rec, &logs)
		})
	}
}

func TestControlPlaneSentinelClassificationIsolatesCustomIsPanic(t *testing.T) {
	for _, route := range controlPlaneRoutes(t) {
		if route.method != http.MethodPost {
			continue // 只有写路由对 Store error 做 sentinel 分类。
		}
		t.Run(route.name, func(t *testing.T) {
			var logs bytes.Buffer
			store := &controlPlaneTestStore{err: panickingIsError{}}
			rec := serveControlPlane(t, controlPlaneMux(t, store, &controlPlaneTestVerifier{},
				slog.New(slog.NewTextHandler(&logs, nil))), route)
			assertControlPlaneSynthetic500(t, route, rec, &logs)
		})
	}
}

func TestControlPlaneVerifierPanicIsSynthetic500AndSkipsStore(t *testing.T) {
	for _, route := range controlPlaneRoutes(t) {
		if !route.verifies {
			continue
		}
		t.Run(route.name, func(t *testing.T) {
			var logs bytes.Buffer
			store := &controlPlaneTestStore{}
			verifier := &controlPlaneTestVerifier{panicValue: controlPlaneSecret}
			rec := serveControlPlane(t, controlPlaneMux(t, store, verifier, slog.New(slog.NewTextHandler(&logs, nil))), route)
			if verifier.calls != 1 || store.calls != 0 {
				t.Fatalf("verifier calls=%d store calls=%d", verifier.calls, store.calls)
			}
			assertControlPlaneSynthetic500(t, route, rec, &logs)
		})
	}
}

func TestControlPlaneRegistrationOmitsZeroCreatedAt(t *testing.T) {
	for _, route := range controlPlaneRoutes(t) {
		if !route.verifies {
			continue
		}
		t.Run(route.name, func(t *testing.T) {
			store := &controlPlaneTestStore{}
			rec := serveControlPlane(t, controlPlaneMux(t, store, &controlPlaneTestVerifier{}, discardLogger()), route)
			if rec.Code != http.StatusCreated || store.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%q", rec.Code, store.calls, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if _, present := body["created_at"]; present || strings.Contains(rec.Body.String(), "0001-01-01") {
				t.Fatalf("registration response must not echo a zero created_at: %q", rec.Body.String())
			}
			identity := "release_id"
			if strings.Contains(route.path, "agent-configs") {
				identity = "config_id"
			}
			if _, present := body[identity]; !present {
				t.Fatalf("registration response lost %s: %q", identity, rec.Body.String())
			}
		})
	}
}
