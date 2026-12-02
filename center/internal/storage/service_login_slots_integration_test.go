//go:build postgresintegration

package storage

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 集成测试数据库身份约定（M4.501a / D-39）。
//
// 被测 Store 一律经其生产服务真实使用的部署 LOGIN 槽连接：deploy/postgres/roles.sh 为每个
// NOLOGIN capability 建 `-a`/`-b` 两个 LOGIN 槽，认证后由 `ALTER ROLE … SET role` 自动切到
// capability，并带 30s/5s/30s 的语句、锁等待与事务空闲期限。bootstrap owner 池只用于写夹具、
// 清理与旁路观察——owner 绕过全部 ACL，若由它执行被测方法会掩盖真实 42501（M4.491a 的
// Finding 审计 RETURNING、M4.497a 的 Worker 自动封禁入队均因此长期漏检）。
//
// 运行 `go test -tags postgresintegration ./internal/storage/...` 前设置（口令来自运行
// roles.sh 时的 POSTGRES_<SVC>_PASSWORD；若以 POSTGRES_<SVC>_ACTIVE_SLOT=b 引导则换用 -b 槽）：
//
//	TEST_DATABASE_URL          bootstrap owner（POSTGRES_USER），仅夹具/清理/观察
//	TEST_API_DATABASE_URL      sentineledr-api-a     → current_user=sentineledr-api
//	TEST_WORKER_DATABASE_URL   sentineledr-worker-a  → current_user=sentineledr-worker
//	TEST_INGEST_DATABASE_URL   sentineledr-ingest-a  → current_user=sentineledr-ingest
//	TEST_ADMIN_DATABASE_URL    sentineledr-admin-a   → current_user=sentineledr-admin（adminctl）
//	TEST_REPLAY_DATABASE_URL   sentineledr-replay-a  → current_user=sentineledr-replay（quarantinectl）
//	TEST_POSTGRES_ALLOW_PLAINTEXT=1                  一次性隔离库使用 sslmode=disable 时必需
//
// 例：postgres://sentineledr-ingest-a:<POSTGRES_INGEST_PASSWORD>@pg:5432/sentineledr?sslmode=disable
//
// 缺失约定：owner、API 与 Worker 三个变量是既有全量套件的必需项，缺失沿用 t.Fatal；M4.501a
// 新增的 ingest/admin/replay 槽缺失时 t.Skip，只配置旧变量的运行不会变红，但依赖这些槽的
// 用例整体跳过，绝不回退 owner 池冒充通过。
type integrationService struct {
	envVar   string
	role     string
	optional bool
}

var (
	apiIntegrationService    = integrationService{envVar: "TEST_API_DATABASE_URL", role: "sentineledr-api"}
	workerIntegrationService = integrationService{envVar: "TEST_WORKER_DATABASE_URL", role: "sentineledr-worker"}
	ingestIntegrationService = integrationService{
		envVar: "TEST_INGEST_DATABASE_URL", role: "sentineledr-ingest", optional: true,
	}
	adminIntegrationService = integrationService{
		envVar: "TEST_ADMIN_DATABASE_URL", role: "sentineledr-admin", optional: true,
	}
	replayIntegrationService = integrationService{
		envVar: "TEST_REPLAY_DATABASE_URL", role: "sentineledr-replay", optional: true,
	}
)

// integrationPlanModes 是被测 SQL 含 `$N IS NULL OR EXISTS(...)` 等可选分支时必须各跑一遍的
// 会话计划模式：auto 下前 5 次定制计划会把可选子查询常量折叠掉、跳过其表/列权限检查，
// force_generic_plan 则从第一次执行起保留子查询（M4.497a）。
var integrationPlanModes = []string{"auto", "force_generic_plan"}

// integrationServiceURL 返回服务槽 URL：必需槽缺失 Fatal，M4.501a 新增的可选槽缺失 Skip。
func integrationServiceURL(t *testing.T, svc integrationService) string {
	t.Helper()
	raw := os.Getenv(svc.envVar)
	if raw != "" {
		return raw
	}
	if svc.optional {
		t.Skipf("%s is not set; skipping case that requires the real %s LOGIN slot", svc.envVar, svc.role)
	}
	t.Fatalf("%s is required for postgresintegration", svc.envVar)
	return ""
}

// requireIntegrationServices 在写入任何夹具前一次性确认全部所需槽变量，避免必需夹具已写入
// 后才因可选槽缺失而跳过。
func requireIntegrationServices(t *testing.T, services ...integrationService) {
	t.Helper()
	for _, svc := range services {
		integrationServiceURL(t, svc)
	}
}

// openServiceIntegrationPool 打开服务槽单连接池（与 openPlanModeIntegrationPool 相同的生产
// 拨号规范化，测试结束自动关闭），并证明会话确实来自部署槽：current_user 为该 capability，
// session_user 为其 -a/-b LOGIN 槽，而不是 owner 或误配的其它身份。
func openServiceIntegrationPool(t *testing.T, ctx context.Context, svc integrationService, planMode string) *pgxpool.Pool {
	t.Helper()
	pool := openPlanModeIntegrationPool(t, ctx, integrationServiceURL(t, svc), planMode, svc.role)
	var sessionUser string
	if err := pool.QueryRow(ctx, `SELECT session_user`).Scan(&sessionUser); err != nil ||
		(sessionUser != svc.role+"-a" && sessionUser != svc.role+"-b") {
		t.Fatalf("%s session_user=%q err=%v, want its -a/-b LOGIN slot", svc.envVar, sessionUser, err)
	}
	return pool
}

// openServiceIntegrationStore 以服务槽、服务端默认计划模式构造被测 Store。
func openServiceIntegrationStore(t *testing.T, ctx context.Context, svc integrationService) *Postgres {
	t.Helper()
	return NewWithPool(openServiceIntegrationPool(t, ctx, svc, "auto"), nil)
}

// openServicePlanModeStore 以服务槽与指定 plan_cache_mode 构造被测 Store。
func openServicePlanModeStore(t *testing.T, ctx context.Context, svc integrationService, planMode string) *Postgres {
	t.Helper()
	return NewWithPool(openServiceIntegrationPool(t, ctx, svc, planMode), nil)
}
