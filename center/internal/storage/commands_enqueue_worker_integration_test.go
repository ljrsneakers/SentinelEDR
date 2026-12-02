//go:build postgresintegration

package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// openPlanModeIntegrationPool 打开单连接的部署 LOGIN 槽池，并在启动参数中固定
// plan_cache_mode。单连接保证同一 prepared statement 在同一会话内重复执行；
// force_generic_plan 让带 `$N IS NULL OR EXISTS(...)` 的可选分支从第一次执行起就
// 保留子查询，从而暴露定制计划常量折叠会掩盖的表/列权限缺口（M4.497a）。
func openPlanModeIntegrationPool(t *testing.T, ctx context.Context, rawURL, planMode, wantRole string) *pgxpool.Pool {
	t.Helper()
	cfg, err := normalizePostgresConfig(rawURL, PostgresDialConfig{
		AllowPlaintext: os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		t.Fatalf("normalize test postgres config: %v", err)
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = planMode
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open plan-mode test pool: %v", err)
	}
	t.Cleanup(func() { ClosePool(pool) })
	var role, mode string
	if err := pool.QueryRow(ctx, `SELECT current_user, current_setting('plan_cache_mode')`).Scan(&role, &mode); err != nil ||
		role != wantRole || mode != planMode {
		t.Fatalf("plan-mode pool role=%q mode=%q err=%v, want %s/%s", role, mode, err, wantRole, planMode)
	}
	return pool
}

// TestAutomatedEnqueueCommandWorkerSlotIntegration 经部署 Worker LOGIN 槽执行自动封禁
// 入队（ActorUserID 为空，responder 唯一生产路径），在定制计划与 force_generic_plan
// 两种模式下、同一连接连续执行至少 6 次。
//
// 回归 M4.497a W-1：旧单条 SQL 以 `ON CONFLICT (agent_id,action,target_ip) WHERE ...`
// 推断冲突目标并 `RETURNING id,org_id`（需要 agent_commands 多列 SELECT）、无条件携带
// `INSERT INTO audit_logs` 的 audited CTE，且 `$8 IS NULL OR EXISTS(users)` 只在定制
// 计划下被折叠；Worker 只有 agent_commands INSERT + SELECT(id)、无 users/audit_logs
// 权限，故必然 42501。修复只拆分 SQL，不新增任何 GRANT。
func TestAutomatedEnqueueCommandWorkerSlotIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if ownerURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_WORKER_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)

	const (
		orgID       = "f4960000-0000-4000-8000-00000000c001"
		serverID    = "f4960000-0000-4000-8000-00000000c002"
		otherServer = "f4960000-0000-4000-8000-00000000c003"
		agentID     = "f4960000-0000-4000-8000-00000000c004"
		findingID   = "f4960000-0000-4000-8000-00000000c005"
		otherFind   = "f4960000-0000-4000-8000-00000000c006"
		unknownID   = "f4960000-0000-4000-8000-00000000c0ff"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM agent_commands WHERE org_id=$1::uuid`,
			`DELETE FROM audit_logs WHERE org_id=$1::uuid`,
			`DELETE FROM findings WHERE org_id=$1::uuid`,
			`DELETE FROM agents WHERE org_id=$1::uuid`,
			`DELETE FROM servers WHERE org_id=$1::uuid`,
			`DELETE FROM organizations WHERE id=$1::uuid`,
		} {
			_, _ = owner.Exec(c, statement, orgID)
		}
	}
	cleanup()
	defer cleanup()
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4496a-worker-enqueue')`, []any{orgID}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES
		  ($1::uuid,$3::uuid,'m4496a-worker','offline'),($2::uuid,$3::uuid,'m4496a-worker-other','offline')`,
			[]any{serverID, otherServer, orgID}},
		// offline Agent 不影响全库离线扫描计数，且仍是可排队状态（M4.182a）。
		{`INSERT INTO agents(id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'offline')`,
			[]any{agentID, serverID, orgID}},
		{`INSERT INTO findings(id,org_id,server_id,type,title) VALUES
		  ($1::uuid,$3::uuid,$4::uuid,'network','m4496a same server'),
		  ($2::uuid,$3::uuid,$5::uuid,'network','m4496a other server')`,
			[]any{findingID, otherFind, orgID, serverID, otherServer}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}

	for modeIndex, mode := range []string{"auto", "force_generic_plan"} {
		store := NewWithPool(openPlanModeIntegrationPool(t, ctx, workerURL, mode, "sentineledr-worker"), nil)
		enqueue := func(ip, source string) (string, error) {
			return store.EnqueueCommand(ctx, CommandRow{
				OrgID: orgID, AgentID: agentID, Action: CmdBlockIP, IP: ip,
				Reason: "automatic response", TTLSec: 600, SourceFinding: source,
			})
		}
		// 8 次首写交替带/不带来源 Finding，覆盖 `$7 IS NULL` 两侧且跨过第 6 次计划切换点。
		for i := range 8 {
			source := ""
			if i%2 == 0 {
				source = findingID
			}
			id, err := enqueue(fmt.Sprintf("45.9.148.%d", 10+modeIndex*20+i), source)
			if err != nil || !validFindingUUID(id) {
				t.Fatalf("%s enqueue #%d result/error=%q/%v, want canonical UUID", mode, i+1, id, err)
			}
		}
		duplicate, err := enqueue(fmt.Sprintf("45.9.148.%d", 10+modeIndex*20), findingID)
		if err != nil || duplicate != "" {
			t.Fatalf("%s duplicate result/error=%q/%v, want empty/nil", mode, duplicate, err)
		}
		crossServer, err := enqueue(fmt.Sprintf("45.9.148.%d", 19+modeIndex*20), otherFind)
		if crossServer != "" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s cross-server source result/error=%q/%v, want empty ErrNotFound", mode, crossServer, err)
		}
		unknown, err := store.EnqueueCommand(ctx, CommandRow{
			OrgID: orgID, AgentID: unknownID, Action: CmdBlockIP, IP: "45.9.148.99",
			Reason: "automatic response", TTLSec: 600,
		})
		if unknown != "" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s unknown agent result/error=%q/%v, want empty ErrNotFound", mode, unknown, err)
		}
	}

	var commands, sourced, audits int
	if err := owner.QueryRow(ctx, `SELECT
	      (SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid),
	      (SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid AND source_finding=$2::uuid),
	      (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid)`, orgID, findingID).
		Scan(&commands, &sourced, &audits); err != nil {
		t.Fatalf("read worker enqueue facts: %v", err)
	}
	// 自动来源不写管理审计；重复、跨 Server 来源与未知 Agent 均零新增。
	if commands != 16 || sourced != 8 || audits != 0 {
		t.Fatalf("commands=%d sourced=%d audits=%d, want 16/8/0", commands, sourced, audits)
	}
}
