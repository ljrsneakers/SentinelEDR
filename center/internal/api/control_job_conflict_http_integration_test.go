//go:build postgresintegration

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// openAPIPlanModeStore 以生产 OpenPool 规范化 API LOGIN 槽 URL，再复制其配置为单连接池并固定
// plan_cache_mode：同一连接重复执行同一 prepared statement，force_generic_plan 从第一次起即用
// 通用计划（#398）。会话必须证明 current_user 为 API capability、session_user 为其 -a/-b 槽。
func openAPIPlanModeStore(t *testing.T, ctx context.Context, mode string) *storage.Postgres {
	t.Helper()
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if apiURL == "" {
		t.Fatal("TEST_API_DATABASE_URL is required for postgresintegration")
	}
	normalized, err := storage.OpenPool(ctx, apiURL, storage.PostgresDialConfig{
		AllowPlaintext: os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		t.Fatalf("open api pool: %v", err)
	}
	cfg := normalized.Config()
	storage.ClosePool(normalized)
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = mode
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open plan-mode api pool: %v", err)
	}
	t.Cleanup(func() { storage.ClosePool(pool) })
	var currentUser, sessionUser, planMode string
	if err := pool.QueryRow(ctx, `SELECT current_user, session_user, current_setting('plan_cache_mode')`).
		Scan(&currentUser, &sessionUser, &planMode); err != nil || currentUser != "sentineledr-api" ||
		(sessionUser != "sentineledr-api-a" && sessionUser != "sentineledr-api-b") || planMode != mode {
		t.Fatalf("plan-mode api pool current_user=%q session_user=%q mode=%q err=%v", currentUser, sessionUser, planMode, err)
	}
	return storage.NewWithPool(pool, nil)
}

// TestControlJobConflictHTTPIntegration 以真实 API LOGIN 槽 + 真实 Handler 证明 M4.510a：Agent
// 已有任一轨道活动任务时，daemon 升级、签名配置与维护入队三条 POST 路由一律 409（修复前 daemon/
// 配置入队在“活动配置任务”与“pending/delivered/staged daemon 任务”下误报 404），且零写入；
// 吊销与跨组织目标即便持有活动任务也仍为 404，空闲 Agent 正常 201。
func TestControlJobConflictHTTPIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	owner, _ := openAPIIntegrationStores(t, ctx)
	const (
		orgA      = "45101000-0000-4000-8000-0000000000a0"
		orgB      = "45101000-0000-4000-8000-0000000000b0"
		ownerA    = "45101001-0000-4000-8000-0000000000a0"
		ownerB    = "45101001-0000-4000-8000-0000000000b0"
		releaseV2 = "m4510h-rel-v2"
		cfgBlock  = "m4510h-cfg-block"
		cfgHigh   = "m4510h-cfg-high"
		maintV2   = "m4510h-mrel-v2"
		revBlock  = int64(5_100_105)
		revHigh   = int64(5_100_109)
	)
	digest := func(label string) string {
		sum := sha256.Sum256([]byte("m4510a-http-integration:" + label))
		return hex.EncodeToString(sum[:])
	}
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agent_maintenance_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agent_config_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agent_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agents WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
		} {
			_, _ = owner.Exec(c, statement, orgA, orgB)
		}
		_, _ = owner.Exec(c, `DELETE FROM agent_releases WHERE id=$1`, releaseV2)
		_, _ = owner.Exec(c, `DELETE FROM agent_config_bundles WHERE id=ANY($1::text[])`, []string{cfgBlock, cfgHigh})
		_, _ = owner.Exec(c, `DELETE FROM agent_maintenance_releases WHERE id=$1`, maintV2)
	}
	cleanup()
	defer cleanup()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed %q: %v", sql, err)
		}
	}
	signature := strings.Repeat("A", 86)
	exec(`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4510h-a'),($2::uuid,'m4510h-b')`, orgA, orgB)
	exec(`INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$3::uuid,'m4510h-owner-a','$argon2id$bounded','owner',true),
		($2::uuid,$4::uuid,'m4510h-owner-b','$argon2id$bounded','owner',true)`, ownerA, ownerB, orgA, orgB)
	exec(`INSERT INTO agent_releases(id,version,architecture,sha256,size_bytes,signature)
		VALUES ($1,'m4510h-v2','amd64',$2,1,$3)`, releaseV2, digest(releaseV2), signature)
	exec(`INSERT INTO agent_config_bundles(id,revision,sha256,size_bytes,signature) VALUES
		($1,$2,$3,1,$7),($4,$5,$6,1,$7)`, cfgBlock, revBlock, digest(cfgBlock), cfgHigh, revHigh, digest(cfgHigh), signature)
	exec(`INSERT INTO agent_maintenance_releases(id,version,tool,architecture,sha256,size_bytes,signature)
		VALUES ($1,'m4510h-tool-v2','quarantinekeyctl','amd64',$2,1,$3)`, maintV2, digest(maintV2), signature)

	type fixture struct{ key, org, actor, agentStatus, track, status string }
	fixtures := []fixture{
		{key: "clean", org: orgA, actor: ownerA},
		{key: "config-pending", org: orgA, actor: ownerA, track: "config", status: "pending"},
		{key: "daemon-delivered", org: orgA, actor: ownerA, track: "daemon", status: "delivered"},
		{key: "daemon-execution-unknown", org: orgA, actor: ownerA, track: "daemon", status: "execution_unknown"},
		{key: "maint-activated", org: orgA, actor: ownerA, track: "maintenance", status: "activated"},
		{key: "revoked-with-active-config", org: orgA, actor: ownerA, agentStatus: "revoked", track: "config", status: "pending"},
		{key: "foreign-with-active-daemon", org: orgB, actor: ownerB, track: "daemon", status: "pending"},
	}
	agents := make(map[string]string, len(fixtures))
	for i, f := range fixtures {
		serverID := fmt.Sprintf("45101020-0000-4000-8000-%012d", i+1)
		agentID := fmt.Sprintf("45101010-0000-4000-8000-%012d", i+1)
		agents[f.key] = agentID
		status := f.agentStatus
		if status == "" {
			status = "offline"
		}
		exec(`INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,$3,'offline')`,
			serverID, f.org, "m4510h-"+f.key)
		exec(`INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version)
			VALUES ($1::uuid,$2::uuid,$3::uuid,$4::agent_status_t,$5,'m4510h-v1')`,
			agentID, serverID, f.org, status, digest("cert:"+f.key))
		epoch := 1
		if f.status == "pending" {
			epoch = 0
		}
		switch f.track {
		case "daemon":
			exec(`INSERT INTO agent_upgrade_jobs(org_id,agent_id,release_id,from_version,target_version,status,requested_by,claim_epoch)
				VALUES ($1::uuid,$2::uuid,$3,'m4510h-v1','m4510h-v2',$4::agent_upgrade_status,$5::uuid,$6)`,
				f.org, agentID, releaseV2, f.status, f.actor, epoch)
		case "config":
			exec(`INSERT INTO agent_config_jobs(org_id,agent_id,config_id,from_revision,target_revision,status,requested_by,claim_epoch)
				VALUES ($1::uuid,$2::uuid,$3,0,$4,$5::agent_config_status,$6::uuid,$7)`,
				f.org, agentID, cfgBlock, revBlock, f.status, f.actor, epoch)
		case "maintenance":
			exec(`INSERT INTO agent_maintenance_upgrade_jobs(org_id,agent_id,release_id,from_version,target_version,status,requested_by)
				VALUES ($1::uuid,$2::uuid,$3,'unknown','m4510h-tool-v2',$4::agent_maintenance_upgrade_status,$5::uuid)`,
				f.org, agentID, maintV2, f.status, f.actor)
		}
	}
	facts := func() [4]int {
		t.Helper()
		var got [4]int
		if err := owner.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM agent_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
			(SELECT count(*) FROM agent_config_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
			(SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
			(SELECT count(*) FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid))`, orgA, orgB).
			Scan(&got[0], &got[1], &got[2], &got[3]); err != nil {
			t.Fatalf("read facts: %v", err)
		}
		return got
	}
	discard := func(table, jobID string) {
		t.Helper()
		exec(`DELETE FROM audit_logs WHERE target_id=$1 AND org_id=$2::uuid`, jobID, orgA)
		exec(`DELETE FROM `+table+` WHERE id=$1::uuid`, jobID)
	}

	const (
		upgradePath     = "/api/v1/agent-upgrades"
		configPath      = "/api/v1/agent-config-jobs"
		maintenancePath = "/api/v1/agent-maintenance-upgrades"
		upgradeConflict = "{\"error\":\"agent already has an active upgrade\"}\n"
		configConflict  = "{\"error\":\"agent already has an active control task\"}\n"
		maintConflict   = "{\"error\":\"agent already has an active control job\"}\n"
		upgradeNotFound = "{\"error\":\"agent or release not found\"}\n"
		configNotFound  = "{\"error\":\"agent or config not found\"}\n"
	)
	for _, mode := range []string{"auto", "force_generic_plan"} {
		t.Run(mode, func(t *testing.T) {
			store := openAPIPlanModeStore(t, ctx, mode)
			mux := http.NewServeMux()
			NewAgentUpgradesHandler(store, discardLogger()).Register(mux)
			NewAgentConfigsHandler(store, discardLogger()).Register(mux)
			NewMaintenanceUpgradesHandler(store, discardLogger()).Register(mux)
			issuer := newTestIssuer(t)
			post := func(path, agentKey, ref string) *httptestResult {
				t.Helper()
				refKey := "release_id"
				if path == configPath {
					refKey = "config_id"
				}
				body := `{"agent_id":"` + agents[agentKey] + `","` + refKey + `":"` + ref + `"}`
				rec := serveIntegrationJSON(t, mux, issuer, ownerA, orgA, string(auth.RoleOwner), http.MethodPost, path, body)
				return &httptestResult{code: rec.Code, body: rec.Body.String()}
			}
			expect := func(round int, label string, got *httptestResult, code int, body string) {
				t.Helper()
				if got.code != code || (body != "" && got.body != body) {
					t.Fatalf("round %d %s: status=%d body=%q, want %d %q", round, label, got.code, got.body, code, body)
				}
			}
			baseline := facts()
			for round := range 7 {
				for _, tc := range []struct {
					label, path, agent, ref string
					code                    int
					body                    string
				}{
					// 修复前为 404 的两类：活动配置任务阻断 daemon、pending/delivered/staged daemon 阻断配置。
					{"daemon while config pending", upgradePath, "config-pending", releaseV2, http.StatusConflict, upgradeConflict},
					{"config while daemon delivered", configPath, "daemon-delivered", cfgHigh, http.StatusConflict, configConflict},
					{"higher config while config pending", configPath, "config-pending", cfgHigh, http.StatusConflict, configConflict},
					// 修复前已是 409 的回归：同轨、维护轨与待取证/执行未知 daemon。
					{"daemon while daemon delivered", upgradePath, "daemon-delivered", releaseV2, http.StatusConflict, upgradeConflict},
					{"daemon while maintenance activated", upgradePath, "maint-activated", releaseV2, http.StatusConflict, upgradeConflict},
					{"config while maintenance activated", configPath, "maint-activated", cfgHigh, http.StatusConflict, configConflict},
					{"config while daemon execution_unknown", configPath, "daemon-execution-unknown", cfgHigh, http.StatusConflict, configConflict},
					{"maintenance while daemon delivered", maintenancePath, "daemon-delivered", maintV2, http.StatusConflict, maintConflict},
					{"maintenance while config pending", maintenancePath, "config-pending", maintV2, http.StatusConflict, maintConflict},
					// 目标过滤优先于冲突：吊销与跨组织目标即使持有活动任务也只能 404。
					{"daemon on revoked agent", upgradePath, "revoked-with-active-config", releaseV2, http.StatusNotFound, upgradeNotFound},
					{"config on revoked agent", configPath, "revoked-with-active-config", cfgHigh, http.StatusNotFound, configNotFound},
					{"daemon on foreign agent", upgradePath, "foreign-with-active-daemon", releaseV2, http.StatusNotFound, upgradeNotFound},
					{"config on foreign agent", configPath, "foreign-with-active-daemon", cfgHigh, http.StatusNotFound, configNotFound},
				} {
					expect(round, tc.label, post(tc.path, tc.agent, tc.ref), tc.code, tc.body)
				}
				if got := facts(); got != baseline {
					t.Fatalf("round %d: rejected requests wrote rows: got %v baseline %v", round, got, baseline)
				}

				created := post(upgradePath, "clean", releaseV2)
				expect(round, "daemon on clean agent", created, http.StatusCreated, "")
				var upgradeJob struct {
					ID      string `json:"id"`
					AgentID string `json:"agent_id"`
					Status  string `json:"status"`
				}
				if err := json.Unmarshal([]byte(created.body), &upgradeJob); err != nil ||
					upgradeJob.AgentID != agents["clean"] || upgradeJob.Status != "pending" || upgradeJob.ID == "" {
					t.Fatalf("round %d daemon job=%+v err=%v body=%q", round, upgradeJob, err, created.body)
				}
				expect(round, "config after fresh daemon job", post(configPath, "clean", cfgHigh), http.StatusConflict, configConflict)
				discard("agent_upgrade_jobs", upgradeJob.ID)

				created = post(configPath, "clean", cfgHigh)
				expect(round, "config on clean agent", created, http.StatusCreated, "")
				var configJob struct {
					ID      string `json:"id"`
					AgentID string `json:"agent_id"`
					Status  string `json:"status"`
				}
				if err := json.Unmarshal([]byte(created.body), &configJob); err != nil ||
					configJob.AgentID != agents["clean"] || configJob.Status != "pending" || configJob.ID == "" {
					t.Fatalf("round %d config job=%+v err=%v body=%q", round, configJob, err, created.body)
				}
				expect(round, "daemon after fresh config job", post(upgradePath, "clean", releaseV2), http.StatusConflict, upgradeConflict)
				discard("agent_config_jobs", configJob.ID)

				if got := facts(); got != baseline {
					t.Fatalf("round %d: facts after discarding successes got %v baseline %v", round, got, baseline)
				}
			}
		})
	}
}

type httptestResult struct {
	code int
	body string
}
