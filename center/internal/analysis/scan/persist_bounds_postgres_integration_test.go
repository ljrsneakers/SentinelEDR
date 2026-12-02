//go:build postgresintegration

package scan

// M4.515a：M4.513a 落库规范化（D-42）的真实 PostgreSQL 16 往返。
//
// 被测写入一律经部署的 Worker LOGIN 槽（sentineledr-worker-a），读取经 API LOGIN 槽
// （sentineledr-api-a）；bootstrap owner 只写夹具、清理与旁路观察（#398/M4.501a）。每种计划
// 模式（auto / force_generic_plan）各用单连接池，auto 下同一 SQL 在同一连接执行 ≥6 次。
//
// 两段证明：
//  1. 原毒丸样本：未规范化的 3000 字节不可压缩 trace_key 被 ix_events_trace 以 54000 拒收，
//     events.data 中的 NUL 被 JSONB 以 22P05 拒收，Finding 正文 NUL 被 TEXT 以 22021 拒收；
//     超限标题虽能写入，却让 Findings 列表整页 fail-closed。这些正是修复前 Worker 会把事件
//     永久留在 PEL 或让读侧 500 的确定性失败。
//  2. 同样的毒字段经 Processor.Handle 写出后全部可落库：事件、Finding 与攻击链时间线经 API 槽
//     的既有列表/详情 Store 方法读取不再失败，同一记录重放不重复落库。

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

// m4515aOpenSlotPool 打开单连接池；wantRole 非空时证明 current_user 为该 capability、
// session_user 为其 -a/-b LOGIN 槽，planMode 非空时固定会话 plan_cache_mode。
func m4515aOpenSlotPool(t *testing.T, ctx context.Context, envVar, wantRole, planMode string) *pgxpool.Pool {
	t.Helper()
	raw := os.Getenv(envVar)
	if raw == "" {
		t.Fatalf("%s is required for postgresintegration", envVar)
	}
	cfg, err := pgxpool.ParseConfig(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", envVar, err)
	}
	cfg.MaxConns = 1
	if planMode != "" {
		cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = planMode
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open %s: %v", envVar, err)
	}
	t.Cleanup(pool.Close)
	var current, session, mode string
	if err := pool.QueryRow(ctx, `SELECT current_user, session_user, current_setting('plan_cache_mode')`).
		Scan(&current, &session, &mode); err != nil {
		t.Fatalf("identify %s: %v", envVar, err)
	}
	if wantRole != "" && (current != wantRole || (session != wantRole+"-a" && session != wantRole+"-b")) {
		t.Fatalf("%s current_user=%q session_user=%q, want %s via its LOGIN slot", envVar, current, session, wantRole)
	}
	if planMode != "" && mode != planMode {
		t.Fatalf("%s plan_cache_mode=%q, want %q", envVar, mode, planMode)
	}
	return pool
}

func m4515aPgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

type m4515aITIDs struct {
	org, server, agent string
}

func m4515aITFixture(t *testing.T, ctx context.Context, owner *pgxpool.Pool, index int) m4515aITIDs {
	t.Helper()
	ids := m4515aITIDs{
		org:    fmt.Sprintf("51500000-0000-4000-8000-0000000002%02d", index),
		server: fmt.Sprintf("51500000-0000-4000-8000-0000000003%02d", index),
		agent:  fmt.Sprintf("51500000-0000-4000-8000-0000000004%02d", index),
	}
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM attack_chains WHERE org_id=$1::uuid`,
			`DELETE FROM finding_ingest_keys WHERE event_id IN (SELECT id FROM events WHERE org_id=$1::uuid)`,
			`DELETE FROM findings WHERE org_id=$1::uuid`,
			`DELETE FROM events WHERE org_id=$1::uuid`,
			`DELETE FROM agents WHERE org_id=$1::uuid`,
			`DELETE FROM servers WHERE org_id=$1::uuid`,
			`DELETE FROM organizations WHERE id=$1::uuid`,
		} {
			_, _ = owner.Exec(c, statement, ids.org)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,$2)`, []any{ids.org, fmt.Sprintf("m4515a-%d", index)}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,$3,'offline')`,
			[]any{ids.server, ids.org, fmt.Sprintf("m4515a-edge-%d", index)}},
		{`INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,'offline',$4,'m4515a')`,
			[]any{ids.agent, ids.server, ids.org, strings.Repeat(fmt.Sprintf("%02x", 0xc0+index), 32)}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}
	return ids
}

// m4515aAssertPoisonRejected 证明未规范化的原毒丸样本在 Worker 槽下确定性失败，从而锁定
// “修复前这些事件会以普通 Handler error 永久留在 PEL”的前提。
func m4515aAssertPoisonRejected(t *testing.T, ctx context.Context, owner *pgxpool.Pool, worker, api *storage.Postgres,
	ids m4515aITIDs) {
	t.Helper()
	_, err := worker.InsertEvent(ctx, storage.EventRow{AgentID: ids.agent, OrgID: ids.org, ServerID: ids.server,
		AgentSeq: 1, Type: "webshell", TraceKey: m4515aIncompressible(3000),
		Data: map[string]any{"title": "t", "severity": "high", "score": 80}})
	if code := m4515aPgCode(err); code != "54000" {
		t.Fatalf("超长 trace_key 原样写入 = %v (code %q), want 54000", err, code)
	}
	_, err = worker.InsertEvent(ctx, storage.EventRow{AgentID: ids.agent, OrgID: ids.org, ServerID: ids.server,
		AgentSeq: 2, Type: "webshell", TraceKey: "m4515a:ok",
		Data: map[string]any{"title": "t\x00", "severity": "high", "score": 80}})
	if code := m4515aPgCode(err); code != "22P05" {
		t.Fatalf("events.data 含 NUL 原样写入 = %v (code %q), want 22P05", err, code)
	}
	_, _, err = worker.InsertFinding(ctx, storage.FindingRow{OrgID: ids.org, ServerID: ids.server,
		Type: "webshell", Title: "t", Description: "d\x00", Score: 80, Confidence: 0.5, Severity: "high"})
	if code := m4515aPgCode(err); code != "22021" {
		t.Fatalf("Finding 正文含 NUL 原样写入 = %v (code %q), want 22021", err, code)
	}
	// 超限标题可以写入，但让整页 Findings 读侧 fail-closed（读侧红线不得放宽，#378）。
	poisonID, inserted, err := worker.InsertFinding(ctx, storage.FindingRow{OrgID: ids.org, ServerID: ids.server,
		Type: "webshell", Title: strings.Repeat("中", 2000), Score: 80, Confidence: 0.5, Severity: "high"})
	if err != nil || !inserted {
		t.Fatalf("超限标题 Finding 写入 = (%q,%v,%v)", poisonID, inserted, err)
	}
	if _, err := api.ListFindings(ctx, storage.FindingQuery{OrgID: ids.org, Limit: 50}); !errors.Is(err, storage.ErrInvalidFindingList) {
		t.Fatalf("超限标题未令列表 fail-closed：%v", err)
	}
	if _, err := owner.Exec(ctx, `DELETE FROM findings WHERE id=$1::uuid`, poisonID); err != nil {
		t.Fatalf("remove poison finding: %v", err)
	}
	var leftovers int
	if err := owner.QueryRow(ctx, `SELECT (SELECT count(*) FROM events WHERE org_id=$1::uuid) +
		(SELECT count(*) FROM findings WHERE org_id=$1::uuid) +
		(SELECT count(*) FROM event_ingest_keys WHERE agent_id=$2::uuid)`, ids.org, ids.agent).Scan(&leftovers); err != nil ||
		leftovers != 0 {
		t.Fatalf("毒丸写入留下 %d 行 err=%v，want 全部回滚", leftovers, err)
	}
}

func TestPersistBoundsPostgresRoundTripIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	owner := m4515aOpenSlotPool(t, ctx, "TEST_DATABASE_URL", "", "")

	for index, mode := range []string{"auto", "force_generic_plan"} {
		t.Run(mode, func(t *testing.T) {
			ids := m4515aITFixture(t, ctx, owner, index)
			worker := storage.NewWithPool(m4515aOpenSlotPool(t, ctx, "TEST_WORKER_DATABASE_URL", "sentineledr-worker", mode), nil)
			api := storage.NewWithPool(m4515aOpenSlotPool(t, ctx, "TEST_API_DATABASE_URL", "sentineledr-api", mode), nil)

			m4515aAssertPoisonRejected(t, ctx, owner, worker, api, ids)

			p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, worker, discardLog()).
				WithChains(chain.New(0), worker)
			shared := m4515aIncompressible(3000)
			var records []pipeline.Record
			for i := 0; i < 6; i++ {
				rec := m4515aHostileRecord(uint64(101+i), shared, "/www/wwwroot/m4515a/x.php")
				rec.AgentID = ids.agent
				records = append(records, rec)
			}
			// 一条短 trace_key 含 NUL、标题正常的记录：事件资产读面同样可读。
			nulTrace := webshellRecord()
			nulTrace.AgentID = ids.agent
			nulTrace.Event.Seq = 107
			nulTrace.Event.Severity = "critical"
			nulTrace.Event.Title = "m4515a nul trace"
			nulTrace.Event.TraceKey = "m4515a:\x00nul"
			nulTrace.Event.Entities = map[string]string{"file": "/www/wwwroot/m4515a/other.php", "ip": "45.9.148.98"}
			nulTrace.Event.Data = map[string]any{"snippet": "a\x00b"}
			nulTrace.Event.Timestamp = time.Date(2026, 10, 14, 2, 0, 0, 0, time.UTC)
			records = append(records, nulTrace)

			for i, rec := range records {
				if err := p.Handle(ctx, rec); err != nil {
					t.Fatalf("Handle #%d: %v", i, err)
				}
			}
			// PEL 重投：幂等键命中后不得重复落库，也不得返回错误。
			if err := p.Handle(ctx, records[0]); err != nil {
				t.Fatalf("replay Handle: %v", err)
			}

			var events, findings, chains, timeline int
			if err := owner.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM events WHERE org_id=$1::uuid),
				(SELECT count(*) FROM findings WHERE org_id=$1::uuid),
				(SELECT count(*) FROM attack_chains WHERE org_id=$1::uuid),
				(SELECT count(*) FROM attack_chain_events ce JOIN attack_chains c ON c.id=ce.chain_id WHERE c.org_id=$1::uuid)`,
				ids.org).Scan(&events, &findings, &chains, &timeline); err != nil {
				t.Fatalf("count rows: %v", err)
			}
			if events != 7 || findings != 7 || chains != 2 || timeline != 7 {
				t.Fatalf("events=%d findings=%d chains=%d timeline=%d, want 7/7/2/7", events, findings, chains, timeline)
			}
			wantTraces := map[string]bool{normalizePersistedTraceKey(shared): true,
				normalizePersistedTraceKey(nulTrace.Event.TraceKey): true}
			rows, err := owner.Query(ctx, `SELECT trace_key, octet_length(trace_key),
				COALESCE(data->'detail'->>'snippet',''), position('\u0000' in data::text)
				FROM events WHERE org_id=$1::uuid`, ids.org)
			if err != nil {
				t.Fatalf("read events: %v", err)
			}
			for rows.Next() {
				var trace, snippet string
				var size, nulPos int
				if err := rows.Scan(&trace, &size, &snippet, &nulPos); err != nil {
					t.Fatalf("scan event: %v", err)
				}
				if !wantTraces[trace] || size > maxPersistedTraceKeyBytes {
					t.Fatalf("trace_key 未按规范化落库：len=%d", size)
				}
				if snippet != "x\uFFFDy" && snippet != "a\uFFFDb" {
					t.Fatalf("events.data 中 NUL 未换成 U+FFFD：%q", snippet)
				}
				if nulPos != 0 {
					t.Fatal("events.data 文本含字面 \\u0000")
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				t.Fatalf("iterate events: %v", err)
			}

			var nulEventID string
			var nulEventAt time.Time
			if err := owner.QueryRow(ctx, `SELECT id::text, created_at FROM events
				WHERE org_id=$1::uuid AND agent_seq=107`, ids.org).Scan(&nulEventID, &nulEventAt); err != nil {
				t.Fatalf("locate NUL-trace event: %v", err)
			}

			// API 槽经既有 Store 方法读取：同一连接重复 ≥6 次，任何一次整页失败都不允许。
			for round := 0; round < 6; round++ {
				items, err := api.ListFindings(ctx, storage.FindingQuery{OrgID: ids.org, Limit: 50})
				if err != nil || len(items) != 7 {
					t.Fatalf("round %d ListFindings = %d items, %v", round, len(items), err)
				}
				for _, item := range items {
					got, err := api.GetFinding(ctx, ids.org, item.ID)
					if err != nil || got.ID != item.ID {
						t.Fatalf("round %d GetFinding(%s) = %v", round, item.ID, err)
					}
					if len(got.Title) > storage.MaxFindingTitleBytes || len(got.Entities) > storage.MaxFindingEntities {
						t.Fatalf("读回 Finding 越界：title=%d entities=%d", len(got.Title), len(got.Entities))
					}
				}
				list, err := api.ListChains(ctx, storage.ChainQuery{OrgID: ids.org, Limit: 50})
				if err != nil || len(list) != 2 {
					t.Fatalf("round %d ListChains = %d chains, %v", round, len(list), err)
				}
				steps := 0
				for _, head := range list {
					detail, err := api.GetChain(ctx, ids.org, head.ID)
					if err != nil {
						t.Fatalf("round %d GetChain(%s): %v", round, head.ID, err)
					}
					steps += len(detail.Timeline)
				}
				if steps != 7 {
					t.Fatalf("round %d timeline steps=%d, want 7", round, steps)
				}
				asset, err := api.GetEventAsset(ctx, ids.org, nulEventID, nulEventAt)
				if err != nil || asset.Title != "m4515a nul trace" {
					t.Fatalf("round %d GetEventAsset = (%+v,%v)", round, asset, err)
				}
			}
		})
	}
}
