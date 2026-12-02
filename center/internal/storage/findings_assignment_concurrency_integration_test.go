//go:build postgresintegration

package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// m4500AssignmentRounds 是每个（计划模式 × 场景 × 是否门控）组合的并发轮数。
const m4500AssignmentRounds = 50

// m4500AssignmentContender 是一个独立的 API LOGIN 槽单连接池。每个并发方独占一条连接，
// 两方真实并行进入 PostgreSQL；旧用例共用 MaxConns=1 的池，会在连接池层排队串行（D-40）。
type m4500AssignmentContender struct {
	pool  *pgxpool.Pool
	store *Postgres
}

// m4500AssignmentOp 描述一方的写入：单个 Finding 走 UpdateFindingAssignment，多个走
// BatchUpdateFindingAssignment（请求顺序刻意与 Store 内部 UUID 锁序相反）。
type m4500AssignmentOp struct {
	actorID  string
	targetID string
	findings []string
}

type m4500AssignmentOutcome struct {
	items []FindingAssignment
	err   error
}

func (op m4500AssignmentOp) run(ctx context.Context, store *Postgres, orgID string) m4500AssignmentOutcome {
	if len(op.findings) == 1 {
		result, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{
			OrgID: orgID, ActorUserID: op.actorID, FindingID: op.findings[0],
			AssigneeUserID: op.targetID, ExpectedAssignmentVersion: 1,
		})
		if err != nil {
			return m4500AssignmentOutcome{err: err}
		}
		return m4500AssignmentOutcome{items: []FindingAssignment{result}}
	}
	items := make([]FindingAssignmentBatchItem, 0, len(op.findings))
	for _, id := range op.findings {
		items = append(items, FindingAssignmentBatchItem{FindingID: id, ExpectedAssignmentVersion: 1})
	}
	result, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: op.actorID, AssigneeUserID: op.targetID, Items: items,
	})
	if err != nil {
		return m4500AssignmentOutcome{err: err}
	}
	return m4500AssignmentOutcome{items: result.Items}
}

// m4500ClassifyAssignmentError 把 Store 错误映射为 API 层既有语义，便于统计失败率。
func m4500ClassifyAssignmentError(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrFindingAssignmentVersionConflict):
		return "conflict(409)"
	case errors.Is(err, ErrInvalidFindingAssignmentResult):
		return "invalid-result(500)"
	case errors.Is(err, ErrInvalidFindingAssignmentBatch):
		return "invalid-batch(500)"
	default:
		return "other(500): " + err.Error()
	}
}

// m4500WaitLockWaiters 等待两个并发方的后端都阻塞在行锁上，确保唤醒时必经 EvalPlanQual。
func m4500WaitLockWaiters(ctx context.Context, observer *pgxpool.Pool, pids [2]int32) error {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := observer.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		      WHERE pid = ANY($1::int4[]) AND wait_event_type='Lock'`, pids[:]).Scan(&waiting); err != nil {
			return fmt.Errorf("observe lock waiters: %w", err)
		}
		if waiting == len(pids) {
			return nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	return errors.New("contenders did not both wait on the gated finding row lock")
}

// m4500RunAssignmentRound 让两方同时出发。gateFinding 非空时，先由 owner 事务锁住该行，
// 等两方后端都排队等锁后再释放：先拿到锁者提交新负责人，另一方必然在等锁唤醒后
// 以 EvalPlanQual 重取已变更的 findings 行，这正是 D-40 的确定性触发条件。
func m4500RunAssignmentRound(ctx context.Context, observer, blocker *pgxpool.Pool, orgID string,
	contenders [2]m4500AssignmentContender, ops [2]m4500AssignmentOp, gateFinding string,
) ([2]m4500AssignmentOutcome, error) {
	var outcomes [2]m4500AssignmentOutcome
	roundCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var gate pgx.Tx
	var pids [2]int32
	if gateFinding != "" {
		for i, contender := range contenders {
			if err := contender.pool.QueryRow(roundCtx, `SELECT pg_backend_pid()`).Scan(&pids[i]); err != nil {
				return outcomes, fmt.Errorf("contender pid: %w", err)
			}
		}
		tx, err := blocker.Begin(roundCtx)
		if err != nil {
			return outcomes, fmt.Errorf("begin gate: %w", err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(roundCtx, `SELECT 1 FROM findings WHERE id=$1::uuid FOR UPDATE`, gateFinding); err != nil {
			return outcomes, fmt.Errorf("lock gate: %w", err)
		}
		gate = tx
	}

	type indexed struct {
		index int
		out   m4500AssignmentOutcome
	}
	start := make(chan struct{})
	results := make(chan indexed, len(contenders))
	for i := range contenders {
		go func() {
			<-start
			results <- indexed{index: i, out: ops[i].run(roundCtx, contenders[i].store, orgID)}
		}()
	}
	close(start)

	var gateErr error
	if gate != nil {
		gateErr = m4500WaitLockWaiters(roundCtx, observer, pids)
		// 门控事务只持行锁、不改数据；回滚即释放锁，且免去一次提交刷盘。
		if err := gate.Rollback(roundCtx); err != nil && gateErr == nil {
			gateErr = fmt.Errorf("release gate: %w", err)
		}
	}
	for range contenders {
		select {
		case r := <-results:
			outcomes[r.index] = r.out
		case <-roundCtx.Done():
			return outcomes, errors.New("round timed out")
		}
	}
	return outcomes, gateErr
}

// TestFindingAssignmentLockWakeupConcurrencyIntegration 回归 M4.500a / D-40：负责人分派
// 在等锁唤醒后不得把并发失败方误判为坏成功值。旧 `LEFT JOIN users … FOR UPDATE OF f`
// 唤醒后 EvalPlanQual 只重取 findings，users 沿用旧匹配行被空扩展，fields_ok=false，
// 不同目标的失败方得 500 而非 409，同目标重放得 500 而非幂等成功。
//
// 每个计划模式（定制计划 auto 与 force_generic_plan）各用三个独立 API LOGIN 槽连接：
// 两个并发写入方与一个读回方。五个场景（单条不同/相同目标、单条解除对分配、批量对单条
// 不同/相同目标，后两者交替在批量锁序第一、第二个 Finding 上碰撞）各跑门控与非门控
// 各 m4500AssignmentRounds 轮；每轮使用新 Finding，交替从未分配或已分配起步，逐轮核对
// 胜负语义、持久状态、恰一条审计/通知及 API 槽读回。
func TestFindingAssignmentLockWakeupConcurrencyIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	// 1,000 轮真实提交受宿主刷盘延迟支配（Docker Desktop 上单次约 40–60 ms），预留宽裕上限。
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	blocker := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(blocker)

	const (
		orgID    = "f5000000-0000-4000-8000-000000000001"
		serverID = "f5000000-0000-4000-8000-000000000002"
		actorAID = "f5000000-0000-4000-8000-0000000000a1"
		actorBID = "f5000000-0000-4000-8000-0000000000a2"
		aliceID  = "f5000000-0000-4000-8000-0000000000b1"
		bobID    = "f5000000-0000-4000-8000-0000000000b2"
		carolID  = "f5000000-0000-4000-8000-0000000000b3"
	)
	usernames := map[string]string{
		aliceID: "m4500-alice", bobID: "m4500-bob", carolID: "m4500-carol",
	}
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM user_notifications WHERE org_id=$1::uuid`,
			`DELETE FROM audit_logs WHERE org_id=$1::uuid`,
			`DELETE FROM findings WHERE org_id=$1::uuid`,
			`DELETE FROM users WHERE org_id=$1::uuid`,
			`DELETE FROM organizations WHERE id=$1::uuid`,
		} {
			_, _ = owner.Exec(c, statement, orgID)
		}
	}
	cleanup()
	defer cleanup()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4500a')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$6::uuid,'m4500-actor-a','$argon2id$bounded','analyst',true),
		($2::uuid,$6::uuid,'m4500-actor-b','$argon2id$bounded','admin',true),
		($3::uuid,$6::uuid,'m4500-alice','$argon2id$bounded','analyst',true),
		($4::uuid,$6::uuid,'m4500-bob','$argon2id$bounded','viewer',true),
		($5::uuid,$6::uuid,'m4500-carol','$argon2id$bounded','analyst',true)`,
		actorAID, actorBID, aliceID, bobID, carolID, orgID); err != nil {
		t.Fatalf("seed users: %v", err)
	}

	type scenario struct {
		name    string
		batch   bool
		bothWin bool
		// initialCarol/ops/gate 均按轮次确定，使起步状态与碰撞位置交替覆盖。
		initialCarol func(round int) bool
		ops          func(f1, f2 string, round int) [2]m4500AssignmentOp
		gate         func(f1, f2 string, round int) string
	}
	alternate := func(round int) bool { return round%2 == 1 }
	collide := func(f1, f2 string, round int) string {
		if (round/2)%2 == 1 {
			return f2
		}
		return f1
	}
	scenarios := []scenario{
		{
			name: "single-different-targets", initialCarol: alternate,
			ops: func(f1, _ string, _ int) [2]m4500AssignmentOp {
				return [2]m4500AssignmentOp{
					{actorID: actorAID, targetID: aliceID, findings: []string{f1}},
					{actorID: actorBID, targetID: bobID, findings: []string{f1}},
				}
			},
			gate: func(f1, _ string, _ int) string { return f1 },
		},
		{
			name: "single-same-target", bothWin: true, initialCarol: alternate,
			ops: func(f1, _ string, _ int) [2]m4500AssignmentOp {
				return [2]m4500AssignmentOp{
					{actorID: actorAID, targetID: aliceID, findings: []string{f1}},
					{actorID: actorBID, targetID: aliceID, findings: []string{f1}},
				}
			},
			gate: func(f1, _ string, _ int) string { return f1 },
		},
		{
			name: "single-unassign-vs-assign", initialCarol: func(int) bool { return true },
			ops: func(f1, _ string, _ int) [2]m4500AssignmentOp {
				return [2]m4500AssignmentOp{
					{actorID: actorAID, targetID: "", findings: []string{f1}},
					{actorID: actorBID, targetID: bobID, findings: []string{f1}},
				}
			},
			gate: func(f1, _ string, _ int) string { return f1 },
		},
		{
			name: "batch-vs-single-different-targets", batch: true,
			initialCarol: func(round int) bool { return round%2 == 0 },
			ops: func(f1, f2 string, round int) [2]m4500AssignmentOp {
				return [2]m4500AssignmentOp{
					{actorID: actorAID, targetID: aliceID, findings: []string{f2, f1}},
					{actorID: actorBID, targetID: bobID, findings: []string{collide(f1, f2, round)}},
				}
			},
			gate: collide,
		},
		{
			name: "batch-vs-single-same-target", batch: true, bothWin: true,
			initialCarol: func(round int) bool { return round%2 == 0 },
			ops: func(f1, f2 string, round int) [2]m4500AssignmentOp {
				return [2]m4500AssignmentOp{
					{actorID: actorAID, targetID: aliceID, findings: []string{f2, f1}},
					{actorID: actorBID, targetID: aliceID, findings: []string{collide(f1, f2, round)}},
				}
			},
			gate: collide,
		},
	}

	expectAssignment := func(findingID, assigneeID string, version int64) FindingAssignment {
		if assigneeID == "" {
			return FindingAssignment{FindingID: findingID, AssignmentVersion: version}
		}
		return FindingAssignment{
			FindingID: findingID, AssigneeUserID: assigneeID, AssigneeUsername: usernames[assigneeID],
			AssigneeActive: true, AssignmentVersion: version,
		}
	}

	sequence := 0
	for modeIndex, mode := range []string{"auto", "force_generic_plan"} {
		var contenders [2]m4500AssignmentContender
		for i := range contenders {
			pool := openPlanModeIntegrationPool(t, ctx, apiURL, mode, "sentineledr-api")
			contenders[i] = m4500AssignmentContender{pool: pool, store: NewWithPool(pool, nil)}
		}
		reader := NewWithPool(openPlanModeIntegrationPool(t, ctx, apiURL, mode, "sentineledr-api"), nil)

		for scenarioIndex, sc := range scenarios {
			for _, gated := range []bool{true, false} {
				label := fmt.Sprintf("%s/%s/gated=%v", mode, sc.name, gated)
				tally := map[string]int{}
				started := time.Now()
				bad := 0
				var firstBad []string
				reportBad := func(round int, format string, args ...any) {
					bad++
					if len(firstBad) < 3 {
						firstBad = append(firstBad, fmt.Sprintf("round %d: ", round)+fmt.Sprintf(format, args...))
					}
				}
				// 每轮都用全新 Finding（F1 < F2 即批量内部锁序），整组一次性写入夹具，
				// 避免逐轮提交刷盘拖慢真实并发轮次。
				type roundFixture struct{ f1, f2, initial string }
				fixtures := make([]roundFixture, m4500AssignmentRounds)
				var seedIDs, seedAssignees []string
				for round := range fixtures {
					sequence++
					fixture := roundFixture{
						f1: fmt.Sprintf("f5000000-%04x-4%03x-8000-%012x", modeIndex+1, scenarioIndex, 2*sequence),
						f2: fmt.Sprintf("f5000000-%04x-4%03x-8000-%012x", modeIndex+1, scenarioIndex, 2*sequence+1),
					}
					if sc.initialCarol(round) {
						fixture.initial = carolID
					}
					fixtures[round] = fixture
					seedIDs = append(seedIDs, fixture.f1)
					seedAssignees = append(seedAssignees, fixture.initial)
					if sc.batch {
						seedIDs = append(seedIDs, fixture.f2)
						seedAssignees = append(seedAssignees, fixture.initial)
					}
				}
				if _, err := owner.Exec(ctx, `INSERT INTO findings
					(id,org_id,server_id,type,title,score,confidence,severity,status,assignee_user_id,assignee_version)
					SELECT s.id::uuid,$3::uuid,$4::uuid,'process','m4500a',80,0.8,'high','open',NULLIF(s.assignee,'')::uuid,1
					  FROM unnest($1::text[],$2::text[]) AS s(id,assignee)`,
					seedIDs, seedAssignees, orgID, serverID); err != nil {
					t.Fatalf("%s seed findings: %v", label, err)
				}
				for round, fixture := range fixtures {
					f1, f2, initial := fixture.f1, fixture.f2, fixture.initial
					findings := []string{f1}
					if sc.batch {
						findings = append(findings, f2)
					}
					ops := sc.ops(f1, f2, round)
					gateFinding := ""
					if gated {
						gateFinding = sc.gate(f1, f2, round)
					}
					outcomes, runErr := m4500RunAssignmentRound(ctx, owner, blocker, orgID, contenders, ops, gateFinding)
					classes := [2]string{m4500ClassifyAssignmentError(outcomes[0].err), m4500ClassifyAssignmentError(outcomes[1].err)}
					tally[classes[0]+" | "+classes[1]]++
					if runErr != nil {
						reportBad(round, "round error: %v", runErr)
						continue
					}

					successes, conflicts := 0, 0
					for _, class := range classes {
						switch class {
						case "ok":
							successes++
						case "conflict(409)":
							conflicts++
						}
					}
					if sc.bothWin && successes != 2 {
						reportBad(round, "outcomes=%q, want both ok (idempotent same-target replay)", classes)
						continue
					}
					if !sc.bothWin && (successes != 1 || conflicts != 1) {
						reportBad(round, "outcomes=%q, want exactly one ok and one conflict(409)", classes)
						continue
					}

					// 成功值：每条必须为本方目标、版本恰为 2，且同一 Finding 的多份成功值完全一致。
					reported := map[string]FindingAssignment{}
					writers := map[string][]string{}
					consistent := true
					for i, out := range outcomes {
						if out.err != nil {
							continue
						}
						if len(out.items) != len(ops[i].findings) {
							consistent = false
							break
						}
						for k, item := range out.items {
							want := expectAssignment(ops[i].findings[k], ops[i].targetID, 2)
							if item != want {
								consistent = false
								break
							}
							if previous, seen := reported[item.FindingID]; seen && previous != item {
								consistent = false
								break
							}
							reported[item.FindingID] = item
							writers[item.FindingID] = append(writers[item.FindingID], ops[i].actorID)
						}
					}
					if !consistent {
						reportBad(round, "inconsistent success values: %+v / %+v", outcomes[0].items, outcomes[1].items)
						continue
					}

					for _, id := range findings {
						want, changed := reported[id]
						if !changed {
							want = expectAssignment(id, initial, 1)
						}
						var dbAssignee string
						var dbVersion int64
						if err := owner.QueryRow(ctx, `SELECT COALESCE(assignee_user_id::text,''),assignee_version
							FROM findings WHERE id=$1::uuid AND org_id=$2::uuid`, id, orgID).Scan(&dbAssignee, &dbVersion); err != nil {
							t.Fatalf("%s read finding: %v", label, err)
						}
						if dbAssignee != want.AssigneeUserID || dbVersion != want.AssignmentVersion {
							reportBad(round, "finding %s persisted=(%q,%d) want=(%q,%d)", id, dbAssignee, dbVersion,
								want.AssigneeUserID, want.AssignmentVersion)
							break
						}

						// 版本只递增一次 ⇔ 恰一条审计，且其前后负责人、版本链与写入方一致。
						var audits, matchingAudits int
						if err := owner.QueryRow(ctx, `SELECT count(*),
							       count(*) FILTER (WHERE COALESCE(detail->>'from_assignee_user_id','')=$3
							                          AND COALESCE(detail->>'to_assignee_user_id','')=$4
							                          AND detail->>'from_assignment_version'='1'
							                          AND detail->>'to_assignment_version'='2'
							                          AND user_id::text = ANY($5::text[]))
							  FROM audit_logs
							 WHERE org_id=$1::uuid AND action='finding.assignee_changed' AND target_id=$2`,
							orgID, id, initial, want.AssigneeUserID, writers[id]).Scan(&audits, &matchingAudits); err != nil {
							t.Fatalf("%s count audits: %v", label, err)
						}
						wantAudits := 0
						if changed {
							wantAudits = 1
						}
						if audits != wantAudits || matchingAudits != wantAudits {
							reportBad(round, "finding %s audits=%d matching=%d want %d", id, audits, matchingAudits, wantAudits)
							break
						}

						// 新负责人非空时恰一条以该审计为来源的 assigned 通知；解除分配与未变更为零。
						var notifications, bound int
						if err := owner.QueryRow(ctx, `SELECT count(*),
							       count(*) FILTER (WHERE n.kind='assigned' AND n.recipient_user_id::text=$3 AND a.id IS NOT NULL)
							  FROM user_notifications n
							  LEFT JOIN audit_logs a ON a.id=n.source_audit_id AND a.org_id=n.org_id
							       AND a.action='finding.assignee_changed' AND a.target_id=n.finding_id::text
							 WHERE n.org_id=$1::uuid AND n.finding_id=$2::uuid`,
							orgID, id, want.AssigneeUserID).Scan(&notifications, &bound); err != nil {
							t.Fatalf("%s count notifications: %v", label, err)
						}
						wantNotifications := 0
						if changed && want.AssigneeUserID != "" {
							wantNotifications = 1
						}
						if notifications != wantNotifications || bound != wantNotifications {
							reportBad(round, "finding %s notifications=%d bound=%d want %d", id, notifications, bound, wantNotifications)
							break
						}

						// API LOGIN 槽读回与权威持久事实一致（同一计划模式）。
						got, err := reader.GetFindingAssignment(ctx, orgID, id)
						if err != nil || got != want {
							reportBad(round, "finding %s read-back=%+v err=%v want %+v", id, got, err, want)
							break
						}
					}
				}
				summary := make([]string, 0, len(tally))
				for key, count := range tally {
					summary = append(summary, fmt.Sprintf("%s=%d", key, count))
				}
				sort.Strings(summary)
				t.Logf("%s rounds=%d bad=%d elapsed=%s outcomes{%s}", label, m4500AssignmentRounds, bad,
					time.Since(started).Round(time.Millisecond), strings.Join(summary, ", "))
				if bad > 0 {
					t.Errorf("%s: %d/%d rounds violated assignment concurrency semantics; first: %s",
						label, bad, m4500AssignmentRounds, strings.Join(firstBad, " || "))
				}
			}
		}
	}
}
