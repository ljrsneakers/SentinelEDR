//go:build postgresintegration

package storage

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// TestFindingNoOpForgedFutureVersionIntegration 经真实 API LOGIN 槽证明：目标状态/负责人已
// 成立时，大于当前版本的 expected 被按版本冲突拒绝（M4.506a / D-45），既不提交成功、不递增
// 版本、不写审计，批量中同批其它真实变更也整批回滚；expected≤当前版本的幂等收敛与真实变更
// 保持原语义。负责人写入含 `$4::uuid IS NULL OR EXISTS(users)` 可选分支，故两种计划模式各跑一遍。
func TestFindingNoOpForgedFutureVersionIntegration(t *testing.T) {
	for index, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runFindingNoOpForgedFutureVersionIntegration(t, mode, index) })
	}
}

func runFindingNoOpForgedFutureVersionIntegration(t *testing.T, planMode string, index int) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	requireIntegrationServices(t, apiIntegrationService)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServicePlanModeStore(t, ctx, apiIntegrationService, planMode)

	prefix := []string{"f5060000", "f5060001"}[index]
	var (
		orgID      = prefix + "-0000-4000-8000-000000000001"
		actorID    = prefix + "-0000-4000-8000-000000000002"
		assigneeID = prefix + "-0000-4000-8000-000000000003"
		serverID   = prefix + "-0000-4000-8000-000000000004"
		findingA   = prefix + "-0000-4000-8000-00000000000a" // investigating v4，已分配 assignee_version=3
		findingB   = prefix + "-0000-4000-8000-00000000000b" // open v1，未分配 assignee_version=1
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupFindingCollaborationOrg(cleanupCtx, raw, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4506')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$3::uuid,'m4506-actor','$argon2id$bounded','analyst',true),
		($2::uuid,$3::uuid,'m4506-assignee','$argon2id$bounded','analyst',true)`,
		actorID, assigneeID, orgID); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status,version,assignee_user_id,assignee_version)
		VALUES ($1::uuid,$3::uuid,$4::uuid,'process','m4506-a',80,0.8,'high','investigating',4,$5::uuid,3),
		       ($2::uuid,$3::uuid,$4::uuid,'process','m4506-b',80,0.8,'high','open',1,NULL,1)`,
		findingA, findingB, orgID, serverID, assigneeID); err != nil {
		t.Fatalf("seed findings: %v", err)
	}

	type fact struct {
		status, assignee        string
		version, assigneeVer    int64
		statusAudits, assignAud int64
	}
	observe := func(findingID string) fact {
		t.Helper()
		var got fact
		if err := raw.QueryRow(ctx, `SELECT status::text,COALESCE(assignee_user_id::text,''),version,assignee_version,
		       (SELECT count(*) FROM audit_logs WHERE org_id=$2::uuid AND target_id=$1 AND action='finding.status_changed'),
		       (SELECT count(*) FROM audit_logs WHERE org_id=$2::uuid AND target_id=$1 AND action='finding.assignee_changed')
		  FROM findings WHERE id=$1::uuid`, findingID, orgID).Scan(&got.status, &got.assignee,
			&got.version, &got.assigneeVer, &got.statusAudits, &got.assignAud); err != nil {
			t.Fatalf("observe %s: %v", findingID, err)
		}
		return got
	}
	want := func(findingID string, expected fact) {
		t.Helper()
		if got := observe(findingID); got != expected {
			t.Fatalf("finding %s persisted=%+v want=%+v", findingID, got, expected)
		}
	}
	initialA := fact{status: "investigating", assignee: assigneeID, version: 4, assigneeVer: 3}
	initialB := fact{status: "open", version: 1, assigneeVer: 1}

	// 单条状态：伪造更大版本冲突且零写入；相等与较小版本仍幂等返回当前版本。
	if _, err := store.UpdateFindingStatus(ctx, FindingStatusUpdate{OrgID: orgID, ActorUserID: actorID,
		FindingID: findingA, Status: "investigating", ExpectedVersion: 5}); !errors.Is(err, ErrFindingStatusVersionConflict) {
		t.Fatalf("forged single status err=%v, want version conflict", err)
	}
	for _, expected := range []int64{4, 1} {
		got, err := store.UpdateFindingStatus(ctx, FindingStatusUpdate{OrgID: orgID, ActorUserID: actorID,
			FindingID: findingA, Status: "investigating", ExpectedVersion: expected})
		if err != nil || got != (FindingStatusResult{ID: findingA, Status: "investigating", Version: 4}) {
			t.Fatalf("idempotent single status expected=%d got=%+v err=%v", expected, got, err)
		}
	}
	want(findingA, initialA)

	// 批量状态：A 伪造 + B 真实变更 → 整批冲突，B 不被部分提交。
	if _, err := store.BatchUpdateFindingStatus(ctx, FindingStatusBatchUpdate{OrgID: orgID, ActorUserID: actorID,
		Status: "investigating", Items: []FindingStatusBatchItem{
			{FindingID: findingA, ExpectedVersion: 5}, {FindingID: findingB, ExpectedVersion: 1},
		}}); !errors.Is(err, ErrFindingStatusVersionConflict) {
		t.Fatalf("forged batch status err=%v, want version conflict", err)
	}
	want(findingA, initialA)
	want(findingB, initialB)
	batch, err := store.BatchUpdateFindingStatus(ctx, FindingStatusBatchUpdate{OrgID: orgID, ActorUserID: actorID,
		Status: "investigating", Items: []FindingStatusBatchItem{
			{FindingID: findingA, ExpectedVersion: 4}, {FindingID: findingB, ExpectedVersion: 1},
		}})
	if err != nil || batch.Count != 2 || batch.Items[0].Version != 4 || batch.Items[1].Version != 2 {
		t.Fatalf("honest batch status=%+v err=%v", batch, err)
	}
	afterStatusB := fact{status: "investigating", version: 2, assigneeVer: 1, statusAudits: 1}
	want(findingA, initialA)
	want(findingB, afterStatusB)

	// 单条负责人：同上语义。
	if _, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{OrgID: orgID, ActorUserID: actorID,
		FindingID: findingA, AssigneeUserID: assigneeID, ExpectedAssignmentVersion: 4}); !errors.Is(err, ErrFindingAssignmentVersionConflict) {
		t.Fatalf("forged single assignment err=%v, want version conflict", err)
	}
	for _, expected := range []int64{3, 1} {
		got, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{OrgID: orgID, ActorUserID: actorID,
			FindingID: findingA, AssigneeUserID: assigneeID, ExpectedAssignmentVersion: expected})
		if err != nil || got.AssigneeUserID != assigneeID || got.AssignmentVersion != 3 {
			t.Fatalf("idempotent single assignment expected=%d got=%+v err=%v", expected, got, err)
		}
	}
	want(findingA, initialA)

	// 批量负责人：A 伪造 + B 真实分配 → 整批冲突；诚实版本则 B 恰好分配一次。
	if _, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{OrgID: orgID,
		ActorUserID: actorID, AssigneeUserID: assigneeID, Items: []FindingAssignmentBatchItem{
			{FindingID: findingA, ExpectedAssignmentVersion: 4}, {FindingID: findingB, ExpectedAssignmentVersion: 1},
		}}); !errors.Is(err, ErrFindingAssignmentVersionConflict) {
		t.Fatalf("forged batch assignment err=%v, want version conflict", err)
	}
	want(findingA, initialA)
	want(findingB, afterStatusB)
	assigned, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{OrgID: orgID,
		ActorUserID: actorID, AssigneeUserID: assigneeID, Items: []FindingAssignmentBatchItem{
			{FindingID: findingA, ExpectedAssignmentVersion: 3}, {FindingID: findingB, ExpectedAssignmentVersion: 1},
		}})
	if err != nil || assigned.Count != 2 || assigned.Items[0].AssignmentVersion != 3 || assigned.Items[1].AssignmentVersion != 2 {
		t.Fatalf("honest batch assignment=%+v err=%v", assigned, err)
	}
	want(findingA, initialA)
	want(findingB, fact{status: "investigating", assignee: assigneeID, version: 2, assigneeVer: 2,
		statusAudits: 1, assignAud: 1})
}
