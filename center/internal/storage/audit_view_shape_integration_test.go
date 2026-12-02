//go:build postgresintegration

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// M4.494a 审计安全 View 形态修正（0106）的真实 PostgreSQL 证明。写入一律走生产 Store 或
// 0103 的定义者协议函数，审计目录一律经部署的 API LOGIN 槽读取，从而同时证明 View 语义
// 与 API capability 的 ACL；pgxmock 无法证伪二者。

// auditViewFieldsOK 经 API 槽读取单条审计在安全 View 中的 fields_ok 判定。刻意扫描进 bool：
// 伪造行必须得到显式 false；NULL 虽同样令 Go 读侧失败关闭，却不是本分支承诺的判定形态。
func auditViewFieldsOK(t *testing.T, ctx context.Context, apiPool *pgxpool.Pool, orgID string, auditID int64) bool {
	t.Helper()
	var ok bool
	if err := apiPool.QueryRow(ctx,
		`SELECT fields_ok FROM api_audit_activity WHERE org_id=$1::uuid AND audit_id=$2`,
		orgID, auditID).Scan(&ok); err != nil {
		t.Fatalf("read fields_ok of audit %d: %v", auditID, err)
	}
	return ok
}

// TestAISettingsAuditDefaultOrgDirectoryIntegration 证明 D-32：默认单租户组织
// 00000000-0000-0000-0000-000000000001 的版本位/变体位为 0，0073 的 ai_setting 分支曾以
// v1–v5 正则校验等于组织 id 的 target_id，保存 AI 设置后组织审计目录整页失败关闭。
// 0106 后同一 API 槽可读出完整目录与精确投影。用例只写本用例专属操作者的审计；若库中
// 原本没有默认组织 AI 设置，结束时删除以复原，否则沿用既有版本继续 CAS，不破坏既有配置。
func TestAISettingsAuditDefaultOrgDirectoryIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, apiPool := openDefenseDepthPools(t, ctx)
	store := NewWithPool(apiPool, nil)

	const actorID = "49404000-0000-4000-8000-000000000001"
	cleanupActor := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM audit_logs WHERE org_id=$1::uuid AND user_id=$2::uuid`, DefaultOrgID, actorID)
		_, _ = owner.Exec(c, `DELETE FROM users WHERE id=$1::uuid`, actorID)
	}
	cleanupActor()
	t.Cleanup(cleanupActor)
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'default')
		ON CONFLICT (id) DO NOTHING`, DefaultOrgID); err != nil {
		t.Fatalf("seed default org: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'m4494a-ai-admin',$3,'admin',TRUE)`,
		actorID, DefaultOrgID, validUserWriteHash); err != nil {
		t.Fatalf("seed default org AI actor: %v", err)
	}

	var expected int64
	existing, err := store.GetAISettings(ctx, DefaultOrgID)
	switch {
	case errors.Is(err, ErrNotFound):
		t.Cleanup(func() {
			c, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			_, _ = owner.Exec(c, `DELETE FROM ai_settings WHERE org_id=$1::uuid`, DefaultOrgID)
		})
	case err != nil:
		t.Fatalf("read default org AI settings: %v", err)
	default:
		expected = existing.Version
	}
	first, err := store.UpsertAISettings(ctx, AISettingsWrite{
		Settings:    AISettings{OrgID: DefaultOrgID, Provider: "none"},
		ActorUserID: actorID, ExpectedVersion: expected,
	})
	if err != nil || first.Version != expected+1 {
		t.Fatalf("first AI settings write=(%+v,%v)", first, err)
	}
	second, err := store.UpsertAISettings(ctx, AISettingsWrite{
		Settings:    AISettings{OrgID: DefaultOrgID, Enabled: true, Provider: "deepseek", Model: "deepseek-chat"},
		ActorUserID: actorID, ExpectedVersion: first.Version,
	})
	if err != nil || second.Version != first.Version+1 {
		t.Fatalf("second AI settings write=(%+v,%v)", second, err)
	}

	// 未过滤的组织目录正是 0106 前整页 500 的入口。
	activities, err := store.ListAuditActivities(ctx, AuditActivityQuery{OrgID: DefaultOrgID, Limit: MaxAuditActivityLimit})
	if err != nil {
		t.Fatalf("default org audit directory err=%v (ai_setting target_id is the version-0 default org id)", err)
	}
	var mine []AuditActivity
	for _, item := range activities {
		if item.ActorUserID == actorID {
			mine = append(mine, item)
		}
	}
	if len(mine) != 2 {
		t.Fatalf("default org AI audit rows=%+v, want 2", mine)
	}
	for _, item := range mine {
		if item.TargetType != AuditTargetTypeAISetting || item.TargetID != DefaultOrgID ||
			item.TargetLabel != "AI 设置" || item.ActorKind != AuditActorKindUser ||
			item.ActorUsername != "m4494a-ai-admin" {
			t.Fatalf("default org AI audit identity=%+v", item)
		}
	}
	latest, earlier := mine[0], mine[1]
	if latest.Action != "ai_setting.updated" || latest.FromAIVersion != first.Version ||
		latest.ResultAIVersion != second.Version || latest.ResultAIProvider != "deepseek" ||
		latest.FromAIProvider != "none" || latest.ResultAIEnabled == nil || !*latest.ResultAIEnabled ||
		latest.FromAIEnabled == nil || *latest.FromAIEnabled {
		t.Fatalf("latest AI audit projection=%+v", latest)
	}
	wantEarlier := "ai_setting.updated"
	if expected == 0 {
		wantEarlier = "ai_setting.created"
	}
	if earlier.Action != wantEarlier || earlier.ResultAIVersion != first.Version ||
		earlier.FromAIVersion != expected || earlier.ResultAIProvider != "none" ||
		earlier.ResultAIEnabled == nil || *earlier.ResultAIEnabled {
		t.Fatalf("earlier AI audit projection=%+v", earlier)
	}
	filtered, err := store.ListAuditActivities(ctx, AuditActivityQuery{
		OrgID: DefaultOrgID, TargetType: AuditTargetTypeAISetting, TargetID: DefaultOrgID, Actor: actorID,
	})
	if err != nil || len(filtered) != 2 || filtered[0].AuditID != latest.AuditID {
		t.Fatalf("filtered default org AI audit=%+v err=%v", filtered, err)
	}
}

// TestAgentUpgradeFinalizeAuditDirectoryIntegration 证明 D-33：0103 第 4 阶段经 API 槽调用
// mark→record→finalize 后，finalize 以 Owner 写下的 7 键 succeeded/rolled_back 终态审计能被
// 0106 的独立路径接受；系统 ACK 写的 5 键终态仍走原路径；任一伪造形态（键数、操作者、
// claim_epoch、观察记录绑定、动作/状态）都被逐条拒绝，并能令组织目录整页失败关闭。
func TestAgentUpgradeFinalizeAuditDirectoryIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, apiPool := openDefenseDepthPools(t, ctx)
	store := NewWithPool(apiPool, nil)
	// M4.501a：投递领取与系统 ACK 经真实 Ingest 登录槽推进（原以 bootstrap owner 代替，
	// owner 是超级用户会掩盖定义者函数的 session_user 成员资格与 ACL）；被测读侧仍只经 API 槽。
	ingest := openServiceIntegrationStore(t, ctx, ingestIntegrationService)

	const (
		orgID     = "49403000-0000-4000-8000-000000000001"
		otherOrg  = "49403000-0000-4000-8000-000000000002"
		serverID  = "49403000-0000-4000-8000-000000000003"
		agentID   = "49403000-0000-4000-8000-000000000004"
		ownerID   = "49403000-0000-4000-8000-000000000005"
		foreignID = "49403000-0000-4000-8000-000000000006"
		knownJob  = "49403000-0000-4000-8000-0000000000a0"
		hostname  = "m4494a-edge"
		known     = "m4494a-known"
	)
	digest := func(label string) string {
		sum := sha256.Sum256([]byte("m4494a-integration:" + label))
		return hex.EncodeToString(sum[:])
	}
	releaseIDs := []string{"m4494a-it-known", "m4494a-it-t1", "m4494a-it-t2", "m4494a-it-t3"}
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agent_upgrade_reconciliation_observations WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agent_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM agents WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
		} {
			_, _ = owner.Exec(c, statement, orgID, otherOrg)
		}
		_, _ = owner.Exec(c, `DELETE FROM agent_releases WHERE id=ANY($1::text[])`, releaseIDs)
	}
	cleanup()
	t.Cleanup(cleanup)

	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4494a-upgrade'),($2::uuid,'m4494a-other')`,
			[]any{orgID, otherOrg}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,$3,'offline')`,
			[]any{serverID, orgID, hostname}},
		// Agent 夹具刻意为 offline，不影响任何全库离线扫描计数。
		{`INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,'offline',$4,$5)`,
			[]any{agentID, serverID, orgID, digest("cert"), known}},
		{`INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		  ($1::uuid,$2::uuid,'m4494a-owner',$5,'owner',TRUE),($3::uuid,$4::uuid,'m4494a-foreign',$5,'owner',TRUE)`,
			[]any{ownerID, orgID, foreignID, otherOrg, validUserWriteHash}},
		{`INSERT INTO agent_releases(id,version,architecture,sha256,size_bytes,signature) VALUES
		  ($1,$2,'amd64',$3,1,$13),($4,$5,'amd64',$6,1,$13),($7,$8,'amd64',$9,1,$13),($10,$11,'amd64',$12,1,$13)`,
			[]any{releaseIDs[0], known, digest(releaseIDs[0]), releaseIDs[1], "m4494a-t1", digest(releaseIDs[1]),
				releaseIDs[2], "m4494a-t2", digest(releaseIDs[2]), releaseIDs[3], "m4494a-t3", digest(releaseIDs[3]),
				strings.Repeat("A", 86)}},
		// 已知良好版本：record 要求存在 target_version=from_version 的 succeeded 作业。
		{`INSERT INTO agent_upgrade_jobs(id,org_id,agent_id,release_id,from_version,target_version,status,requested_by,completed_at,claim_epoch)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'m4494a-old',$5,'succeeded',$6::uuid,now(),1)`,
			[]any{knownJob, orgID, agentID, releaseIDs[0], known, ownerID}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}

	fact := func(sum string, mode int) string {
		return fmt.Sprintf(`{"present":true,"regular":true,"sha256":"%s","size":1,"uid":0,"mode":%d,"nlink":1}`, sum, mode)
	}
	claim := func(job AgentUpgradeJob) AgentUpgradeJob {
		t.Helper()
		claimed, err := ingest.PendingAgentUpgrade(ctx, agentID)
		if err != nil || claimed == nil || claimed.ID != job.ID || claimed.Status != "delivered" ||
			claimed.ClaimEpoch != 1 || claimed.DeliveredAt == nil {
			t.Fatalf("claim upgrade=(%+v,%v)", claimed, err)
		}
		return *claimed
	}
	type reconciliation struct {
		jobID, observationID string
		epoch                int64
	}
	finalizeAuditCount := func(jobID string) int {
		t.Helper()
		var n int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid AND target_id=$2
			AND user_id IS NOT NULL AND action IN ('agent_upgrade.succeeded','agent_upgrade.rolled_back')`,
			orgID, jobID).Scan(&n); err != nil {
			t.Fatalf("count finalize audits: %v", err)
		}
		return n
	}
	reconcile := func(releaseID, outcome, currentSHA string) reconciliation {
		t.Helper()
		job, err := store.EnqueueAgentUpgrade(ctx, AgentUpgradeRequest{
			OrgID: orgID, AgentID: agentID, ReleaseID: releaseID, ActorUserID: ownerID,
		})
		if err != nil {
			t.Fatalf("enqueue %s: %v", releaseID, err)
		}
		claimed := claim(job)
		var epoch int64
		if err := apiPool.QueryRow(ctx, `SELECT public.sentineledr_mark_agent_upgrade_reconcile_required(
			$1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::timestamptz,$6,$7,$8,$9)`,
			orgID, job.ID, agentID, ownerID, *claimed.DeliveredAt, releaseID, digest(releaseID),
			known, job.Release.Version).Scan(&epoch); err != nil || epoch != 2 {
			t.Fatalf("mark reconcile_required=(%d,%v)", epoch, err)
		}
		var observationID string
		if err := apiPool.QueryRow(ctx, `SELECT public.sentineledr_record_agent_upgrade_observation(
			$1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::bigint,$6,'sentineledr-agent-release-state-v2',$6,
			$2::uuid,$5::bigint,$7,$8,$7,$9,$10::jsonb,'{"present":false}'::jsonb,'{"present":false}'::jsonb,
			$11::jsonb,$12::jsonb,$13::jsonb,$14,now())::text`,
			orgID, job.ID, agentID, ownerID, epoch, outcome, digest(releaseID), known, digest(releaseIDs[0]),
			fact(currentSHA, 0o755), fact(digest("updater"), 0o755), fact(digest("unit"), 0o644),
			fact(digest("public-key"), 0o644), digest("evidence:"+job.ID)).Scan(&observationID); err != nil {
			t.Fatalf("record %s observation: %v", outcome, err)
		}
		for attempt := 0; attempt < 2; attempt++ {
			// 第二次是响应丢失后的精确重放：只能幂等返回 true，不得再写一条终态审计。
			var finalized bool
			if err := apiPool.QueryRow(ctx, `SELECT public.sentineledr_finalize_agent_upgrade_reconciliation(
				$1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::bigint,$6::uuid,$7)`,
				orgID, job.ID, agentID, ownerID, epoch, observationID, outcome).Scan(&finalized); err != nil || !finalized {
				t.Fatalf("finalize %s attempt %d=(%v,%v)", outcome, attempt, finalized, err)
			}
		}
		if n := finalizeAuditCount(job.ID); n != 1 {
			t.Fatalf("finalize %s audits=%d, want 1", outcome, n)
		}
		return reconciliation{jobID: job.ID, observationID: observationID, epoch: epoch}
	}

	succeeded := reconcile(releaseIDs[1], "succeeded", digest(releaseIDs[1]))
	rolledBack := reconcile(releaseIDs[2], "rolled_back", digest(releaseIDs[0]))
	systemJob, err := store.EnqueueAgentUpgrade(ctx, AgentUpgradeRequest{
		OrgID: orgID, AgentID: agentID, ReleaseID: releaseIDs[3], ActorUserID: ownerID,
	})
	if err != nil {
		t.Fatalf("enqueue system-ack job: %v", err)
	}
	claim(systemJob)
	if err := ingest.AckAgentUpgrade(ctx, agentID, "m4494a-t3", AgentUpgradeAck{
		JobID: systemJob.ID, ClaimEpoch: 1, SHA256: digest(releaseIDs[3]), Status: "succeeded",
	}); err != nil {
		t.Fatalf("system ACK succeeded: %v", err)
	}

	assertDirectory := func(stage string) []AuditActivity {
		t.Helper()
		activities, err := store.ListAuditActivities(ctx, AuditActivityQuery{OrgID: orgID, Limit: 50})
		if err != nil || len(activities) != 6 {
			t.Fatalf("%s: upgrade audit directory=%+v err=%v", stage, activities, err)
		}
		want := []struct {
			action, actorKind, jobID, releaseID, target string
		}{
			{"agent_upgrade.succeeded", AuditActorKindSystem, systemJob.ID, releaseIDs[3], "m4494a-t3"},
			{"agent_upgrade.requested", AuditActorKindUser, systemJob.ID, releaseIDs[3], "m4494a-t3"},
			{"agent_upgrade.rolled_back", AuditActorKindUser, rolledBack.jobID, releaseIDs[2], "m4494a-t2"},
			{"agent_upgrade.requested", AuditActorKindUser, rolledBack.jobID, releaseIDs[2], "m4494a-t2"},
			{"agent_upgrade.succeeded", AuditActorKindUser, succeeded.jobID, releaseIDs[1], "m4494a-t1"},
			{"agent_upgrade.requested", AuditActorKindUser, succeeded.jobID, releaseIDs[1], "m4494a-t1"},
		}
		for i, item := range activities {
			w := want[i]
			actorOK := item.ActorUserID == ownerID && item.ActorUsername == "m4494a-owner"
			if w.actorKind == AuditActorKindSystem {
				actorOK = item.ActorUserID == "" && item.ActorUsername == ""
			}
			if item.Action != w.action || item.ActorKind != w.actorKind || !actorOK ||
				item.TargetType != AuditTargetTypeAgentUpgrade || item.TargetID != w.jobID ||
				item.TargetLabel != hostname || item.AgentID != agentID ||
				item.UpgradeStatus != strings.TrimPrefix(w.action, "agent_upgrade.") ||
				item.ReleaseID != w.releaseID || item.FromAgentVersion != known ||
				item.TargetAgentVersion != w.target {
				t.Fatalf("%s: upgrade audit[%d]=%+v, want %+v", stage, i, item, w)
			}
		}
		return activities
	}
	assertDirectory("after finalize")

	// 伪造矩阵：以真实 finalize detail 为基准逐项单变量篡改，经 API 槽逐条读取 fields_ok。
	var genuineRaw []byte
	if err := owner.QueryRow(ctx, `SELECT detail FROM audit_logs WHERE org_id=$1::uuid AND target_id=$2
		AND action='agent_upgrade.succeeded' AND user_id IS NOT NULL`, orgID, succeeded.jobID).Scan(&genuineRaw); err != nil {
		t.Fatalf("read genuine finalize detail: %v", err)
	}
	var genuine map[string]any
	if err := json.Unmarshal(genuineRaw, &genuine); err != nil || len(genuine) != 7 ||
		genuine["observation_id"] != succeeded.observationID || genuine["claim_epoch"] != float64(succeeded.epoch) {
		t.Fatalf("genuine finalize detail=%v err=%v, want the 7-key 0103 shape", genuine, err)
	}
	mutated := func(mutate func(map[string]any)) []byte {
		copyDetail := make(map[string]any, len(genuine))
		for key, value := range genuine {
			copyDetail[key] = value
		}
		mutate(copyDetail)
		encoded, err := json.Marshal(copyDetail)
		if err != nil {
			t.Fatalf("encode forged detail: %v", err)
		}
		return encoded
	}
	insertForged := func(action string, userID any, jobID string, detail []byte) int64 {
		t.Helper()
		var id int64
		if err := owner.QueryRow(ctx, `INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail)
			VALUES ($1::uuid,$2::uuid,$3,'agent_upgrade',$4,$5::jsonb) RETURNING id`,
			orgID, userID, action, jobID, detail).Scan(&id); err != nil {
			t.Fatalf("insert forged audit: %v", err)
		}
		return id
	}
	deleteAudit := func(id int64) {
		if _, err := owner.Exec(ctx, `DELETE FROM audit_logs WHERE id=$1`, id); err != nil {
			t.Fatalf("delete forged audit: %v", err)
		}
	}
	keep := func(map[string]any) {}
	// 只有 job_id 与 T 不同、其余字段（组织、Agent、claim_epoch、succeeded 判定与 sha 证据）
	// 全部满足 T 的 finalize 判定的观察记录；用于证明观察记录必须绑定同一作业。
	var siblingObservation string
	if err := owner.QueryRow(ctx, `INSERT INTO agent_upgrade_reconciliation_observations(
		  org_id,agent_id,job_id,claim_epoch,outcome,state_schema,state_status,state_job_id,state_claim_epoch,
		  state_release_sha256,state_from_version,release_sha256,known_good_sha256,current_fact,staged_fact,
		  previous_fact,updater_fact,unit_fact,public_key_fact,evidence_sha256,captured_at,recorded_by)
		VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'succeeded','sentineledr-agent-release-state-v2','succeeded',$3::uuid,$4,
		  $5,$6,$5,$7,$8::jsonb,'{"present":false}'::jsonb,'{"present":false}'::jsonb,$9::jsonb,$9::jsonb,$9::jsonb,
		  $10,now(),$11::uuid)
		RETURNING id::text`,
		orgID, agentID, rolledBack.jobID, rolledBack.epoch, digest(releaseIDs[1]), known, digest(releaseIDs[0]),
		fact(digest(releaseIDs[1]), 0o755), fact(digest("sibling"), 0o644), digest("sibling-evidence"), ownerID,
	).Scan(&siblingObservation); err != nil {
		t.Fatalf("seed sibling observation: %v", err)
	}
	for _, forged := range []struct {
		name, action string
		userID       any
		jobID        string
		detail       []byte
	}{
		{"six keys without observation_id", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { delete(d, "observation_id") })},
		{"eight keys with extra field", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["note"] = "x" })},
		{"cross-org operator", "agent_upgrade.succeeded", foreignID, succeeded.jobID, mutated(keep)},
		{"seven keys with NULL operator", "agent_upgrade.succeeded", nil, succeeded.jobID, mutated(keep)},
		{"system five keys with operator", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { delete(d, "observation_id"); delete(d, "claim_epoch") })},
		{"stale claim_epoch", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["claim_epoch"] = 1 })},
		{"claim_epoch as string", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["claim_epoch"] = "2" })},
		{"observation of another job", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["observation_id"] = rolledBack.observationID })},
		{"succeeded observation bound to another job", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["observation_id"] = siblingObservation })},
		{"unknown observation", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["observation_id"] = "49403000-0000-4000-8000-0000000000ff" })},
		{"non-canonical observation id", "agent_upgrade.succeeded", ownerID, succeeded.jobID,
			mutated(func(d map[string]any) { d["observation_id"] = strings.ToUpper(succeeded.observationID) })},
		{"failed action by operator", "agent_upgrade.failed", ownerID, succeeded.jobID, mutated(keep)},
		{"rolled_back action on succeeded job", "agent_upgrade.rolled_back", ownerID, succeeded.jobID, mutated(keep)},
		{"succeeded action on rolled_back job", "agent_upgrade.succeeded", ownerID, rolledBack.jobID,
			mutated(func(d map[string]any) {
				d["observation_id"], d["release_id"], d["target_version"] = rolledBack.observationID, releaseIDs[2], "m4494a-t2"
			})},
	} {
		id := insertForged(forged.action, forged.userID, forged.jobID, forged.detail)
		if auditViewFieldsOK(t, ctx, apiPool, orgID, id) {
			deleteAudit(id)
			t.Fatalf("forged finalize audit %q was accepted", forged.name)
		}
		deleteAudit(id)
	}
	// 正对照：同一真实 detail 由真实操作者重写一份即被接受，证明上面的拒绝来自单变量篡改。
	control := insertForged("agent_upgrade.succeeded", ownerID, succeeded.jobID, mutated(keep))
	if !auditViewFieldsOK(t, ctx, apiPool, orgID, control) {
		t.Fatal("genuine finalize detail rewritten by the same operator was rejected")
	}
	deleteAudit(control)

	// 任一坏行仍须令整页失败关闭，Go 读侧不得跳过。
	poisoned := insertForged("agent_upgrade.succeeded", foreignID, succeeded.jobID, mutated(keep))
	if _, err := store.ListAuditActivities(ctx, AuditActivityQuery{OrgID: orgID, Limit: 50}); !errors.Is(err, ErrInvalidAuditActivities) {
		t.Fatalf("poisoned directory err=%v, want ErrInvalidAuditActivities", err)
	}
	deleteAudit(poisoned)

	// 审计是已发生事实：操作者事后降级不得令 finalize 终态变成坏行。
	if _, err := owner.Exec(ctx, `UPDATE users SET role='viewer' WHERE id=$1::uuid`, ownerID); err != nil {
		t.Fatalf("demote operator: %v", err)
	}
	assertDirectory("after operator demotion")
}
