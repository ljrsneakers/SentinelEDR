//go:build postgresintegration

package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/rules"
)

// M4.507a（D-45 子集）的真实 PostgreSQL 证明。夹具与观察只经 owner 池；被测 Store 一律经部署
// 的 API LOGIN 槽执行，并按 #398 在默认计划模式（同一连接 ≥6 次）与 force_generic_plan 下各跑一遍，
// 同时证明 SQL 语义与列级 ACL。

func openD45OwnerPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	if ownerURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	requireIntegrationServices(t, apiIntegrationService)
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	t.Cleanup(func() { ClosePool(owner) })
	return owner
}

func d45Exec(t *testing.T, ctx context.Context, owner *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := owner.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("owner exec %q: %v", sql, err)
	}
}

// TestAlertChannelTestKindPredicateIntegration 证明第 1 项：按通道回读把 kind 放入 SQL 谓词。
// 同组织其它通道、他组织与不存在的 request_id 全部得到同一个零值 ErrAlertChannelTestNotFound，
// 因而 API 可统一 404，不形成跨组织或跨通道的存在性预言机；非 owner/admin 在读取前即 401。
func TestAlertChannelTestKindPredicateIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	owner := openD45OwnerPool(t, ctx)

	const (
		orgA       = "45071000-0000-4000-8000-00000000000a"
		orgB       = "45071000-0000-4000-8000-00000000000b"
		adminA     = "45071001-0000-4000-8000-00000000000a"
		analystA   = "45071002-0000-4000-8000-00000000000a"
		adminB     = "45071001-0000-4000-8000-00000000000b"
		telegramA  = "45071003-0000-4000-8000-00000000000a"
		webhookA   = "45071004-0000-4000-8000-00000000000a"
		telegramB  = "45071003-0000-4000-8000-00000000000b"
		unknownReq = "45071005-0000-4000-8000-0000000000ff"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM alert_channel_tests WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
		} {
			_, _ = owner.Exec(c, statement, orgA, orgB)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	d45Exec(t, ctx, owner, `INSERT INTO organizations(id,name) VALUES
	  ($1::uuid,'m4507a-test-kind-a'),($2::uuid,'m4507a-test-kind-b')`, orgA, orgB)
	d45Exec(t, ctx, owner, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
	  ($1::uuid,$4::uuid,'m4507a-admin-a',$6,'admin',TRUE),
	  ($2::uuid,$4::uuid,'m4507a-analyst-a',$6,'analyst',TRUE),
	  ($3::uuid,$5::uuid,'m4507a-admin-b',$6,'admin',TRUE)`,
		adminA, analystA, adminB, orgA, orgB, validUserWriteHash)
	// 两个终态 telegram（各属一个组织）与一个排队中的 webhook；部分唯一索引只约束 queued/running。
	d45Exec(t, ctx, owner, `INSERT INTO alert_channel_tests
	  (request_id,org_id,actor_user_id,kind,tested_version,status,requested_at,claimed_at,completed_at) VALUES
	  ($1::uuid,$4::uuid,$5::uuid,'telegram',3,'succeeded',
	   statement_timestamp()-interval '3 minutes',statement_timestamp()-interval '2 minutes',statement_timestamp()-interval '1 minute'),
	  ($2::uuid,$4::uuid,$5::uuid,'webhook',2,'queued',statement_timestamp()-interval '30 seconds',NULL,NULL),
	  ($3::uuid,$6::uuid,$7::uuid,'telegram',1,'succeeded',
	   statement_timestamp()-interval '3 minutes',statement_timestamp()-interval '2 minutes',statement_timestamp()-interval '1 minute')`,
		telegramA, webhookA, telegramB, orgA, adminA, orgB, adminB)

	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			store := NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil)
			// 同一连接连续 ≥6 轮，跨过默认模式下第 6 次的通用计划切换点。
			for round := range 7 {
				for _, hit := range []struct{ org, actor, kind, request, status string }{
					{orgA, adminA, AlertChannelTelegram, telegramA, AlertChannelTestSucceeded},
					{orgA, adminA, AlertChannelWebhook, webhookA, AlertChannelTestQueued},
					{orgB, adminB, AlertChannelTelegram, telegramB, AlertChannelTestSucceeded},
				} {
					got, err := store.GetAlertChannelTestForKind(ctx, hit.org, hit.actor, hit.kind, hit.request)
					if err != nil || got.RequestID != hit.request || got.Kind != hit.kind || got.Status != hit.status {
						t.Fatalf("round %d hit=%+v got=%+v err=%v", round, hit, got, err)
					}
				}
				// 同组织其它通道、他组织与不存在：同一零值哨兵，调用方无从区分。
				for _, miss := range []struct{ org, actor, kind, request string }{
					{orgA, adminA, AlertChannelWebhook, telegramA},
					{orgA, adminA, AlertChannelEmail, telegramA},
					{orgA, adminA, AlertChannelTelegram, webhookA},
					{orgA, adminA, AlertChannelTelegram, telegramB},
					{orgB, adminB, AlertChannelTelegram, telegramA},
					{orgA, adminA, AlertChannelTelegram, unknownReq},
				} {
					got, err := store.GetAlertChannelTestForKind(ctx, miss.org, miss.actor, miss.kind, miss.request)
					if !errors.Is(err, ErrAlertChannelTestNotFound) || got != (AlertChannelTest{}) {
						t.Fatalf("round %d miss=%+v got=%+v err=%v, want zero ErrAlertChannelTestNotFound", round, miss, got, err)
					}
				}
				got, err := store.GetAlertChannelTestForKind(ctx, orgA, analystA, AlertChannelTelegram, telegramA)
				if !errors.Is(err, ErrAlertChannelTestActorUnauthorized) || got != (AlertChannelTest{}) {
					t.Fatalf("round %d analyst got=%+v err=%v", round, got, err)
				}
			}
			// 仅按 request_id 回读的旧入口已于 M4.510a 删除；同一行仍只能经其自身通道（telegram）
			// 读回，存储 kind 原样保留。
			own, err := store.GetAlertChannelTestForKind(ctx, orgA, adminA, AlertChannelTelegram, telegramA)
			if err != nil || own.Kind != AlertChannelTelegram {
				t.Fatalf("own-kind get=%+v err=%v", own, err)
			}
		})
	}
}

// TestSecurityRuleActorRoleIntegration 证明第 2 项：规则写入在存储事务内复检 owner/admin。
// analyst/viewer 及路由守卫之后被降级的 admin 直达 Store 也只能得到固定未授权且零写入、零审计；
// #139 的组织 advisory 锁与第 1,024 条 EXISTS 容量探针保持原语义。
func TestSecurityRuleActorRoleIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := openD45OwnerPool(t, ctx)

	const (
		orgID     = "45072000-0000-4000-8000-000000000001"
		ownerID   = "45072000-0000-4000-8000-000000000011"
		adminID   = "45072000-0000-4000-8000-000000000012"
		analystID = "45072000-0000-4000-8000-000000000013"
		viewerID  = "45072000-0000-4000-8000-000000000014"
	)
	resetRules := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM security_rules WHERE org_id=$1::uuid`, orgID)
	}
	cleanup := func() {
		resetRules()
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}
	cleanup()
	t.Cleanup(cleanup)
	d45Exec(t, ctx, owner, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4507a-rule-actor')`, orgID)
	d45Exec(t, ctx, owner, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
	  ($1::uuid,$5::uuid,'m4507a-owner',$6,'owner',TRUE),
	  ($2::uuid,$5::uuid,'m4507a-admin',$6,'admin',TRUE),
	  ($3::uuid,$5::uuid,'m4507a-analyst',$6,'analyst',TRUE),
	  ($4::uuid,$5::uuid,'m4507a-viewer',$6,'viewer',TRUE)`,
		ownerID, adminID, analystID, viewerID, orgID, validUserWriteHash)

	facts := func() (ruleCount, audits int) {
		t.Helper()
		if err := owner.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM security_rules WHERE org_id=$1::uuid),
		  (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid AND action LIKE 'security_rule.%')`, orgID).
			Scan(&ruleCount, &audits); err != nil {
			t.Fatalf("read rule facts: %v", err)
		}
		return ruleCount, audits
	}
	input := func(name string, score int, enabled bool) rules.Input {
		return rules.Input{Name: name, Category: "process", Score: score, Severity: "high", Enabled: enabled,
			Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60}}
	}
	setAdminRole := func(role string) {
		t.Helper()
		d45Exec(t, ctx, owner, `UPDATE users SET role=$2::user_role_t WHERE id=$1::uuid`, adminID, role)
	}
	unauthorized := func(label string, got rules.Rule, err error) {
		t.Helper()
		if !errors.Is(err, ErrSecurityRuleActorUnauthorized) || got.ID != "" {
			t.Fatalf("%s got=%+v err=%v, want ErrSecurityRuleActorUnauthorized", label, got, err)
		}
	}

	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			resetRules()
			setAdminRole("admin")
			store := NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil)

			// 同一连接 6 次非管理员创建：定制计划与通用计划切换前后都必须零写入。
			for round := range 3 {
				for _, actor := range []string{analystID, viewerID} {
					got, err := store.CreateSecurityRule(ctx, orgID, actor, input(fmt.Sprintf("m4507a-reject-%d", round), 60, true))
					unauthorized(fmt.Sprintf("create round %d actor %s", round, actor), got, err)
				}
			}
			if n, audits := facts(); n != 0 || audits != 0 {
				t.Fatalf("non-admin create left rules=%d audits=%d", n, audits)
			}

			created, err := store.CreateSecurityRule(ctx, orgID, adminID, input("m4507a-rule", 60, true))
			if err != nil || created.Version != 1 {
				t.Fatalf("admin create=%+v err=%v", created, err)
			}
			updated, err := store.UpdateSecurityRule(ctx, orgID, ownerID, created.ID, created.Version, input("m4507a-rule", 70, true))
			if err != nil || updated.Version != 2 || updated.Score != 70 {
				t.Fatalf("owner update=%+v err=%v", updated, err)
			}
			for _, actor := range []string{analystID, viewerID} {
				got, err := store.UpdateSecurityRule(ctx, orgID, actor, created.ID, updated.Version, input("m4507a-rule", 80, true))
				unauthorized("update actor "+actor, got, err)
			}
			// 路由守卫之后才被降级的管理员同样必须在存储事务内被拒绝。
			setAdminRole("analyst")
			got, err := store.CreateSecurityRule(ctx, orgID, adminID, input("m4507a-demoted", 60, false))
			unauthorized("demoted admin create", got, err)
			got, err = store.UpdateSecurityRule(ctx, orgID, adminID, created.ID, updated.Version, input("m4507a-rule", 80, true))
			unauthorized("demoted admin update", got, err)
			setAdminRole("admin")
			if n, audits := facts(); n != 1 || audits != 2 {
				t.Fatalf("rejected writes changed facts rules=%d audits=%d", n, audits)
			}

			// #139：补足至 1,024 条启用规则后，管理员启用写入仍由容量探针拒绝；actor 复检先于容量，
			// 非管理员在满载时依旧得到 401 语义而非容量冲突；停用创建保持可用作恢复路径。
			d45Exec(t, ctx, owner, `INSERT INTO security_rules(org_id,name,category,conditions,score,severity,enabled)
			  SELECT $1::uuid,'m4507a-cap-'||g,'process',
			         jsonb_build_object('schema','event-v1','min_source_score',60),60,'high'::severity_t,TRUE
			    FROM generate_series(1,$2::int) AS g`, orgID, MaxEnabledSecurityRules-1)
			got, err = store.CreateSecurityRule(ctx, orgID, adminID, input("m4507a-over", 60, true))
			if !errors.Is(err, ErrSecurityRuleEnabledCapacity) || got.ID != "" {
				t.Fatalf("admin create at capacity got=%+v err=%v, want ErrSecurityRuleEnabledCapacity", got, err)
			}
			got, err = store.CreateSecurityRule(ctx, orgID, analystID, input("m4507a-over", 60, true))
			unauthorized("analyst create at capacity", got, err)
			disabled, err := store.CreateSecurityRule(ctx, orgID, adminID, input("m4507a-disabled", 60, false))
			if err != nil || disabled.Enabled || disabled.Version != 1 {
				t.Fatalf("admin disabled create at capacity=%+v err=%v", disabled, err)
			}
			got, err = store.UpdateSecurityRule(ctx, orgID, adminID, disabled.ID, disabled.Version, input("m4507a-disabled", 60, true))
			if !errors.Is(err, ErrSecurityRuleEnabledCapacity) || got.ID != "" {
				t.Fatalf("disabled->enabled at capacity got=%+v err=%v, want ErrSecurityRuleEnabledCapacity", got, err)
			}
			if n, audits := facts(); n != MaxEnabledSecurityRules+1 || audits != 3 {
				t.Fatalf("capacity phase facts rules=%d audits=%d", n, audits)
			}
		})
	}
}

// TestAlertDeliveryRetrySingleChildIntegration 证明第 3 项：一个有效 unknown 原尝试至多派生一个
// 人工新尝试（#330）。精确 request_id 重放继续幂等；其它 request_id 在兄弟请求处于 queued、
// materializing、running、unknown 或 accepted 时固定冲突、零写入零审计；只有 Worker 已判定零发送的
// unavailable 释放名额。投递历史 retry_available 与创建复检同步；他组织读到的是 404 而非 409。
func TestAlertDeliveryRetrySingleChildIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := openD45OwnerPool(t, ctx)

	const (
		orgA     = "45073000-0000-4000-8000-00000000000a"
		orgB     = "45073000-0000-4000-8000-00000000000b"
		ownerA   = "45073001-0000-4000-8000-00000000000a"
		adminB   = "45073001-0000-4000-8000-00000000000b"
		serverA  = "45073002-0000-4000-8000-00000000000a"
		findingA = "45073003-0000-4000-8000-00000000000a"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM alert_delivery_outbox WHERE org_id IN ($1::uuid,$2::uuid) AND source_attempt_id IS NOT NULL`,
			`DELETE FROM alert_delivery_outbox WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM alert_delivery_attempts WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
		} {
			_, _ = owner.Exec(c, statement, orgA, orgB)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	d45Exec(t, ctx, owner, `INSERT INTO organizations(id,name) VALUES
	  ($1::uuid,'m4507a-retry-a'),($2::uuid,'m4507a-retry-b')`, orgA, orgB)
	d45Exec(t, ctx, owner, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
	  ($1::uuid,$3::uuid,'m4507a-retry-owner',$5,'owner',TRUE),
	  ($2::uuid,$4::uuid,'m4507a-retry-admin-b',$5,'admin',TRUE)`, ownerA, adminB, orgA, orgB, validUserWriteHash)
	d45Exec(t, ctx, owner, `INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4507a-retry','offline')`,
		serverA, orgA)
	d45Exec(t, ctx, owner, `INSERT INTO findings(id,org_id,server_id,type,title) VALUES
	  ($1::uuid,$2::uuid,$3::uuid,'process','m4507a retry')`, findingA, orgA, serverA)

	ciphertext, nonce, identity := bytes.Repeat([]byte{0x45}, 48), bytes.Repeat([]byte{0x07}, AlertOutboxNonceBytes),
		bytes.Repeat([]byte{0x5a}, AlertOutboxKeyIdentityBytes)
	// seedSource 写入一条有效 unknown 生产投递及其未过期密文载荷（Worker 首发前的形态）。
	seedSource := func(id string, age time.Duration) {
		t.Helper()
		d45Exec(t, ctx, owner, `INSERT INTO alert_delivery_attempts(id,org_id,finding_id,kind,status,attempted_at,completed_at)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,'webhook','unknown',
		          statement_timestamp()-$4::int*interval '1 second',statement_timestamp()-$4::int*interval '1 second'+interval '1 second')`,
			id, orgA, findingA, int(age.Seconds()))
		d45Exec(t, ctx, owner, `INSERT INTO alert_delivery_outbox
		  (id,org_id,finding_id,kind,status,ciphertext,nonce,key_identity,requested_at,completed_at,expires_at)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,'webhook','unknown',$4::bytea,$5::bytea,$6::bytea,
		          statement_timestamp()-$7::int*interval '1 second',statement_timestamp()-$7::int*interval '1 second'+interval '1 second',
		          statement_timestamp()+interval '1 hour')`,
			id, orgA, findingA, ciphertext, nonce, identity, int(age.Seconds()))
	}
	// setChild 以满足 0089/0090 全部 CHECK 的一致形态把人工新尝试推进到指定状态，模拟 Worker 领取、
	// 物化、发送与完成；数据库不约束状态迁移顺序，这里只关心名额谓词对每种状态的判定。
	setChild := func(id, status string) {
		t.Helper()
		switch status {
		case AlertOutboxMaterializing:
			d45Exec(t, ctx, owner, `UPDATE alert_delivery_outbox SET status='materializing',
			  claimed_at=statement_timestamp(),completed_at=NULL,ciphertext=''::bytea,nonce=''::bytea,key_identity=''::bytea
			  WHERE id=$1::uuid`, id)
		case AlertOutboxRunning:
			d45Exec(t, ctx, owner, `UPDATE alert_delivery_outbox SET status='running',
			  claimed_at=COALESCE(claimed_at,statement_timestamp()),completed_at=NULL,
			  ciphertext=$2::bytea,nonce=$3::bytea,key_identity=$4::bytea WHERE id=$1::uuid`, id, ciphertext, nonce, identity)
		case AlertOutboxUnknown:
			d45Exec(t, ctx, owner, `UPDATE alert_delivery_outbox SET status='unknown',
			  claimed_at=COALESCE(claimed_at,statement_timestamp()),completed_at=statement_timestamp(),
			  ciphertext=$2::bytea,nonce=$3::bytea,key_identity=$4::bytea WHERE id=$1::uuid`, id, ciphertext, nonce, identity)
		case AlertOutboxAccepted, AlertOutboxUnavailable:
			d45Exec(t, ctx, owner, `UPDATE alert_delivery_outbox SET status=$2,
			  claimed_at=COALESCE(claimed_at,statement_timestamp()),completed_at=statement_timestamp(),
			  ciphertext=''::bytea,nonce=''::bytea,key_identity=''::bytea WHERE id=$1::uuid`, id, status)
		default:
			t.Fatalf("unsupported child status %q", status)
		}
	}
	retryFacts := func(source string) (children, audits int) {
		t.Helper()
		if err := owner.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM alert_delivery_outbox WHERE org_id=$1::uuid AND source_attempt_id=$2::uuid),
		  (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid AND action='alert_delivery.retry_requested'
		     AND target_id=$3::text)`, orgA, source, source).Scan(&children, &audits); err != nil {
			t.Fatalf("read retry facts: %v", err)
		}
		return children, audits
	}

	for modeIndex, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			id := func(n int) string { return fmt.Sprintf("45073%03d-0000-4000-8000-%012d", 100+modeIndex, n) }
			source, independent := id(1), id(2)
			r1, r2, r3, r4, r5 := id(11), id(12), id(13), id(14), id(15)
			seedSource(source, 10*time.Minute)
			seedSource(independent, 9*time.Minute)
			store := NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil)

			available := func(attempt string, want bool) {
				t.Helper()
				items, err := store.ListAlertDeliveryHistory(ctx, AlertDeliveryHistoryQuery{OrgID: orgA, Limit: MaxAlertDeliveryHistoryLimit})
				if err != nil {
					t.Fatalf("list history: %v", err)
				}
				for _, item := range items {
					if item.ID == attempt {
						if item.RetryAvailable != want || item.Status != AlertDeliveryUnknown || item.RetryPayloadUntil == nil {
							t.Fatalf("history item %s=%+v, want retry_available=%v", attempt, item, want)
						}
						return
					}
				}
				t.Fatalf("history missing attempt %s", attempt)
			}
			create := func(request, src, org, actor string) (AlertDeliveryRetry, error) {
				return store.CreateAlertDeliveryRetry(ctx, AlertDeliveryRetryInput{
					RequestID: request, OrgID: org, ActorUserID: actor, SourceAttemptID: src,
				})
			}
			conflict := func(label, request string) {
				t.Helper()
				got, err := create(request, source, orgA, ownerA)
				if !errors.Is(err, ErrAlertDeliveryRetryConflict) || got != (AlertDeliveryRetry{}) {
					t.Fatalf("%s: second request got=%+v err=%v, want zero ErrAlertDeliveryRetryConflict", label, got, err)
				}
			}

			available(source, true)
			available(independent, true)
			first, err := create(r1, source, orgA, ownerA)
			if err != nil || first.RequestID != r1 || first.Status != AlertOutboxQueued || first.SourceAttemptID != source {
				t.Fatalf("first retry=%+v err=%v", first, err)
			}
			replay, err := create(r1, source, orgA, ownerA)
			if err != nil || replay.RequestID != first.RequestID || replay.Status != first.Status ||
				replay.SourceAttemptID != source || !replay.RequestedAt.Equal(first.RequestedAt) {
				t.Fatalf("exact replay=%+v err=%v, want %+v", replay, err, first)
			}
			if children, audits := retryFacts(source); children != 1 || audits != 1 {
				t.Fatalf("after first retry children=%d audits=%d", children, audits)
			}

			// 兄弟请求处于每一种占用名额的状态时，另一 request_id 都必须 409 且零写入；
			// 原 request_id 的精确重放仍按冻结身份返回其当前状态。
			for _, status := range []string{AlertOutboxQueued, AlertOutboxMaterializing, AlertOutboxRunning,
				AlertOutboxUnknown, AlertOutboxAccepted} {
				if status != AlertOutboxQueued {
					setChild(r1, status)
				}
				conflict("sibling "+status, r2)
				if children, audits := retryFacts(source); children != 1 || audits != 1 {
					t.Fatalf("sibling %s: children=%d audits=%d after rejected request", status, children, audits)
				}
				available(source, false)
				again, err := create(r1, source, orgA, ownerA)
				if err != nil || again.RequestID != r1 || again.Status != status {
					t.Fatalf("sibling %s: replay=%+v err=%v", status, again, err)
				}
			}

			// 名额按来源独立：同组织另一原尝试不受影响。
			other, err := create(r3, independent, orgA, ownerA)
			if err != nil || other.Status != AlertOutboxQueued || other.SourceAttemptID != independent {
				t.Fatalf("independent source retry=%+v err=%v", other, err)
			}
			// 他组织管理员即使知道来源 ID，也只得到 404 语义，不能借 409 探测兄弟请求存在。
			if got, err := create(r4, source, orgB, adminB); !errors.Is(err, ErrAlertDeliveryRetryNotFound) ||
				got != (AlertDeliveryRetry{}) {
				t.Fatalf("cross-org retry got=%+v err=%v, want ErrAlertDeliveryRetryNotFound", got, err)
			}

			// unavailable 是唯一释放名额的状态：再次人工确认可排入一个新请求，之后又被占用。
			setChild(r1, AlertOutboxUnavailable)
			available(source, true)
			second, err := create(r2, source, orgA, ownerA)
			if err != nil || second.RequestID != r2 || second.Status != AlertOutboxQueued {
				t.Fatalf("retry after unavailable sibling=%+v err=%v", second, err)
			}
			if children, audits := retryFacts(source); children != 2 || audits != 2 {
				t.Fatalf("after second retry children=%d audits=%d", children, audits)
			}
			available(source, false)
			conflict("after second retry", r5)
			setChild(r2, AlertOutboxUnavailable)
			available(source, true)
			if children, audits := retryFacts(source); children != 2 || audits != 2 {
				t.Fatalf("final children=%d audits=%d", children, audits)
			}
		})
	}
}
