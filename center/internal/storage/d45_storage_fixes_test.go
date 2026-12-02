package storage

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// M4.507a（D-45 子集）的 pgxmock 契约测试。它们只锁定 SQL 形状与错误映射；真实谓词语义、
// 列级 ACL 与两种计划模式由 d45_storage_fixes_integration_test.go 经服务 LOGIN 槽证明。

const (
	d45OrgID     = "45070000-0000-4000-8000-000000000001"
	d45ActorID   = "45070000-0000-4000-8000-000000000002"
	d45RequestID = "45070000-0000-4000-8000-000000000003"
	d45SourceID  = "45070000-0000-4000-8000-000000000004"
	d45FindingID = "45070000-0000-4000-8000-000000000005"
)

const d45AlertChannelTestReaderActorQuery = `SELECT true FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid ` +
	`AND is_active AND deleted_at IS NULL\s+AND role IN \('owner','admin'\)`

func d45AlertChannelTestRows(kind string) *pgxmock.Rows {
	requested := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
	claimed, completed := requested.Add(time.Second), requested.Add(2*time.Second)
	return pgxmock.NewRows([]string{
		"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
	}).AddRow(d45OrgID, d45RequestID, kind, int64(3), AlertChannelTestSucceeded, requested, claimed, completed)
}

// TestGetAlertChannelTestForKindCarriesKindPredicate 锁定第 1 项：kind 必须作为第三个 SQL 参数
// 进入谓词；零行（不存在、跨组织或其它通道）统一 ErrAlertChannelTestNotFound。
func TestGetAlertChannelTestForKindCarriesKindPredicate(t *testing.T) {
	if !strings.Contains(alertChannelTestByKindQuery, "AND kind=$3") ||
		!strings.Contains(alertChannelTestByKindQuery, "org_id=$2::uuid") {
		t.Fatalf("by-kind query lost its org/kind predicates: %s", alertChannelTestByKindQuery)
	}
	byKind := regexp.QuoteMeta(alertChannelTestByKindQuery)

	t.Run("match", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(d45AlertChannelTestReaderActorQuery).WithArgs(d45ActorID, d45OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery(byKind).WithArgs(d45RequestID, d45OrgID, AlertChannelTelegram).
			WillReturnRows(d45AlertChannelTestRows(AlertChannelTelegram))
		got, err := pg.GetAlertChannelTestForKind(context.Background(), d45OrgID, d45ActorID, AlertChannelTelegram, d45RequestID)
		if err != nil || got.RequestID != d45RequestID || got.Kind != AlertChannelTelegram ||
			got.Status != AlertChannelTestSucceeded || got.ClaimedAt == nil || got.CompletedAt == nil {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("other kind is not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(d45AlertChannelTestReaderActorQuery).WithArgs(d45ActorID, d45OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery(byKind).WithArgs(d45RequestID, d45OrgID, AlertChannelWebhook).
			WillReturnError(pgx.ErrNoRows)
		got, err := pg.GetAlertChannelTestForKind(context.Background(), d45OrgID, d45ActorID, AlertChannelWebhook, d45RequestID)
		if !errors.Is(err, ErrAlertChannelTestNotFound) || got != (AlertChannelTest{}) {
			t.Fatalf("got=%+v err=%v, want zero ErrAlertChannelTestNotFound", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mismatched success value fails closed", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(d45AlertChannelTestReaderActorQuery).WithArgs(d45ActorID, d45OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery(byKind).WithArgs(d45RequestID, d45OrgID, AlertChannelEmail).
			WillReturnRows(d45AlertChannelTestRows(AlertChannelTelegram))
		got, err := pg.GetAlertChannelTestForKind(context.Background(), d45OrgID, d45ActorID, AlertChannelEmail, d45RequestID)
		if !errors.Is(err, ErrInvalidAlertChannelTestResult) || got != (AlertChannelTest{}) {
			t.Fatalf("got=%+v err=%v, want ErrInvalidAlertChannelTestResult", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("non-admin never reaches the test row", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(d45AlertChannelTestReaderActorQuery).WithArgs(d45ActorID, d45OrgID).
			WillReturnError(pgx.ErrNoRows)
		got, err := pg.GetAlertChannelTestForKind(context.Background(), d45OrgID, d45ActorID, AlertChannelTelegram, d45RequestID)
		if !errors.Is(err, ErrAlertChannelTestActorUnauthorized) || got != (AlertChannelTest{}) {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("invalid input before SQL", func(t *testing.T) {
		for _, tc := range []struct{ org, actor, kind, request string }{
			{d45OrgID, d45ActorID, "sms", d45RequestID},
			{d45OrgID, d45ActorID, "Telegram", d45RequestID},
			{d45OrgID, d45ActorID, "", d45RequestID},
			{d45OrgID, d45ActorID, AlertChannelTelegram, "not-a-uuid"},
			{"org-1", d45ActorID, AlertChannelTelegram, d45RequestID},
			{d45OrgID, "", AlertChannelTelegram, d45RequestID},
		} {
			mock, pg := newMock(t)
			got, err := pg.GetAlertChannelTestForKind(context.Background(), tc.org, tc.actor, tc.kind, tc.request)
			if !errors.Is(err, ErrInvalidAlertChannelTestResult) || got != (AlertChannelTest{}) {
				t.Fatalf("input=%+v got=%+v err=%v", tc, got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// securityRuleActorRoleQuery 锁定第 2 项：规则写入的 actor 复检与告警策略（M4.487a）同构。
const securityRuleActorRoleQuery = `SELECT true FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid ` +
	`AND is_active AND deleted_at IS NULL\s+AND role IN \('owner','admin'\)`

func TestSecurityRuleWritesRejectNonAdminActorBeforeRuleSQL(t *testing.T) {
	for name, write := range map[string]func(*Postgres) (any, error){
		"create": func(pg *Postgres) (any, error) {
			return pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleInput())
		},
		"update": func(pg *Postgres) (any, error) {
			return pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 1, securityRuleInput())
		},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectBegin()
			mock.ExpectExec(regexp.QuoteMeta(`SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`)).
				WithArgs("org-1").WillReturnResult(pgxmock.NewResult("SELECT", 1))
			// analyst/viewer 或降级后的 actor 不满足角色谓词 ⇒ 零行；此后不得触达容量锁/探针、
			// 规则读写或审计。
			mock.ExpectQuery(securityRuleActorRoleQuery).WithArgs(securityRuleActorTestID, "org-1").
				WillReturnError(pgx.ErrNoRows)
			mock.ExpectRollback()
			if _, err := write(pg); !errors.Is(err, ErrSecurityRuleActorUnauthorized) {
				t.Fatalf("error=%v, want ErrSecurityRuleActorUnauthorized", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestSecurityRuleAdminActorStillReachesCapacityProbe 证明补角色谓词没有改变 #139 的顺序：
// 组织锁 → 角色复检 → 容量锁 → 第 1,024 条 EXISTS 探针 → 满载在任何规则写入前失败。
func TestSecurityRuleAdminActorStillReachesCapacityProbe(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").WithArgs("org-1").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(securityRuleActorRoleQuery).WithArgs(securityRuleActorTestID, "org-1").
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectExec("SELECT pg_advisory_xact_lock").WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT EXISTS").WithArgs("org-1", MaxEnabledSecurityRules-1).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectRollback()
	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleInput()); !errors.Is(err, ErrSecurityRuleEnabledCapacity) {
		t.Fatalf("error=%v, want ErrSecurityRuleEnabledCapacity", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// expectD45RetryPreamble 复现 CreateAlertDeliveryRetry 在名额复检之前的既有语句序列。
func expectD45RetryPreamble(mock pgxmock.PgxPoolIface, expires time.Time) {
	mock.ExpectBegin()
	mock.ExpectExec("SELECT\\s+pg_advisory_xact_lock").WithArgs(d45RequestID, d45SourceID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(d45ActorID, d45OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM alert_delivery_outbox\\s+WHERE id=\\$1::uuid AND org_id=\\$2::uuid AND actor_user_id").
		WithArgs(d45RequestID, d45OrgID, d45ActorID, d45SourceID).WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("FROM alert_delivery_attempts a").WithArgs(d45SourceID, d45OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "kind", "status", "expires_at", "effective_unknown", "unexpired"}).
			AddRow(d45FindingID, AlertChannelWebhook, AlertOutboxUnknown, expires, true, true))
}

func d45RetryInput() AlertDeliveryRetryInput {
	return AlertDeliveryRetryInput{RequestID: d45RequestID, OrgID: d45OrgID, ActorUserID: d45ActorID, SourceAttemptID: d45SourceID}
}

// TestCreateAlertDeliveryRetryEnforcesOneChildPerSource 锁定第 3 项：在来源锁之后、INSERT 之前，
// 同组织同来源若已有占用名额（非 unavailable）的人工新尝试，固定冲突且零写入零审计。
func TestCreateAlertDeliveryRetryEnforcesOneChildPerSource(t *testing.T) {
	if !strings.Contains(alertDeliveryRetrySiblingQuery, "child.org_id=$1::uuid") ||
		!strings.Contains(alertDeliveryRetrySiblingQuery, "child.source_attempt_id=$2::uuid") ||
		alertDeliveryRetryBlockingChild != `child.status<>'unavailable'` {
		t.Fatalf("sibling query drifted: %s", alertDeliveryRetrySiblingQuery)
	}
	sibling := regexp.QuoteMeta(alertDeliveryRetrySiblingQuery)
	expires := time.Date(2026, 10, 14, 8, 0, 0, 0, time.UTC)

	t.Run("existing child conflicts", func(t *testing.T) {
		mock, pg := newMock(t)
		expectD45RetryPreamble(mock, expires)
		mock.ExpectQuery(sibling).WithArgs(d45OrgID, d45SourceID).
			WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
		mock.ExpectRollback()
		got, err := pg.CreateAlertDeliveryRetry(context.Background(), d45RetryInput())
		if !errors.Is(err, ErrAlertDeliveryRetryConflict) || got != (AlertDeliveryRetry{}) {
			t.Fatalf("got=%+v err=%v, want zero ErrAlertDeliveryRetryConflict", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("sibling inspection error is not a conflict", func(t *testing.T) {
		mock, pg := newMock(t)
		expectD45RetryPreamble(mock, expires)
		mock.ExpectQuery(sibling).WithArgs(d45OrgID, d45SourceID).WillReturnError(errors.New("boom"))
		mock.ExpectRollback()
		got, err := pg.CreateAlertDeliveryRetry(context.Background(), d45RetryInput())
		if err == nil || errors.Is(err, ErrAlertDeliveryRetryConflict) || got != (AlertDeliveryRetry{}) {
			t.Fatalf("got=%+v err=%v, want wrapped dependency error", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("free source queues one request", func(t *testing.T) {
		mock, pg := newMock(t)
		expectD45RetryPreamble(mock, expires)
		mock.ExpectQuery(sibling).WithArgs(d45OrgID, d45SourceID).
			WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
		requested := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
		mock.ExpectQuery("INSERT INTO alert_delivery_outbox").
			WithArgs(d45RequestID, d45OrgID, d45FindingID, AlertChannelWebhook, d45SourceID, d45ActorID, expires).
			WillReturnRows(pgxmock.NewRows([]string{"id", "source", "attempt", "kind", "status", "requested", "claimed", "completed"}).
				AddRow(d45RequestID, d45SourceID, d45RequestID, AlertChannelWebhook, AlertOutboxQueued, requested, nil, nil))
		mock.ExpectExec("alert_delivery.retry_requested").
			WithArgs(d45OrgID, d45ActorID, d45SourceID, d45RequestID, AlertChannelWebhook).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectCommit()
		got, err := pg.CreateAlertDeliveryRetry(context.Background(), d45RetryInput())
		if err != nil || got.RequestID != d45RequestID || got.Status != AlertOutboxQueued {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestAlertDeliveryRetryQuotaPredicateIsShared 证明投递历史 retry_available 与创建复检共用同一
// 名额谓词：两侧都引用 alertDeliveryRetryBlockingChild，而不是各写一份可能漂移的条件。
func TestAlertDeliveryRetryQuotaPredicateIsShared(t *testing.T) {
	mock, pg := newMock(t)
	historyChild := `AND NOT EXISTS \(SELECT 1 FROM alert_delivery_outbox child\s+` +
		`WHERE child\.org_id=a\.org_id AND child\.source_attempt_id=a\.id\s+AND ` +
		regexp.QuoteMeta(alertDeliveryRetryBlockingChild) + `\)\s+THEN true ELSE false END`
	mock.ExpectQuery(historyChild).WithArgs(d45OrgID, DefaultAlertDeliveryHistoryLimit).
		WillReturnRows(pgxmock.NewRows([]string{"id", "finding", "kind", "status", "attempted", "completed",
			"retry_of", "retry_available", "retry_until"}))
	items, err := pg.ListAlertDeliveryHistory(context.Background(), AlertDeliveryHistoryQuery{OrgID: d45OrgID})
	if err != nil || len(items) != 0 {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
