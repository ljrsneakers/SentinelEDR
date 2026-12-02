package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

func TestListAlertChannelPolicies(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 11, 8, 0, 0, 0, time.UTC)
	updated := created.Add(time.Hour)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs("org-1", MaxAlertChannelNameBytes, MaxAlertChannelKindBytes, MaxAlertChannelPolicies+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).AddRow("11111111-1111-4111-8111-111111111111", "值班群", "telegram", "high", true, int64(3), created, updated, true))

	got, err := pg.ListAlertChannelPolicies(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("ListAlertChannelPolicies: %v", err)
	}
	if len(got) != 1 || got[0].ID != "11111111-1111-4111-8111-111111111111" || got[0].Name != "值班群" || !got[0].Enabled {
		t.Fatalf("policies = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListAlertChannelPoliciesRowsError(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs("org-1", MaxAlertChannelNameBytes, MaxAlertChannelKindBytes, MaxAlertChannelPolicies+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).RowError(0, errors.New("cursor failed")).AddRow(
			"11111111-1111-4111-8111-111111111111", "值班群", "telegram", "high", true, int64(1), time.Now(), time.Now(), true,
		))

	if _, err := pg.ListAlertChannelPolicies(context.Background(), "org-1"); err == nil {
		t.Fatal("expected rows error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertAlertChannelPolicy(t *testing.T) {
	mock, pg := newMock(t)
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	created := time.Date(2026, 8, 11, 8, 0, 0, 0, time.UTC)
	updated := created.Add(time.Minute)
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(alertPolicyActorRoleQuery).WithArgs(actorID, orgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO alert_channels").
		WithArgs(orgID, "夜间值班", "telegram", "critical", false, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).AddRow("11111111-1111-4111-8111-111111111111", "夜间值班", "telegram", "critical", false, int64(1), created, updated, true))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(orgID, actorID, "11111111-1111-4111-8111-111111111111", "telegram", int64(1), false, "critical").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpsertAlertChannelPolicy(context.Background(), orgID, actorID, AlertChannelPolicyInput{
		Name: "夜间值班", Kind: AlertChannelTelegram, MinSeverity: "critical", Enabled: false,
		ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannelPolicy: %v", err)
	}
	if got.Kind != AlertChannelTelegram || got.MinSeverity != "critical" || got.Enabled {
		t.Fatalf("policy = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateAlertChannelPolicyUsesCASAndAuditsPreviousState(t *testing.T) {
	mock, pg := newMock(t)
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	now := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(alertPolicyActorRoleQuery).WithArgs(actorID, orgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("SELECT min_severity::text,enabled FROM alert_channels").
		WithArgs(orgID, "webhook", int64(4)).
		WillReturnRows(pgxmock.NewRows([]string{"min_severity", "enabled"}).AddRow("high", true))
	mock.ExpectQuery("UPDATE alert_channels SET").
		WithArgs(orgID, "webhook", int64(4), "SOC", "critical", false, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok"}).
			AddRow("22222222-2222-4222-8222-222222222222", "SOC", "webhook", "critical", false, int64(5), now.Add(-time.Hour), now, true))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(orgID, actorID, "22222222-2222-4222-8222-222222222222", "webhook", int64(4), int64(5), true, false, "high", "critical").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpsertAlertChannelPolicy(context.Background(), orgID, actorID, AlertChannelPolicyInput{
		Name: "SOC", Kind: AlertChannelWebhook, MinSeverity: "critical", Enabled: false, ExpectedVersion: 4,
	})
	if err != nil || got.Version != 5 {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// alertPolicyActorRoleQuery 锁定 M4.487a:策略写入的 actor 复检必须与凭据/重试路径
// 同构,在 active/未删除之外还要求 owner/admin 角色。
const alertPolicyActorRoleQuery = `SELECT true FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid ` +
	`AND is_active AND deleted_at IS NULL\s+AND role IN \('owner','admin'\)`

func TestUpsertAlertChannelPolicyRejectsNonAdminActorBeforeWrite(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	for _, input := range []AlertChannelPolicyInput{
		{Name: "SOC", Kind: AlertChannelWebhook, MinSeverity: "high", Enabled: true},
		{Name: "SOC", Kind: AlertChannelWebhook, MinSeverity: "high", Enabled: true, ExpectedVersion: 2},
	} {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
		// analyst/viewer 或降级后的 actor 不满足角色谓词 => 零行;此后不得触达策略读写或审计。
		mock.ExpectQuery(alertPolicyActorRoleQuery).WithArgs(actorID, orgID).WillReturnError(pgx.ErrNoRows)
		mock.ExpectRollback()
		got, err := pg.UpsertAlertChannelPolicy(context.Background(), orgID, actorID, input)
		if !errors.Is(err, ErrAlertChannelPolicyActorUnauthorized) || got != (AlertChannelPolicy{}) {
			t.Fatalf("expected=%d got=%+v err=%v", input.ExpectedVersion, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAlertChannelPolicyStaleVersionAndAuditFailureRollback(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	input := AlertChannelPolicyInput{Name: "SOC", Kind: AlertChannelWebhook, MinSeverity: "high", Enabled: true, ExpectedVersion: 2}

	t.Run("stale version", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
		mock.ExpectQuery("SELECT true FROM users").WithArgs(actorID, orgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery("SELECT min_severity::text,enabled FROM alert_channels").
			WithArgs(orgID, "webhook", int64(2)).WillReturnError(pgx.ErrNoRows)
		mock.ExpectRollback()
		_, err := pg.UpsertAlertChannelPolicy(context.Background(), orgID, actorID, input)
		if !errors.Is(err, ErrAlertChannelPolicyVersionConflict) {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("audit failure", func(t *testing.T) {
		mock, pg := newMock(t)
		now := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
		mock.ExpectBegin()
		mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
		mock.ExpectQuery("SELECT true FROM users").WithArgs(actorID, orgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery("SELECT min_severity::text,enabled FROM alert_channels").
			WithArgs(orgID, "webhook", int64(2)).
			WillReturnRows(pgxmock.NewRows([]string{"severity", "enabled"}).AddRow("medium", false))
		mock.ExpectQuery("UPDATE alert_channels SET").
			WithArgs(orgID, "webhook", int64(2), "SOC", "high", true, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes).
			WillReturnRows(pgxmock.NewRows([]string{"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok"}).
				AddRow("22222222-2222-4222-8222-222222222222", "SOC", "webhook", "high", true, int64(3), now.Add(-time.Hour), now, true))
		mock.ExpectExec("INSERT INTO audit_logs").WillReturnError(errors.New("audit failed"))
		mock.ExpectRollback()
		_, err := pg.UpsertAlertChannelPolicy(context.Background(), orgID, actorID, input)
		if err == nil || errors.Is(err, ErrAlertChannelPolicyVersionConflict) {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestListAlertChannelPoliciesRejectsInvalidFields(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 11, 8, 0, 0, 0, time.UTC)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs("org-1", MaxAlertChannelNameBytes, MaxAlertChannelKindBytes, MaxAlertChannelPolicies+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "name", "kind", "min_severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).AddRow("", "", "", "high", true, int64(1), now, now, false))

	got, err := pg.ListAlertChannelPolicies(context.Background(), "org-1")
	if !errors.Is(err, ErrInvalidAlertChannelPolicyResult) || got != nil {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertAlertChannelPolicyRejectsInvalidInputBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	_, err := pg.UpsertAlertChannelPolicy(context.Background(), "10000000-0000-4000-8000-000000000001", "20000000-0000-4000-8000-000000000001", AlertChannelPolicyInput{
		Name: " bad\nname ", Kind: AlertChannelTelegram, MinSeverity: "high", Enabled: true,
	})
	if !errors.Is(err, ErrInvalidAlertChannelPolicyResult) {
		t.Fatalf("err=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected SQL: %v", err)
	}
}

func TestGetAlertPolicyDecision(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT enabled, min_severity::text").
		WithArgs("org-1", "telegram").
		WillReturnRows(pgxmock.NewRows([]string{"enabled", "min_severity"}).AddRow(true, "high"))

	got, err := pg.GetAlertPolicyDecision(context.Background(), "org-1", "telegram")
	if err != nil {
		t.Fatalf("GetAlertPolicyDecision: %v", err)
	}
	if !got.Configured || !got.Enabled || got.MinSeverity != "high" {
		t.Fatalf("decision = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetAlertPolicyDecisionNotConfigured(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT enabled, min_severity::text").
		WithArgs("org-1", "telegram").
		WillReturnError(pgx.ErrNoRows)

	got, err := pg.GetAlertPolicyDecision(context.Background(), "org-1", "telegram")
	if err != nil {
		t.Fatalf("GetAlertPolicyDecision: %v", err)
	}
	if got.Configured {
		t.Fatalf("decision = %+v, want unconfigured", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestCreateAlertChannelTestAndExactReplay(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	requestID := "33333333-3333-4333-8333-333333333333"
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	in := AlertChannelTestInput{RequestID: requestID, Kind: AlertChannelTelegram, ExpectedVersion: 4}

	t.Run("create", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
		mock.ExpectQuery("SELECT true FROM users").WithArgs(actorID, orgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery("FROM alert_channel_tests WHERE request_id").WithArgs(requestID).WillReturnError(pgx.ErrNoRows)
		mock.ExpectQuery("SELECT version FROM alert_channels").WithArgs(orgID, AlertChannelTelegram).
			WillReturnRows(pgxmock.NewRows([]string{"version"}).AddRow(int64(4)))
		mock.ExpectQuery("INSERT INTO alert_channel_tests").
			WithArgs(requestID, orgID, actorID, AlertChannelTelegram, int64(4)).
			WillReturnRows(pgxmock.NewRows([]string{
				"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
			}).AddRow(orgID, requestID, AlertChannelTelegram, int64(4), AlertChannelTestQueued, requested, nil, nil))
		mock.ExpectExec("INSERT INTO audit_logs").WithArgs(orgID, actorID, requestID, AlertChannelTelegram, int64(4)).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectCommit()

		got, err := pg.CreateAlertChannelTest(context.Background(), orgID, actorID, in)
		if err != nil || got.Status != AlertChannelTestQueued || got.RequestID != requestID {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("exact replay", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
		mock.ExpectQuery("SELECT true FROM users").WithArgs(actorID, orgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
		mock.ExpectQuery("FROM alert_channel_tests WHERE request_id").WithArgs(requestID).
			WillReturnRows(pgxmock.NewRows([]string{
				"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
			}).AddRow(orgID, requestID, AlertChannelTelegram, int64(4), AlertChannelTestQueued, requested, nil, nil))
		mock.ExpectQuery("SELECT org_id::text,actor_user_id::text").WithArgs(requestID).
			WillReturnRows(pgxmock.NewRows([]string{"org_id", "actor_user_id"}).AddRow(orgID, actorID))
		mock.ExpectCommit()

		got, err := pg.CreateAlertChannelTest(context.Background(), orgID, actorID, in)
		if err != nil || got.Status != AlertChannelTestQueued {
			t.Fatalf("got=%+v err=%v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestClaimAndCompleteAlertChannelTest(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	requestID := "33333333-3333-4333-8333-333333333333"
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	claimedAt := requested.Add(time.Second)
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("UPDATE alert_channel_tests").WithArgs(MaxAlertChannelTestExpiryBatch).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectQuery("FROM alert_channel_tests WHERE status='queued'").
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
		}).AddRow(orgID, requestID, AlertChannelWebhook, int64(7), AlertChannelTestQueued, requested, nil, nil))
	mock.ExpectQuery("SELECT version FROM alert_channels ac").WithArgs(requestID).
		WillReturnRows(pgxmock.NewRows([]string{"version"}).AddRow(int64(7)))
	mock.ExpectQuery("UPDATE alert_channel_tests").WithArgs(requestID).
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
		}).AddRow(orgID, requestID, AlertChannelWebhook, int64(7), AlertChannelTestRunning, requested, claimedAt, nil))
	mock.ExpectCommit()

	got, claimed, err := pg.ClaimAlertChannelTest(context.Background())
	if err != nil || !claimed || got.Status != AlertChannelTestRunning {
		t.Fatalf("got=%+v claimed=%v err=%v", got, claimed, err)
	}
	mock.ExpectExec("UPDATE alert_channel_tests SET status").WithArgs(requestID, AlertChannelTestSucceeded).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := pg.CompleteAlertChannelTest(context.Background(), requestID, AlertChannelTestSucceeded); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestClaimAlertChannelTestStaleNeverDispatches(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	requestID := "33333333-3333-4333-8333-333333333333"
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("UPDATE alert_channel_tests").WithArgs(MaxAlertChannelTestExpiryBatch).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectQuery("FROM alert_channel_tests WHERE status='queued'").
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "request_id", "kind", "tested_version", "status", "requested_at", "claimed_at", "completed_at",
		}).AddRow(orgID, requestID, AlertChannelTelegram, int64(3), AlertChannelTestQueued, requested, nil, nil))
	mock.ExpectQuery("SELECT version FROM alert_channels ac").WithArgs(requestID).
		WillReturnRows(pgxmock.NewRows([]string{"version"}).AddRow(int64(4)))
	mock.ExpectExec("UPDATE alert_channel_tests").WithArgs(requestID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	got, claimed, err := pg.ClaimAlertChannelTest(context.Background())
	if err != nil || claimed || got.RequestID != "" {
		t.Fatalf("got=%+v claimed=%v err=%v", got, claimed, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetAlertChannelCredentialReturnsBoundedCiphertext(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	now := time.Date(2026, 8, 26, 9, 0, 0, 0, time.UTC)
	ciphertext := []byte("0123456789abcdef-tag")
	nonce := []byte("123456789012")
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT org_id::text,kind,credentials_managed").
		WithArgs(orgID, AlertChannelTelegram, int64(0), MaxAlertCredentialCiphertext, MaxAlertCredentialNonceBytes).
		WillReturnRows(pgxmock.NewRows([]string{"org", "kind", "managed", "cipher", "nonce", "version", "updated", "ok"}).
			AddRow(orgID, AlertChannelTelegram, true, ciphertext, nonce, int64(4), now, true))
	got, err := pg.GetAlertChannelCredential(context.Background(), orgID, AlertChannelTelegram, 0)
	if err != nil || got.Version != 4 || !got.Managed || string(got.Ciphertext) != string(ciphertext) {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateAlertChannelCredentialCASAndAudit(t *testing.T) {
	orgID := "10000000-0000-4000-8000-000000000001"
	actorID := "20000000-0000-4000-8000-000000000001"
	now := time.Date(2026, 8, 26, 9, 0, 0, 0, time.UTC)
	ciphertext := []byte("0123456789abcdef-tag")
	nonce := []byte("123456789012")
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(orgID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(actorID, orgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("SELECT min_severity::text,enabled FROM alert_channels").
		WithArgs(orgID, AlertChannelTelegram, int64(3)).
		WillReturnRows(pgxmock.NewRows([]string{"severity", "enabled"}).AddRow("high", true))
	mock.ExpectQuery("UPDATE alert_channels SET credentials_managed=TRUE").
		WithArgs(orgID, AlertChannelTelegram, int64(3), ciphertext, nonce).
		WillReturnRows(pgxmock.NewRows([]string{"org", "kind", "managed", "cipher", "nonce", "version", "updated"}).
			AddRow(orgID, AlertChannelTelegram, true, ciphertext, nonce, int64(4), now))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(orgID, actorID, AlertChannelTelegram, int64(3), int64(4), true, "high").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpdateAlertChannelCredential(context.Background(), AlertChannelCredentialWrite{
		OrgID: orgID, Kind: AlertChannelTelegram, Ciphertext: ciphertext, Nonce: nonce,
		ActorUserID: actorID, ExpectedVersion: 3,
	})
	if err != nil || got.Version != 4 || !got.Managed {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
