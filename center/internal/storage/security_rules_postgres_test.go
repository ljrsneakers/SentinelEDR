package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"

	"github.com/sentineledr/center/internal/rules"
)

const (
	securityRuleTestID      = "11111111-1111-1111-1111-111111111111"
	securityRuleActorTestID = "22222222-2222-4222-8222-222222222222"
)

func securityRuleRows() *pgxmock.Rows {
	return securityRuleRowsWithEnabled(true)
}

func securityRuleRowsWithEnabled(enabled bool) *pgxmock.Rows {
	return securityRuleRowsWithVersion(enabled, 1)
}

func securityRuleRowsWithVersion(enabled bool, version int) *pgxmock.Rows {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	return pgxmock.NewRows([]string{
		"id", "name", "category", "conditions", "score", "severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
	}).AddRow(securityRuleTestID, "SSH escalation", "ssh", []byte(`{"schema":"event-v1","min_source_score":60}`), 85, "high", enabled, version, now, now, true)
}

func expectSecurityRuleActor(mock pgxmock.PgxPoolIface) {
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").
		WithArgs(securityRuleActorTestID, "org-1").
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
}

func expectSecurityRuleAudit(mock pgxmock.PgxPoolIface, action string, version int, enabled bool) {
	args := []any{"org-1", securityRuleActorTestID, securityRuleTestID}
	if action == "security_rule.created" {
		args = append(args, version, enabled, "high", 85)
	} else {
		args = append(args, version-1, version, enabled, "high", 85)
	}
	mock.ExpectExec(action).WithArgs(args...).WillReturnResult(pgxmock.NewResult("INSERT", 1))
}

func boundedSecurityRuleRows() *pgxmock.Rows {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	return pgxmock.NewRows([]string{
		"id", "name", "category", "conditions", "score", "severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
	}).AddRow(securityRuleTestID, "SSH escalation", "ssh", []byte(`{"schema":"event-v1","min_source_score":60}`), 85, "high", true, 1, now, now, true)
}

func securityRuleInput() rules.Input {
	return rules.Input{
		Name: "SSH escalation", Category: "ssh", Score: 85, Severity: "high", Enabled: true,
		Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60},
	}
}

func TestSecurityRulesPostgresListEnabledIsTenantAndSchemaScoped(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("ORDER BY severity DESC, score DESC, id ASC").
		WithArgs("org-1", rules.SchemaEventV1, MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes,
			MaxSecurityRuleConditionsBytes, MaxEnabledSecurityRules+1).
		WillReturnRows(boundedSecurityRuleRows())
	got, err := pg.ListEnabledSecurityRules(context.Background(), "org-1")
	if err != nil || len(got) != 1 || got[0].ID != securityRuleTestID || got[0].Conditions.MinSourceScore != 60 {
		t.Fatalf("rules=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresManagementListIsBoundedAndPaginated(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("name COLLATE \"C\" ASC, id ASC").
		WithArgs("org-1", rules.SchemaEventV1, MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes,
			MaxSecurityRuleConditionsBytes, 25, 50).
		WillReturnRows(boundedSecurityRuleRows())
	got, err := pg.ListSecurityRules(context.Background(), SecurityRuleQuery{OrgID: "org-1", Limit: 25, Offset: 50})
	if err != nil || len(got) != 1 || got[0].ID != securityRuleTestID {
		t.Fatalf("rules=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresRejectsBadFieldsAndUnknownConditions(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	for name, rows := range map[string]*pgxmock.Rows{
		"fields": pgxmock.NewRows([]string{
			"id", "name", "category", "conditions", "score", "severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).AddRow(securityRuleTestID, "", "ssh", []byte(`{}`), 85, "high", true, 1, now, now, false),
		"unknown condition": pgxmock.NewRows([]string{
			"id", "name", "category", "conditions", "score", "severity", "enabled", "version", "created_at", "updated_at", "fields_ok",
		}).AddRow(securityRuleTestID, "SSH escalation", "ssh", []byte(`{"schema":"event-v1","min_source_score":60,"future":true}`), 85, "high", true, 1, now, now, true),
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery("FROM security_rules").
				WithArgs("org-1", rules.SchemaEventV1, MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes,
					MaxSecurityRuleConditionsBytes, DefaultSecurityRuleLimit, 0).
				WillReturnRows(rows)
			_, err := pg.ListSecurityRules(context.Background(), SecurityRuleQuery{OrgID: "org-1"})
			if !errors.Is(err, ErrInvalidSecurityRuleResult) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestSecurityRulesPostgresCreateAndUpdateVersion(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	conditions := `{"schema":"event-v1","min_source_score":60}`
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs("org-1", MaxEnabledSecurityRules-1).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectQuery("INSERT INTO security_rules").
		WithArgs("org-1", in.Name, in.Category, conditions, in.Score, in.Severity, in.Enabled,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRows())
	expectSecurityRuleAudit(mock, "security_rule.created", 1, true)
	mock.ExpectCommit()
	created, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, in)
	if err != nil || created.ID != securityRuleTestID {
		t.Fatalf("created=%#v err=%v", created, err)
	}

	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT enabled FROM security_rules").
		WithArgs("org-1", securityRuleTestID, 1, rules.SchemaEventV1).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectQuery("UPDATE security_rules").
		WithArgs("org-1", securityRuleTestID, 1, in.Name, in.Category, conditions, in.Score, in.Severity, in.Enabled, rules.SchemaEventV1,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRowsWithVersion(true, 2))
	expectSecurityRuleAudit(mock, "security_rule.updated", 2, true)
	mock.ExpectCommit()
	updated, err := pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 1, in)
	if err != nil || updated.ID != securityRuleTestID {
		t.Fatalf("updated=%#v err=%v", updated, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresMapsConflicts(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs("org-1", MaxEnabledSecurityRules-1).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectQuery("INSERT INTO security_rules").
		WithArgs("org-1", in.Name, in.Category, pgxmock.AnyArg(), in.Score, in.Severity, in.Enabled,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnError(&pgconn.PgError{Code: "23505"})
	mock.ExpectRollback()
	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, in); !errors.Is(err, ErrSecurityRuleNameConflict) {
		t.Fatalf("create error=%v", err)
	}
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT enabled FROM security_rules").
		WithArgs("org-1", securityRuleTestID, 9, rules.SchemaEventV1).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	if _, err := pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 9, in); !errors.Is(err, ErrSecurityRuleVersionConflict) {
		t.Fatalf("update error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresEnabledCapacityFailsClosedBeforeWrite(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs("org-1", MaxEnabledSecurityRules-1).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectRollback()

	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, in); !errors.Is(err, ErrSecurityRuleEnabledCapacity) {
		t.Fatalf("create error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresDisabledWritesRemainRecoveryPaths(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	in.Enabled = false
	conditions := `{"schema":"event-v1","min_source_score":60}`

	// Disabled create does not consume or inspect enabled capacity.
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectQuery("INSERT INTO security_rules").
		WithArgs("org-1", in.Name, in.Category, conditions, in.Score, in.Severity, false,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRowsWithEnabled(false))
	expectSecurityRuleAudit(mock, "security_rule.created", 1, false)
	mock.ExpectCommit()
	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, in); err != nil {
		t.Fatalf("disabled create: %v", err)
	}

	// Disabling an existing rule must remain possible even when legacy data is over capacity.
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectQuery("UPDATE security_rules").
		WithArgs("org-1", securityRuleTestID, 1, in.Name, in.Category, conditions, in.Score, in.Severity, false, rules.SchemaEventV1,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRowsWithVersion(false, 2))
	expectSecurityRuleAudit(mock, "security_rule.updated", 2, false)
	mock.ExpectCommit()
	if _, err := pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 1, in); err != nil {
		t.Fatalf("disable update: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresDisabledToEnabledReservesCapacity(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	conditions := `{"schema":"event-v1","min_source_score":60}`
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT enabled FROM security_rules").
		WithArgs("org-1", securityRuleTestID, 1, rules.SchemaEventV1).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(false))
	mock.ExpectQuery("SELECT EXISTS").
		WithArgs("org-1", MaxEnabledSecurityRules-1).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectQuery("UPDATE security_rules").
		WithArgs("org-1", securityRuleTestID, 1, in.Name, in.Category, conditions, in.Score, in.Severity, true, rules.SchemaEventV1,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRowsWithVersion(true, 2))
	expectSecurityRuleAudit(mock, "security_rule.updated", 2, true)
	mock.ExpectCommit()

	if _, err := pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 1, in); err != nil {
		t.Fatalf("enable update: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresUpdateNameConflictRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1", securityRuleCapacityLockSeed).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT enabled FROM security_rules").
		WithArgs("org-1", securityRuleTestID, 1, rules.SchemaEventV1).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectQuery("UPDATE security_rules").
		WithArgs("org-1", securityRuleTestID, 1, in.Name, in.Category, pgxmock.AnyArg(), in.Score, in.Severity, true, rules.SchemaEventV1,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnError(&pgconn.PgError{Code: "23505"})
	mock.ExpectRollback()
	if _, err := pg.UpdateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleTestID, 1, in); !errors.Is(err, ErrSecurityRuleNameConflict) {
		t.Fatalf("update error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresRejectsInactiveActorBeforeRuleWrite(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("org-1").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").
		WithArgs(securityRuleActorTestID, "org-1").
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, securityRuleInput()); !errors.Is(err, ErrSecurityRuleActorUnauthorized) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityRulesPostgresAuditFailureRollsBackRule(t *testing.T) {
	mock, pg := newMock(t)
	in := securityRuleInput()
	in.Enabled = false
	mock.ExpectBegin()
	expectSecurityRuleActor(mock)
	mock.ExpectQuery("INSERT INTO security_rules").
		WithArgs("org-1", in.Name, in.Category, pgxmock.AnyArg(), in.Score, in.Severity, false,
			MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes).
		WillReturnRows(securityRuleRowsWithEnabled(false))
	mock.ExpectExec("security_rule.created").
		WithArgs("org-1", securityRuleActorTestID, securityRuleTestID, 1, false, "high", 85).
		WillReturnError(errors.New("audit unavailable"))
	mock.ExpectRollback()
	if _, err := pg.CreateSecurityRule(context.Background(), "org-1", securityRuleActorTestID, in); err == nil {
		t.Fatal("expected audit failure")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
