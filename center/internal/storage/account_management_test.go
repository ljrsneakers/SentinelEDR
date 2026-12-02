package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

const managedAccountActorID = "20000000-0000-4000-8000-000000000002"

func validManagedAccount() ManagedAccount {
	return ManagedAccount{
		ID: testLoginUserID, Username: "alice", Role: "viewer", IsActive: true,
		AuthVersion: 1, MustChangePassword: false,
		CreatedAt: time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC),
	}
}

func TestValidateManagedAccountsRejectsUnsafeAndUnorderedResults(t *testing.T) {
	good := validManagedAccount()
	older := good
	older.ID = managedAccountActorID
	older.CreatedAt = good.CreatedAt.Add(-time.Second)
	if err := ValidateManagedAccounts([]ManagedAccount{good, older}, 50); err != nil {
		t.Fatalf("valid page: %v", err)
	}
	for name, items := range map[string][]ManagedAccount{
		"duplicate":        {good, good},
		"unordered":        {older, good},
		"control username": {{ID: good.ID, Username: "bad\tname", Role: good.Role, IsActive: true, AuthVersion: 1, CreatedAt: good.CreatedAt}},
		"unknown role":     {{ID: good.ID, Username: good.Username, Role: "root", IsActive: true, AuthVersion: 1, CreatedAt: good.CreatedAt}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateManagedAccounts(items, 50); !errors.Is(err, ErrInvalidManagedAccounts) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestValidateManagedDeletedAccountsRejectsLiveAndUnorderedTombstones(t *testing.T) {
	base := validManagedAccount()
	newer := ManagedDeletedAccount{
		ID: base.ID, Username: base.Username, Role: base.Role, AuthVersion: 2,
		CreatedAt: base.CreatedAt, DeletedAt: base.CreatedAt.Add(2 * time.Hour),
	}
	older := newer
	older.ID = managedAccountActorID
	older.DeletedAt = base.CreatedAt.Add(time.Hour)
	if err := ValidateManagedDeletedAccounts([]ManagedDeletedAccount{newer, older}, 50); err != nil {
		t.Fatalf("valid page: %v", err)
	}
	for name, items := range map[string][]ManagedDeletedAccount{
		"duplicate": {newer, newer},
		"unordered": {older, newer},
		"bad time": {{ID: newer.ID, Username: newer.Username, Role: newer.Role, AuthVersion: 2,
			CreatedAt: newer.CreatedAt, DeletedAt: newer.CreatedAt.Add(-time.Second)}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateManagedDeletedAccounts(items, 50); !errors.Is(err, ErrInvalidManagedAccounts) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestListManagedAccountsAuthorizesActorAndBoundsMaterialization(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true FROM users").WithArgs(managedAccountActorID, testLoginOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	item := validManagedAccount()
	mock.ExpectQuery(`ORDER BY u\.created_at DESC,u\.id DESC`).
		WithArgs(testLoginOrgID, MaxLoginUsernameBytes, 50).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "is_active", "auth_version", "must_change_password", "mfa_enabled", "created_at", "fields_ok"}).
			AddRow(item.ID, item.Username, item.Role, item.IsActive, item.AuthVersion, item.MustChangePassword, item.MFAEnabled, item.CreatedAt, true))
	mock.ExpectCommit()
	got, err := pg.ListManagedAccounts(context.Background(), ManagedAccountQuery{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, Limit: 50,
	})
	if err != nil || len(got) != 1 || got[0] != item {
		t.Fatalf("items=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListManagedAccountsRejectsStaleOwnerBeforeDirectoryQuery(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true FROM users").WithArgs(managedAccountActorID, testLoginOrgID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	_, err := pg.ListManagedAccounts(context.Background(), ManagedAccountQuery{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
	})
	if !errors.Is(err, ErrAccountActorUnauthorized) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListDeletedManagedAccountsUsesDeletionIdentityOrder(t *testing.T) {
	mock, pg := newMock(t)
	item := validManagedAccount()
	deletedAt := item.CreatedAt.Add(time.Hour)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true FROM users").WithArgs(managedAccountActorID, testLoginOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery(`ORDER BY u\.deleted_at DESC,u\.id DESC`).
		WithArgs(testLoginOrgID, MaxLoginUsernameBytes, 50).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "auth_version", "created_at", "deleted_at", "fields_ok"}).
			AddRow(item.ID, item.Username, item.Role, int64(2), item.CreatedAt, deletedAt, true))
	mock.ExpectCommit()
	got, err := pg.ListDeletedManagedAccounts(context.Background(), ManagedDeletedAccountQuery{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, Limit: 50,
	})
	if err != nil || len(got) != 1 || got[0].ID != item.ID || !got[0].DeletedAt.Equal(deletedAt) {
		t.Fatalf("items=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateManagedAccountCommitsInsertAndAudit(t *testing.T) {
	mock, pg := newMock(t)
	in := CreateManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, Username: "alice",
		PasswordHash: validUserWriteHash, Role: "analyst",
	}
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	mock.ExpectBegin()
	mock.ExpectQuery("INSERT INTO users").WithArgs(in.OrgID, in.Username, in.PasswordHash, in.Role, in.ActorUserID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created_at"}).
			AddRow(testLoginUserID, in.Username, in.Role, true, int64(1), true, false, created))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.ActorUserID, testLoginUserID, in.Role).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	got, err := pg.CreateManagedAccount(context.Background(), in)
	if err != nil || got.ID != testLoginUserID || got.Role != in.Role {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateManagedAccountConflictRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	in := CreateManagedAccountInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		Username: "alice", PasswordHash: validUserWriteHash, Role: "viewer"}
	mock.ExpectBegin()
	mock.ExpectQuery("INSERT INTO users").WithArgs(in.OrgID, in.Username, in.PasswordHash, in.Role, in.ActorUserID).
		WillReturnError(&pgconn.PgError{Code: "23505"})
	mock.ExpectRollback()
	if _, err := pg.CreateManagedAccount(context.Background(), in); !errors.Is(err, ErrAccountUsernameConflict) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateManagedAccountRejectsActorWhoIsNoLongerOwner(t *testing.T) {
	mock, pg := newMock(t)
	in := CreateManagedAccountInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		Username: "alice", PasswordHash: validUserWriteHash, Role: "viewer"}
	mock.ExpectBegin()
	mock.ExpectQuery("INSERT INTO users").WithArgs(in.OrgID, in.Username, in.PasswordHash, in.Role, in.ActorUserID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	if _, err := pg.CreateManagedAccount(context.Background(), in); !errors.Is(err, ErrAccountActorUnauthorized) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateManagedAccountAuditFailureRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	in := CreateManagedAccountInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		Username: "alice", PasswordHash: validUserWriteHash, Role: "viewer"}
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	mock.ExpectBegin()
	mock.ExpectQuery("INSERT INTO users").WithArgs(in.OrgID, in.Username, in.PasswordHash, in.Role, in.ActorUserID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created_at"}).
			AddRow(testLoginUserID, in.Username, in.Role, true, int64(1), true, false, created))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.ActorUserID, testLoginUserID, in.Role).
		WillReturnError(errors.New("audit unavailable"))
	mock.ExpectRollback()
	if _, err := pg.CreateManagedAccount(context.Background(), in); err == nil {
		t.Fatal("expected audit failure")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateManagedAccountValidatesBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	in := CreateManagedAccountInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		Username: strings.Repeat("u", MaxLoginUsernameBytes+1), PasswordHash: validUserWriteHash, Role: "viewer"}
	if _, err := pg.CreateManagedAccount(context.Background(), in); !errors.Is(err, ErrInvalidManagedAccounts) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateManagedAccountDemotesOwnerWithAnotherOwnerAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.Role = "owner"
	in := UpdateManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion, ChangeRole: true, Role: "admin",
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion, current.MustChangePassword, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectQuery("SELECT count\\(\\*\\) FROM users").WithArgs(in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(2))
	mock.ExpectQuery("UPDATE users SET role").WithArgs(in.OrgID, in.TargetUserID, "admin", true, int64(1)).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created"}).
			AddRow(current.ID, current.Username, "admin", true, int64(2), current.MustChangePassword, current.MFAEnabled, current.CreatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(in.OrgID, in.ActorUserID, current.ID, "owner", "admin", true, true, int64(2)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpdateManagedAccount(context.Background(), in)
	if err != nil || got.Role != "admin" || got.AuthVersion != 2 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateManagedAccountProtectsLastActiveOwner(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.Role = "owner"
	in := UpdateManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: current.ID, TargetUserID: current.ID,
		ExpectedAuthVersion: 1, ChangeActive: true, IsActive: false,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, true, int64(1), current.MustChangePassword, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectQuery("SELECT count\\(\\*\\) FROM users").WithArgs(in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	if _, err := pg.UpdateManagedAccount(context.Background(), in); !errors.Is(err, ErrLastActiveOwner) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateManagedAccountNoOpKeepsVersionAndSkipsAudit(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	in := UpdateManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion, ChangeRole: true, Role: current.Role,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion, current.MustChangePassword, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectCommit()

	got, err := pg.UpdateManagedAccount(context.Background(), in)
	if err != nil || got.AuthVersion != current.AuthVersion || got.Role != current.Role {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestResetManagedAccountPasswordPreservesAuthorizationAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.IsActive = false
	in := ResetManagedAccountPasswordInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion, PasswordHash: validUserWriteHash,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(1), false, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectQuery("UPDATE users SET password_hash").
		WithArgs(in.OrgID, in.TargetUserID, in.PasswordHash, int64(1)).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(2), true, current.MFAEnabled, current.CreatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.ActorUserID, current.ID, int64(2)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	got, err := pg.ResetManagedAccountPassword(context.Background(), in)
	if err != nil || got.IsActive || !got.MustChangePassword || got.Role != current.Role || got.AuthVersion != 2 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestResetManagedAccountPasswordRejectsSelfBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	_, err := pg.ResetManagedAccountPassword(context.Background(), ResetManagedAccountPasswordInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: managedAccountActorID,
		ExpectedAuthVersion: 1, PasswordHash: validUserWriteHash,
	})
	if !errors.Is(err, ErrInvalidManagedAccounts) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteManagedAccountSoftDeletesAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	in := DeleteManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion,
	}
	deletedAt := current.CreatedAt.Add(time.Hour)
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, current.MFAEnabled, current.CreatedAt, nil, true))
	mock.ExpectQuery("UPDATE users SET is_active=FALSE,deleted_at=now").
		WithArgs(in.OrgID, in.TargetUserID, current.AuthVersion).
		WillReturnRows(pgxmock.NewRows([]string{"id", "auth_version", "deleted_at"}).
			AddRow(current.ID, int64(2), deletedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(in.OrgID, in.ActorUserID, current.ID, current.Role, current.IsActive, int64(2)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.DeleteManagedAccount(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != 2 || !got.DeletedAt.Equal(deletedAt) {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteManagedAccountProtectsLastActiveOwner(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.Role = "owner"
	in := DeleteManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, true, int64(1), false, current.MFAEnabled, current.CreatedAt, nil, true))
	mock.ExpectQuery("SELECT count\\(\\*\\) FROM users").WithArgs(in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	if _, err := pg.DeleteManagedAccount(context.Background(), in); !errors.Is(err, ErrLastActiveOwner) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteManagedAccountExactReplayRequiresAuditProof(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.IsActive = false
	current.AuthVersion = 2
	deletedAt := current.CreatedAt.Add(time.Hour)
	in := DeleteManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: 1,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*id=.*FOR UPDATE").
		WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(2), false, current.MFAEnabled, current.CreatedAt, deletedAt, true))
	mock.ExpectQuery(`FROM api_audit_activity.*auth_version=\$3::bigint.*fields_ok`).
		WithArgs(in.OrgID, current.ID, int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectCommit()

	got, err := pg.DeleteManagedAccount(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != 2 || !got.DeletedAt.Equal(deletedAt) {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteManagedAccountRejectsSelfBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	_, err := pg.DeleteManagedAccount(context.Background(), DeleteManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: managedAccountActorID,
		ExpectedAuthVersion: 1,
	})
	if !errors.Is(err, ErrInvalidManagedAccounts) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreManagedAccountKeepsInactiveAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.IsActive = false
	current.AuthVersion = 2
	deletedAt := current.CreatedAt.Add(time.Hour)
	in := RestoreManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: current.AuthVersion, PasswordHash: validUserWriteHash,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(2), false, current.MFAEnabled, current.CreatedAt, deletedAt, true))
	mock.ExpectQuery("UPDATE users").WithArgs(in.OrgID, in.TargetUserID, in.PasswordHash, int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(3), true, current.MFAEnabled, current.CreatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(in.OrgID, in.ActorUserID, current.ID, current.Role, int64(3)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.RestoreManagedAccount(context.Background(), in)
	if err != nil || got.ID != current.ID || got.IsActive || !got.MustChangePassword || got.AuthVersion != 3 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreManagedAccountResponseLossRequiresAuditProof(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.IsActive = false
	current.MustChangePassword = true
	current.AuthVersion = 3
	in := RestoreManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: 2, PasswordHash: validUserWriteHash,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(3), true, current.MFAEnabled, current.CreatedAt, nil, true))
	mock.ExpectQuery(`FROM api_audit_activity.*auth_version=\$3::bigint.*fields_ok`).
		WithArgs(in.OrgID, current.ID, int64(3)).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectCommit()

	got, err := pg.RestoreManagedAccount(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != 3 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreManagedAccountRejectsReusedUsername(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.IsActive = false
	current.AuthVersion = 2
	in := RestoreManagedAccountInput{
		OrgID: testLoginOrgID, ActorUserID: managedAccountActorID, TargetUserID: current.ID,
		ExpectedAuthVersion: 2, PasswordHash: validUserWriteHash,
	}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change_password", "mfa_enabled", "created", "deleted", "ok"}).
			AddRow(current.ID, current.Username, current.Role, false, int64(2), false,
				current.MFAEnabled, current.CreatedAt, current.CreatedAt.Add(time.Hour), true))
	mock.ExpectQuery("UPDATE users").WithArgs(in.OrgID, in.TargetUserID, in.PasswordHash, int64(2)).
		WillReturnError(&pgconn.PgError{Code: "23505"})
	mock.ExpectRollback()

	if _, err := pg.RestoreManagedAccount(context.Background(), in); !errors.Is(err, ErrAccountUsernameConflict) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeManagedAccountSessionsPreservesAuthorizationFactsAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	in := RevokeManagedAccountSessionsInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		TargetUserID: current.ID, ExpectedAuthVersion: current.AuthVersion}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectQuery(`UPDATE users SET session_generation=session_generation\+1`).
		WithArgs(in.OrgID, in.TargetUserID, in.ExpectedAuthVersion).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion+1,
				current.MustChangePassword, current.MFAEnabled, current.CreatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.ActorUserID, current.ID, current.AuthVersion+1).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	got, err := pg.RevokeManagedAccountSessions(context.Background(), in)
	if err != nil || got.AuthVersion != current.AuthVersion+1 || got.Role != current.Role ||
		got.IsActive != current.IsActive || got.MustChangePassword != current.MustChangePassword {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeManagedAccountSessionsResponseLossRequiresActorAuditProof(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.AuthVersion = 2
	in := RevokeManagedAccountSessionsInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		TargetUserID: current.ID, ExpectedAuthVersion: 1}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, current.MFAEnabled, current.CreatedAt, true))
	mock.ExpectQuery(`FROM api_audit_activity.*auth_version=\$4::bigint.*fields_ok`).
		WithArgs(in.OrgID, in.ActorUserID, current.ID, int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectCommit()

	got, err := pg.RevokeManagedAccountSessions(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != 2 || got.Role != current.Role ||
		got.IsActive != current.IsActive || got.MustChangePassword != current.MustChangePassword {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestResetManagedAccountMFAClearsOnlySecondFactorAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.MFAEnabled = true
	in := ResetManagedAccountMFAInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		TargetUserID: current.ID, ExpectedAuthVersion: current.AuthVersion}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, true, current.CreatedAt, true))
	mock.ExpectQuery("SET mfa_enabled=FALSE").WithArgs(in.OrgID, in.TargetUserID, in.ExpectedAuthVersion).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion+1,
				current.MustChangePassword, false, current.CreatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.ActorUserID, current.ID, current.AuthVersion+1).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.ResetManagedAccountMFA(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != current.AuthVersion+1 || got.MFAEnabled ||
		got.Role != current.Role || got.IsActive != current.IsActive || got.MustChangePassword != current.MustChangePassword {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestResetManagedAccountMFARejectsDisabledTarget(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	in := ResetManagedAccountMFAInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		TargetUserID: current.ID, ExpectedAuthVersion: current.AuthVersion}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, false, current.CreatedAt, true))
	mock.ExpectRollback()

	if _, err := pg.ResetManagedAccountMFA(context.Background(), in); !errors.Is(err, ErrAccountMFAConflict) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestResetManagedAccountMFAResponseLossRequiresActorAuditProof(t *testing.T) {
	mock, pg := newMock(t)
	current := validManagedAccount()
	current.AuthVersion = 2
	in := ResetManagedAccountMFAInput{OrgID: testLoginOrgID, ActorUserID: managedAccountActorID,
		TargetUserID: current.ID, ExpectedAuthVersion: 1}
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectQuery("FROM users WHERE org_id=.*FOR UPDATE").WithArgs(in.OrgID, in.TargetUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "username", "role", "active", "auth_version", "must_change", "mfa_enabled", "created", "ok"}).
			AddRow(current.ID, current.Username, current.Role, current.IsActive, current.AuthVersion,
				current.MustChangePassword, false, current.CreatedAt, true))
	mock.ExpectQuery(`FROM api_audit_activity.*auth_version=\$4::bigint.*fields_ok`).
		WithArgs(in.OrgID, in.ActorUserID, current.ID, int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectCommit()

	got, err := pg.ResetManagedAccountMFA(context.Background(), in)
	if err != nil || got.ID != current.ID || got.AuthVersion != 2 || got.MFAEnabled {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
