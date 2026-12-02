package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
	"github.com/sentineledr/center/internal/auth"
)

func TestUserByUsernameBoundsPasswordHashProjection(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`CASE WHEN octet_length\(username\) BETWEEN 1 AND \$3 THEN username ELSE '' END`).
		WithArgs(testLoginOrgID, "alice", MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "org_id", "username", "password_hash", "role", "is_active", "auth_version", "must_change_password",
			"mfa_enabled", "mfa_ciphertext", "mfa_nonce", "mfa_secret_key_identity", "mfa_recovery_count", "mfa_recovery_key_identity", "fields_ok",
		}).AddRow(testLoginUserID, testLoginOrgID, "alice", "$argon2id$bounded", "viewer", true, int64(1), false,
			false, nil, nil, nil, 0, nil, true))

	got, err := pg.UserByUsername(context.Background(), testLoginOrgID, "alice")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if got.PasswordHash != "$argon2id$bounded" || got.ID != testLoginUserID || got.OrgID != testLoginOrgID {
		t.Fatalf("user projection = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUserByUsernameOverlongHashBecomesUnavailableCredential(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`CASE WHEN octet_length\(password_hash\) <= 512 THEN password_hash ELSE '' END`).
		WithArgs(testLoginOrgID, "alice", MaxLoginUsernameBytes).
		// PostgreSQL CASE returns the empty branch; pgx never receives the oversized TEXT.
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "org_id", "username", "password_hash", "role", "is_active", "auth_version", "must_change_password",
			"mfa_enabled", "mfa_ciphertext", "mfa_nonce", "mfa_secret_key_identity", "mfa_recovery_count", "mfa_recovery_key_identity", "fields_ok",
		}).AddRow(testLoginUserID, testLoginOrgID, "alice", "", "viewer", true, int64(1), false,
			false, nil, nil, nil, 0, nil, true))

	got, err := pg.UserByUsername(context.Background(), testLoginOrgID, "alice")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if got.PasswordHash != "" {
		t.Fatalf("PasswordHash = %q, want unavailable empty credential", got.PasswordHash)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUserByUsernameRejectsInvalidSuccessfulProjection(t *testing.T) {
	tests := []struct {
		name     string
		id       string
		orgID    string
		username string
		role     string
		fieldsOK bool
	}{
		{name: "bounded case rejected", id: testLoginUserID, orgID: testLoginOrgID, username: "", role: "viewer", fieldsOK: false},
		{name: "cross org", id: testLoginUserID, orgID: "33333333-3333-4333-8333-333333333333", username: "alice", role: "viewer", fieldsOK: true},
		{name: "bad id", id: "user-1", orgID: testLoginOrgID, username: "alice", role: "viewer", fieldsOK: true},
		{name: "bad role", id: testLoginUserID, orgID: testLoginOrgID, username: "alice", role: "root", fieldsOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`octet_length\(username\) BETWEEN 1 AND \$3 AND`).
				WithArgs(testLoginOrgID, "alice", MaxLoginUsernameBytes).
				WillReturnRows(pgxmock.NewRows([]string{
					"id", "org_id", "username", "password_hash", "role", "is_active", "auth_version", "must_change_password",
					"mfa_enabled", "mfa_ciphertext", "mfa_nonce", "mfa_secret_key_identity", "mfa_recovery_count", "mfa_recovery_key_identity", "fields_ok",
				}).AddRow(tt.id, tt.orgID, tt.username, "$argon2id$bounded", tt.role, true, int64(1), false,
					false, nil, nil, nil, 0, nil, tt.fieldsOK))

			if _, err := pg.UserByUsername(context.Background(), testLoginOrgID, "alice"); !errors.Is(err, ErrInvalidLoginAccount) {
				t.Fatalf("error=%v, want ErrInvalidLoginAccount", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("expectations: %v", err)
			}
		})
	}
}

func TestUserByIDProjectsOnlyRecoveryCodeCardinality(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`cardinality\(mfa_recovery_hashes\)`).
		WithArgs(testLoginOrgID, testLoginUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "org_id", "username", "password_hash", "role", "is_active", "auth_version", "must_change_password",
			"mfa_enabled", "mfa_ciphertext", "mfa_nonce", "mfa_secret_key_identity", "mfa_recovery_count", "mfa_recovery_key_identity", "fields_ok",
		}).AddRow(testLoginUserID, testLoginOrgID, "alice", "$argon2id$bounded", "viewer", true, int64(1), false,
			true, make([]byte, 36), make([]byte, 12), make([]byte, 32), 3, make([]byte, 32), true))

	got, err := pg.UserByID(context.Background(), testLoginOrgID, testLoginUserID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if got.MFARecoveryCodesRemaining != 3 {
		t.Fatalf("MFARecoveryCodesRemaining=%d, want 3", got.MFARecoveryCodesRemaining)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestUserByIDHidesExpiredPendingMFASecret(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`mfa_pending_expires_at > statement_timestamp\(\)`).
		WithArgs(testLoginOrgID, testLoginUserID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "org_id", "username", "password_hash", "role", "is_active", "auth_version", "must_change_password",
			"mfa_enabled", "mfa_ciphertext", "mfa_nonce", "mfa_secret_key_identity", "mfa_recovery_count", "mfa_recovery_key_identity", "fields_ok",
		}).AddRow(testLoginUserID, testLoginOrgID, "alice", "$argon2id$bounded", "viewer", true, int64(1), false,
			false, nil, nil, nil, 0, nil, true))

	got, err := pg.UserByID(context.Background(), testLoginOrgID, testLoginUserID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if got.MFAEnabled || got.MFASecretCiphertext != nil || got.MFASecretNonce != nil {
		t.Fatalf("expired pending secret escaped projection: %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySessionRequiresExactCurrentAuthorization(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC().Truncate(time.Second)
	identity := auth.SessionIdentity{UserID: testLoginUserID, OrgID: testLoginOrgID, Role: "viewer", AuthVersion: 3,
		SessionID: "33333333-3333-4333-8333-333333333333", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Hour)}
	mock.ExpectQuery(`WITH clock AS \(SELECT statement_timestamp\(\) AS authority\).*\$8::timestamptz<=clock.authority.*\$9::timestamptz>clock.authority.*s.expires_at>clock.authority`).
		WithArgs(identity.UserID, identity.OrgID, identity.Role, identity.AuthVersion, false, identity.SessionID,
			LoginSessionFull, identity.NotBefore, identity.ExpiresAt).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	if err := pg.VerifySession(context.Background(), identity); err != nil {
		t.Fatalf("VerifySession: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySessionRejectsStaleOrInactiveAuthorization(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC().Truncate(time.Second)
	identity := auth.SessionIdentity{UserID: testLoginUserID, OrgID: testLoginOrgID, Role: "owner", AuthVersion: 4,
		SessionID: "33333333-3333-4333-8333-333333333333", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Hour)}
	mock.ExpectQuery(`WITH clock AS \(SELECT statement_timestamp\(\) AS authority\)`).
		WithArgs(identity.UserID, identity.OrgID, identity.Role, identity.AuthVersion, false, identity.SessionID,
			LoginSessionFull, identity.NotBefore, identity.ExpiresAt).
		WillReturnError(pgx.ErrNoRows)
	if err := pg.VerifySession(context.Background(), identity); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("error=%v, want ErrSessionInvalid", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySessionRejectsMalformedTemporalIdentityWithoutDatabase(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC().Truncate(time.Second)
	for _, identity := range []auth.SessionIdentity{
		{UserID: testLoginUserID, OrgID: testLoginOrgID, Role: "viewer", AuthVersion: 1,
			SessionID: "33333333-3333-4333-8333-333333333333"},
		{UserID: testLoginUserID, OrgID: testLoginOrgID, Role: "viewer", AuthVersion: 1,
			SessionID: "33333333-3333-4333-8333-333333333333", IssuedAt: now, NotBefore: now, ExpiresAt: now},
		{UserID: testLoginUserID, OrgID: testLoginOrgID, Role: "viewer", AuthVersion: 1,
			SessionID: "33333333-3333-4333-8333-333333333333", IssuedAt: now.In(time.FixedZone("local", 3600)),
			NotBefore: now.In(time.FixedZone("local", 3600)), ExpiresAt: now.Add(time.Hour).In(time.FixedZone("local", 3600))},
	} {
		if err := pg.VerifySession(context.Background(), identity); !errors.Is(err, auth.ErrSessionInvalid) {
			t.Fatalf("error=%v, want ErrSessionInvalid", err)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestChangeOwnPasswordClearsTemporaryFlagInSameUpdate(t *testing.T) {
	mock, pg := newMock(t)
	oldHash := validUserWriteHash
	newHash := strings.Replace(validUserWriteHash, "t=1", "t=2", 1)
	mock.ExpectExec(`UPDATE users SET password_hash=\$3,must_change_password=FALSE`).
		WithArgs(testLoginOrgID, testLoginUserID, newHash, oldHash).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := pg.ChangeOwnPassword(context.Background(), testLoginOrgID, testLoginUserID, oldHash, newHash); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeOwnSessionsAdvancesVersionAndAuditsAtomically(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users.*session_generation=session_generation\+1`).
		WithArgs(testLoginOrgID, testLoginUserID, validUserWriteHash, int64(3)).
		WillReturnRows(pgxmock.NewRows([]string{"auth_version"}).AddRow(int64(4)))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(testLoginOrgID, testLoginUserID, int64(4)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	version, err := pg.RevokeOwnSessions(context.Background(), testLoginOrgID, testLoginUserID,
		validUserWriteHash, 3)
	if err != nil || version != 4 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
