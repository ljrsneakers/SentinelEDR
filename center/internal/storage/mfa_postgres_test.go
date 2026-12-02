package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

func testMFAHashes() [][]byte {
	values := make([][]byte, 8)
	for i := range values {
		values[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	return values
}

func testMFAKeyIdentity() []byte {
	return bytes.Repeat([]byte{0x51}, 32)
}

func TestCurrentMFAVerificationTimeUsesPostgresStatementTime(t *testing.T) {
	mock, pg := newMock(t)
	want := time.Date(2026, time.August, 21, 12, 34, 56, 789, time.FixedZone("db", 8*60*60))
	mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(want))
	got, err := pg.CurrentMFAVerificationTime(context.Background())
	if err != nil || !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("time=%v location=%v error=%v", got, got.Location(), err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCurrentMFAVerificationTimeRejectsFailureAndInvalidSuccess(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value time.Time
		err   error
	}{
		{name: "query error", err: errors.New("clock-secret-sentinel")},
		{name: "zero", value: time.Time{}},
		{name: "before unix epoch", value: time.Unix(-1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			expectation := mock.ExpectQuery(`SELECT statement_timestamp\(\)`)
			if tc.err != nil {
				expectation.WillReturnError(tc.err)
			} else {
				expectation.WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(tc.value))
			}
			got, err := pg.CurrentMFAVerificationTime(context.Background())
			if !got.IsZero() || err == nil {
				t.Fatalf("time=%v error=%v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBeginMFAEnrollmentValidatesBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	in := MFAEnrollmentInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
		ExpectedPasswordHash: validUserWriteHash, ExpectedAuthVersion: 1,
		Ciphertext: bytes.Repeat([]byte{1}, 35), Nonce: bytes.Repeat([]byte{2}, 12),
		SecretKeyIdentity: testMFAKeyIdentity()}
	if err := pg.BeginMFAEnrollment(context.Background(), in); !errors.Is(err, ErrInvalidMFAState) {
		t.Fatalf("error=%v, want ErrInvalidMFAState", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}

	in.Ciphertext = bytes.Repeat([]byte{1}, 36)
	mock.ExpectExec(`UPDATE users.*mfa_secret_ciphertext=\$5.*mfa_pending_expires_at=statement_timestamp\(\)\+interval '10 minutes'`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedPasswordHash, in.ExpectedAuthVersion, in.Ciphertext, in.Nonce,
			in.SecretKeyIdentity).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := pg.BeginMFAEnrollment(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelMFAEnrollmentIsIdempotentButNeverDisablesMFA(t *testing.T) {
	mock, pg := newMock(t)
	in := MFACancelInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 4}
	mock.ExpectExec(`UPDATE users.*mfa_secret_ciphertext=NULL.*mfa_pending_expires_at=NULL.*NOT mfa_enabled`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := pg.CancelMFAEnrollment(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL UPDATE对已经为NULL的两列仍返回一个命中行，因此响应丢失后
	// 重试会稳定收敛到204，不需要伪造“曾经取消”状态。
	mock.ExpectExec(`UPDATE users.*mfa_secret_ciphertext=NULL.*mfa_pending_expires_at=NULL.*NOT mfa_enabled`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := pg.CancelMFAEnrollment(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	// 已启用MFA、账户变更或停用时谓词不命中；取消绝不得退化为禁用MFA。
	mock.ExpectExec(`UPDATE users.*mfa_secret_ciphertext=NULL.*mfa_pending_expires_at=NULL.*NOT mfa_enabled`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	if err := pg.CancelMFAEnrollment(context.Background(), in); !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("error=%v, want ErrMFAConflict", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelMFAEnrollmentValidatesBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	err := pg.CancelMFAEnrollment(context.Background(), MFACancelInput{
		OrgID: "bad", UserID: testLoginUserID, ExpectedAuthVersion: 1,
	})
	if !errors.Is(err, ErrInvalidMFAState) {
		t.Fatalf("error=%v, want ErrInvalidMFAState", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmMFAEnrollmentAdvancesVersionAndAudits(t *testing.T) {
	mock, pg := newMock(t)
	in := MFAConfirmationInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 4,
		TOTPCounter: 123, Ciphertext: bytes.Repeat([]byte{1}, 36), Nonce: bytes.Repeat([]byte{2}, 12),
		SecretKeyIdentity: testMFAKeyIdentity(), RecoveryHashes: testMFAHashes(),
		RecoveryKeyIdentity: testMFAKeyIdentity()}
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users.*mfa_enabled=TRUE.*mfa_pending_expires_at=NULL.*mfa_pending_expires_at > statement_timestamp\(\)`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, in.Ciphertext, in.Nonce, in.SecretKeyIdentity,
			in.TOTPCounter, in.RecoveryHashes, in.RecoveryKeyIdentity).
		WillReturnRows(pgxmock.NewRows([]string{"auth_version"}).AddRow(int64(5)))
	mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.UserID, int64(5)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	got, err := pg.ConfirmMFAEnrollment(context.Background(), in)
	if err != nil || got != 5 {
		t.Fatalf("version=%d error=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmMFAEnrollmentRejectsExpiredPendingState(t *testing.T) {
	mock, pg := newMock(t)
	in := MFAConfirmationInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 4,
		TOTPCounter: 123, Ciphertext: bytes.Repeat([]byte{1}, 36), Nonce: bytes.Repeat([]byte{2}, 12),
		SecretKeyIdentity: testMFAKeyIdentity(), RecoveryHashes: testMFAHashes(),
		RecoveryKeyIdentity: testMFAKeyIdentity()}
	mock.ExpectBegin()
	mock.ExpectQuery(`mfa_pending_expires_at > statement_timestamp\(\)`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, in.Ciphertext, in.Nonce, in.SecretKeyIdentity,
			in.TOTPCounter, in.RecoveryHashes, in.RecoveryKeyIdentity).
		WillReturnRows(pgxmock.NewRows([]string{"auth_version"}))
	mock.ExpectRollback()
	got, err := pg.ConfirmMFAEnrollment(context.Background(), in)
	if got != 0 || !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("version=%d error=%v, want ErrMFAConflict", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUseMFAProofAtomicallyConsumesCounterOrRecoveryHash(t *testing.T) {
	for _, tt := range []struct {
		name  string
		proof MFAProofInput
		query string
		args  []any
	}{
		{name: "totp", proof: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 2, TOTPCounter: 99}, query: `mfa_last_totp_counter < \$4`,
			args: []any{testLoginOrgID, testLoginUserID, int64(2), int64(99)}},
		{name: "recovery", proof: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 2, TOTPCounter: -1, RecoveryHash: bytes.Repeat([]byte{7}, 32), UseRecovery: true},
			query: `array_remove\(mfa_recovery_hashes,\$4::bytea\)`,
			args:  []any{testLoginOrgID, testLoginUserID, int64(2), bytes.Repeat([]byte{7}, 32)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectExec(tt.query).WithArgs(tt.args...).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			if err := pg.UseMFAProof(context.Background(), tt.proof); err != nil {
				t.Fatal(err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUseMFAProofRejectsReplay(t *testing.T) {
	mock, pg := newMock(t)
	in := MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 2, TOTPCounter: 99}
	mock.ExpectExec(`mfa_last_totp_counter < \$4`).WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, in.TOTPCounter).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	if err := pg.UseMFAProof(context.Background(), in); !errors.Is(err, ErrMFAInvalidProof) {
		t.Fatalf("error=%v, want ErrMFAInvalidProof", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestDisableMFAConsumesProofAndAuditsMethod(t *testing.T) {
	for _, tt := range []struct {
		name     string
		proof    MFAProofInput
		query    string
		proofArg any
		method   string
	}{
		{name: "totp", proof: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 9, TOTPCounter: 321}, query: `mfa_last_totp_counter < \$5`,
			proofArg: int64(321), method: "totp"},
		{name: "recovery", proof: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 9, TOTPCounter: -1, RecoveryHash: bytes.Repeat([]byte{8}, 32), UseRecovery: true},
			query: `\$5::bytea=ANY\(mfa_recovery_hashes\)`, proofArg: bytes.Repeat([]byte{8}, 32), method: "recovery"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock, pg := newMock(t)
			in := MFADisableInput{MFAProofInput: tt.proof, ExpectedPasswordHash: validUserWriteHash}
			mock.ExpectBegin()
			mock.ExpectQuery(tt.query).
				WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, in.ExpectedPasswordHash, tt.proofArg).
				WillReturnRows(pgxmock.NewRows([]string{"auth_version"}).AddRow(int64(10)))
			mock.ExpectExec("INSERT INTO audit_logs").WithArgs(in.OrgID, in.UserID, int64(10), tt.method).
				WillReturnResult(pgxmock.NewResult("INSERT", 1))
			mock.ExpectCommit()
			got, err := pg.DisableMFA(context.Background(), in)
			if err != nil || got != 10 {
				t.Fatalf("version=%d error=%v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRegenerateMFARecoveryCodesAtomicallyReplacesSetAndRevokesSessions(t *testing.T) {
	mock, pg := newMock(t)
	in := MFARecoveryRegenerationInput{
		MFAProofInput: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 4, TOTPCounter: 123},
		ExpectedPasswordHash: validUserWriteHash,
		RecoveryHashes:       testMFAHashes(),
		RecoveryKeyIdentity:  testMFAKeyIdentity(),
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users.*mfa_last_totp_counter=\$5.*mfa_recovery_hashes=\$6.*session_generation=session_generation\+1`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, in.ExpectedPasswordHash,
			in.TOTPCounter, in.RecoveryHashes, in.RecoveryKeyIdentity).
		WillReturnRows(pgxmock.NewRows([]string{"auth_version"}).AddRow(int64(5)))
	mock.ExpectExec(`INSERT INTO audit_logs.*user\.mfa_recovery_codes_regenerated`).
		WithArgs(in.OrgID, in.UserID, int64(5)).WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()
	got, err := pg.RegenerateMFARecoveryCodes(context.Background(), in)
	if err != nil || got != 5 {
		t.Fatalf("version=%d error=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRegenerateMFARecoveryCodesRejectsRecoveryProofBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	in := MFARecoveryRegenerationInput{
		MFAProofInput: MFAProofInput{OrgID: testLoginOrgID, UserID: testLoginUserID,
			ExpectedAuthVersion: 4, TOTPCounter: -1, UseRecovery: true,
			RecoveryHash: bytes.Repeat([]byte{7}, 32)},
		ExpectedPasswordHash: validUserWriteHash,
		RecoveryHashes:       testMFAHashes(),
		RecoveryKeyIdentity:  testMFAKeyIdentity(),
	}
	if got, err := pg.RegenerateMFARecoveryCodes(context.Background(), in); got != 0 ||
		!errors.Is(err, ErrInvalidMFAState) {
		t.Fatalf("version=%d error=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
