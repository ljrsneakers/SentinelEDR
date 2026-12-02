package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sentineledr/center/internal/auth"
)

// CurrentMFAVerificationTime 返回本次实时TOTP验证唯一获授权的数据库时刻。
// API副本不得用各自进程时钟计算共享的重放counter，否则时钟较快的副本会
// 先消费未来counter并让正常副本拒绝当前验证码。
func (p *Postgres) CurrentMFAVerificationTime(ctx context.Context) (time.Time, error) {
	var value time.Time
	if err := p.pool.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&value); err != nil {
		return time.Time{}, fmt.Errorf("storage: read MFA verification time: %w", err)
	}
	if value.IsZero() || value.Unix() < 0 {
		return time.Time{}, ErrInvalidMFAState
	}
	if _, err := value.MarshalJSON(); err != nil {
		return time.Time{}, ErrInvalidMFAState
	}
	return value.UTC(), nil
}

func validMFAEnrollmentInput(in MFAEnrollmentInput) bool {
	return ValidLoginUUID(in.OrgID) && ValidLoginUUID(in.UserID) && auth.ValidPasswordHash(in.ExpectedPasswordHash) &&
		in.ExpectedAuthVersion >= 1 && in.ExpectedAuthVersion < 9007199254740991 &&
		len(in.Ciphertext) == 36 && len(in.Nonce) == 12 && len(in.SecretKeyIdentity) == 32
}

func validMFAProofInput(in MFAProofInput) bool {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.UserID) || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion > 9007199254740991 {
		return false
	}
	if in.UseRecovery {
		return in.TOTPCounter == -1 && len(in.RecoveryHash) == 32
	}
	return in.TOTPCounter >= 0 && len(in.RecoveryHash) == 0
}

func validMFARecoveryHashes(values [][]byte) bool {
	if len(values) != auth.MFARecoveryCodeCount {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if len(value) != 32 {
			return false
		}
		key := string(value)
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func (p *Postgres) BeginMFAEnrollment(ctx context.Context, in MFAEnrollmentInput) error {
	if !validMFAEnrollmentInput(in) {
		return ErrInvalidMFAState
	}
	tag, err := p.pool.Exec(ctx, `UPDATE users
		  SET mfa_secret_ciphertext=$5,mfa_secret_nonce=$6,mfa_secret_key_identity=$7,mfa_enabled=FALSE,
		      mfa_enabled_at=NULL,mfa_pending_expires_at=statement_timestamp()+interval '10 minutes',
		      mfa_last_totp_counter=-1,mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
        WHERE org_id=$1::uuid AND id=$2::uuid AND password_hash=$3 AND auth_version=$4
		  AND is_active AND deleted_at IS NULL AND NOT mfa_enabled
		  AND public.sentineledr_mfa_active_key_identity_matches($7::bytea)`,
		in.OrgID, in.UserID, in.ExpectedPasswordHash, in.ExpectedAuthVersion, in.Ciphertext, in.Nonce,
		in.SecretKeyIdentity)
	if err != nil {
		return fmt.Errorf("storage: begin MFA enrollment: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrMFAConflict
	}
	return nil
}

func (p *Postgres) CancelMFAEnrollment(ctx context.Context, in MFACancelInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.UserID) || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion > MaxLoginGeneration {
		return ErrInvalidMFAState
	}
	tag, err := p.pool.Exec(ctx, `UPDATE users
		  SET mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,mfa_secret_key_identity=NULL,
		      mfa_pending_expires_at=NULL
        WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3
          AND is_active AND deleted_at IS NULL AND NOT mfa_enabled`,
		in.OrgID, in.UserID, in.ExpectedAuthVersion)
	if err != nil {
		return fmt.Errorf("storage: cancel MFA enrollment: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrMFAConflict
	}
	return nil
}

func (p *Postgres) ConfirmMFAEnrollment(ctx context.Context, in MFAConfirmationInput) (int64, error) {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.UserID) || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion >= 9007199254740991 || len(in.Ciphertext) != 36 || len(in.Nonce) != 12 ||
		len(in.SecretKeyIdentity) != 32 || len(in.RecoveryKeyIdentity) != 32 ||
		in.TOTPCounter < 0 || !validMFARecoveryHashes(in.RecoveryHashes) {
		return 0, ErrInvalidMFAState
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: confirm MFA enrollment: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var nextVersion int64
	err = tx.QueryRow(ctx, `UPDATE users
		  SET mfa_enabled=TRUE,mfa_enabled_at=now(),mfa_pending_expires_at=NULL,
		      mfa_last_totp_counter=$7,mfa_recovery_hashes=$8,mfa_recovery_key_identity=$9
		WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND NOT mfa_enabled
		  AND mfa_secret_ciphertext=$4 AND mfa_secret_nonce=$5 AND mfa_secret_key_identity=$6
		  AND mfa_pending_expires_at > statement_timestamp()
		  AND public.sentineledr_mfa_active_key_identity_matches($9::bytea)
		  AND is_active AND deleted_at IS NULL
	RETURNING auth_version`, in.OrgID, in.UserID, in.ExpectedAuthVersion, in.Ciphertext, in.Nonce,
		in.SecretKeyIdentity, in.TOTPCounter, in.RecoveryHashes, in.RecoveryKeyIdentity).Scan(&nextVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrMFAConflict
	}
	if err != nil {
		return 0, fmt.Errorf("storage: confirm MFA enrollment: update: %w", err)
	}
	if nextVersion != in.ExpectedAuthVersion+1 {
		return 0, ErrInvalidMFAState
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
         (org_id,user_id,action,target_type,target_id,detail)
       VALUES ($1::uuid,$2::uuid,'user.mfa_enabled','user',$2,
         jsonb_build_object('auth_version',$3::bigint,'method','totp'))`,
		in.OrgID, in.UserID, nextVersion); err != nil {
		return 0, fmt.Errorf("storage: confirm MFA enrollment: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("storage: confirm MFA enrollment: commit: %w", err)
	}
	return nextVersion, nil
}

func (p *Postgres) UseMFAProof(ctx context.Context, in MFAProofInput) error {
	if !validMFAProofInput(in) {
		return ErrInvalidMFAState
	}
	var affected int64
	var err error
	if in.UseRecovery {
		tag, execErr := p.pool.Exec(ctx, `UPDATE users
		      SET mfa_recovery_hashes=array_remove(mfa_recovery_hashes,$4::bytea),
		          mfa_recovery_key_identity=CASE
		            WHEN cardinality(array_remove(mfa_recovery_hashes,$4::bytea))=0 THEN NULL
		            ELSE mfa_recovery_key_identity END
            WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND mfa_enabled
              AND $4::bytea=ANY(mfa_recovery_hashes) AND is_active AND deleted_at IS NULL`,
			in.OrgID, in.UserID, in.ExpectedAuthVersion, in.RecoveryHash)
		err = execErr
		affected = tag.RowsAffected()
	} else {
		tag, execErr := p.pool.Exec(ctx, `UPDATE users SET mfa_last_totp_counter=$4
            WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND mfa_enabled
              AND mfa_last_totp_counter < $4 AND is_active AND deleted_at IS NULL`,
			in.OrgID, in.UserID, in.ExpectedAuthVersion, in.TOTPCounter)
		err = execErr
		affected = tag.RowsAffected()
	}
	if err != nil {
		return fmt.Errorf("storage: use MFA proof: %w", err)
	}
	if affected != 1 {
		return ErrMFAInvalidProof
	}
	return nil
}

func (p *Postgres) DisableMFA(ctx context.Context, in MFADisableInput) (int64, error) {
	if !validMFAProofInput(in.MFAProofInput) || !auth.ValidPasswordHash(in.ExpectedPasswordHash) ||
		in.ExpectedAuthVersion >= 9007199254740991 {
		return 0, ErrInvalidMFAState
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: disable MFA: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var nextVersion int64
	base := `UPDATE users
		  SET mfa_enabled=FALSE,mfa_enabled_at=NULL,mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
		      mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL,mfa_last_totp_counter=-1,
		      mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
        WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND password_hash=$4
          AND mfa_enabled AND is_active AND deleted_at IS NULL `
	if in.UseRecovery {
		err = tx.QueryRow(ctx, base+`AND $5::bytea=ANY(mfa_recovery_hashes) RETURNING auth_version`,
			in.OrgID, in.UserID, in.ExpectedAuthVersion, in.ExpectedPasswordHash, in.RecoveryHash).Scan(&nextVersion)
	} else {
		err = tx.QueryRow(ctx, base+`AND mfa_last_totp_counter < $5 RETURNING auth_version`,
			in.OrgID, in.UserID, in.ExpectedAuthVersion, in.ExpectedPasswordHash, in.TOTPCounter).Scan(&nextVersion)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrMFAConflict
	}
	if err != nil {
		return 0, fmt.Errorf("storage: disable MFA: update: %w", err)
	}
	if nextVersion != in.ExpectedAuthVersion+1 {
		return 0, ErrInvalidMFAState
	}
	method := "totp"
	if in.UseRecovery {
		method = "recovery"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
         (org_id,user_id,action,target_type,target_id,detail)
       VALUES ($1::uuid,$2::uuid,'user.mfa_disabled','user',$2,
		 jsonb_build_object('auth_version',$3::bigint,'method',$4::text))`,
		in.OrgID, in.UserID, nextVersion, method); err != nil {
		return 0, fmt.Errorf("storage: disable MFA: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("storage: disable MFA: commit: %w", err)
	}
	return nextVersion, nil
}

// RegenerateMFARecoveryCodes 在同一行锁更新中消费实时TOTP counter、
// 整组替换恢复码摘要并推进会话代次。禁止以恢复码证明换取新的
// 八枚凭据，也禁止先消费counter再以第二个语句替换摘要。
func (p *Postgres) RegenerateMFARecoveryCodes(ctx context.Context, in MFARecoveryRegenerationInput) (int64, error) {
	if !validMFAProofInput(in.MFAProofInput) || in.UseRecovery ||
		!auth.ValidPasswordHash(in.ExpectedPasswordHash) ||
		in.ExpectedAuthVersion >= MaxLoginGeneration || !validMFARecoveryHashes(in.RecoveryHashes) ||
		len(in.RecoveryKeyIdentity) != 32 {
		return 0, ErrInvalidMFAState
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: regenerate MFA recovery codes: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var nextVersion int64
	err = tx.QueryRow(ctx, `UPDATE users
		  SET mfa_last_totp_counter=$5,mfa_recovery_hashes=$6,mfa_recovery_key_identity=$7,
		      session_generation=session_generation+1
        WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND password_hash=$4
          AND mfa_enabled AND mfa_last_totp_counter < $5
		  AND session_generation < 9007199254740990
		  AND public.sentineledr_mfa_active_key_identity_matches($7::bytea)
          AND is_active AND deleted_at IS NULL
    RETURNING auth_version`, in.OrgID, in.UserID, in.ExpectedAuthVersion, in.ExpectedPasswordHash,
		in.TOTPCounter, in.RecoveryHashes, in.RecoveryKeyIdentity).Scan(&nextVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrMFAConflict
	}
	if err != nil {
		return 0, fmt.Errorf("storage: regenerate MFA recovery codes: update: %w", err)
	}
	if nextVersion != in.ExpectedAuthVersion+1 {
		return 0, ErrInvalidMFAState
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
         (org_id,user_id,action,target_type,target_id,detail)
       VALUES ($1::uuid,$2::uuid,'user.mfa_recovery_codes_regenerated','user',$2,
         jsonb_build_object('auth_version',$3::bigint,'method','totp'))`,
		in.OrgID, in.UserID, nextVersion); err != nil {
		return 0, fmt.Errorf("storage: regenerate MFA recovery codes: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("storage: regenerate MFA recovery codes: commit: %w", err)
	}
	return nextVersion, nil
}
