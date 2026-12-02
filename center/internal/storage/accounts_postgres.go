package storage

// accounts.go 契约的 pgx 实现。方法挂在既有的 *Postgres 上,复用 p.pool。

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/sentineledr/center/internal/auth"
)

// 编译期断言:*Postgres 满足账户读契约。
var (
	_ AccountReader            = (*Postgres)(nil)
	_ AccountSecurityStore     = (*Postgres)(nil)
	_ AccountMFAStore          = (*Postgres)(nil)
	_ AccountLoginHistoryStore = (*Postgres)(nil)
)

// UserByUsername 按 org+用户名(用 lower() 做大小写不敏感匹配,与 ux_users_org_username
// 唯一索引的表达式一致,以命中索引)查未软删用户。pgx.ErrNoRows 映射为 ErrNotFound,
// 使调用方能对"无此用户"和真正的数据库错误分别处理。
func (p *Postgres) UserByUsername(ctx context.Context, orgID, username string) (UserRow, error) {
	var u UserRow
	var fieldsOK bool
	err := p.pool.QueryRow(ctx,
		// username 与 password_hash 均先在 PostgreSQL 侧折叠，避免 pgx 物化无界
		// TEXT。password_hash 超限继续按 M4.124a 变为空凭据并统一 401；fields_ok
		// 单独证明 username 未被空常量替代。
		`SELECT id::text, org_id::text, `+
			`CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END, `+
			`CASE WHEN octet_length(password_hash) <= 512 THEN password_hash ELSE '' END, `+
			`role::text, is_active, auth_version, must_change_password, mfa_enabled, `+
			`CASE WHEN mfa_secret_ciphertext IS NULL OR (octet_length(mfa_secret_ciphertext)=36 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_ciphertext ELSE NULL END, `+
			`CASE WHEN mfa_secret_nonce IS NULL OR (octet_length(mfa_secret_nonce)=12 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_nonce ELSE NULL END, `+
			`CASE WHEN mfa_secret_key_identity IS NULL OR (octet_length(mfa_secret_key_identity)=32 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_key_identity ELSE NULL END, `+
			`cardinality(mfa_recovery_hashes), `+
			`CASE WHEN mfa_recovery_key_identity IS NULL OR octet_length(mfa_recovery_key_identity)=32 `+
			`THEN mfa_recovery_key_identity ELSE NULL END, `+
			`(octet_length(username) BETWEEN 1 AND $3 AND `+
			`cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8 AND `+
			`(mfa_enabled OR cardinality(mfa_recovery_hashes)=0) AND `+
			`(mfa_secret_ciphertext IS NULL)=(mfa_secret_nonce IS NULL) AND `+
			`(mfa_secret_ciphertext IS NULL)=(mfa_secret_key_identity IS NULL) AND `+
			`(mfa_secret_ciphertext IS NULL OR (octet_length(mfa_secret_ciphertext)=36 AND `+
			`octet_length(mfa_secret_nonce)=12 AND octet_length(mfa_secret_key_identity)=32)) AND `+
			`(cardinality(mfa_recovery_hashes)=0)=(mfa_recovery_key_identity IS NULL) AND `+
			`((mfa_enabled AND mfa_secret_ciphertext IS NOT NULL AND mfa_enabled_at IS NOT NULL AND `+
			`mfa_pending_expires_at IS NULL) OR (NOT mfa_enabled AND mfa_enabled_at IS NULL AND `+
			`cardinality(mfa_recovery_hashes)=0 AND mfa_last_totp_counter=-1 AND `+
			`((mfa_secret_ciphertext IS NULL AND mfa_pending_expires_at IS NULL) OR `+
			`(mfa_secret_ciphertext IS NOT NULL AND mfa_pending_expires_at IS NOT NULL AND `+
			`isfinite(mfa_pending_expires_at)))))) AS fields_ok `+
			`FROM users WHERE org_id=$1 AND lower(username)=lower($2) AND deleted_at IS NULL`,
		orgID, username, MaxLoginUsernameBytes,
	).Scan(&u.ID, &u.OrgID, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive, &u.AuthVersion,
		&u.MustChangePassword, &u.MFAEnabled, &u.MFASecretCiphertext, &u.MFASecretNonce,
		&u.MFASecretKeyIdentity, &u.MFARecoveryCodesRemaining, &u.MFARecoveryKeyIdentity, &fieldsOK)
	switch {
	case err == nil && fieldsOK && ValidateLoginAccount(u, orgID) == nil:
		return u, nil
	case err == nil:
		return UserRow{}, ErrInvalidLoginAccount
	case errors.Is(err, pgx.ErrNoRows):
		return UserRow{}, ErrNotFound
	default:
		return UserRow{}, fmt.Errorf("storage: user by username: %w", err)
	}
}

// UserByID 为已认证账户自助改密读取当前凭据事实。动态 TEXT 在 PostgreSQL 侧先折叠，
// 避免 owner/direct SQL 写入的异常成功值在进入 Go 后才被发现。
func (p *Postgres) UserByID(ctx context.Context, orgID, userID string) (UserRow, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) {
		return UserRow{}, ErrInvalidLoginAccount
	}
	var u UserRow
	var fieldsOK bool
	err := p.pool.QueryRow(ctx,
		`SELECT id::text, org_id::text, `+
			`CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END, `+
			`CASE WHEN octet_length(password_hash) <= 512 THEN password_hash ELSE '' END, `+
			`role::text, is_active, auth_version, must_change_password, mfa_enabled, `+
			`CASE WHEN mfa_secret_ciphertext IS NULL OR (octet_length(mfa_secret_ciphertext)=36 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_ciphertext ELSE NULL END, `+
			`CASE WHEN mfa_secret_nonce IS NULL OR (octet_length(mfa_secret_nonce)=12 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_nonce ELSE NULL END, `+
			`CASE WHEN mfa_secret_key_identity IS NULL OR (octet_length(mfa_secret_key_identity)=32 AND `+
			`(mfa_enabled OR mfa_pending_expires_at > statement_timestamp())) `+
			`THEN mfa_secret_key_identity ELSE NULL END, `+
			`cardinality(mfa_recovery_hashes), `+
			`CASE WHEN mfa_recovery_key_identity IS NULL OR octet_length(mfa_recovery_key_identity)=32 `+
			`THEN mfa_recovery_key_identity ELSE NULL END, `+
			`(octet_length(username) BETWEEN 1 AND $3 AND `+
			`cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8 AND `+
			`(mfa_enabled OR cardinality(mfa_recovery_hashes)=0) AND `+
			`(mfa_secret_ciphertext IS NULL)=(mfa_secret_nonce IS NULL) AND `+
			`(mfa_secret_ciphertext IS NULL)=(mfa_secret_key_identity IS NULL) AND `+
			`(mfa_secret_ciphertext IS NULL OR (octet_length(mfa_secret_ciphertext)=36 AND `+
			`octet_length(mfa_secret_nonce)=12 AND octet_length(mfa_secret_key_identity)=32)) AND `+
			`(cardinality(mfa_recovery_hashes)=0)=(mfa_recovery_key_identity IS NULL) AND `+
			`((mfa_enabled AND mfa_secret_ciphertext IS NOT NULL AND mfa_enabled_at IS NOT NULL AND `+
			`mfa_pending_expires_at IS NULL) OR (NOT mfa_enabled AND mfa_enabled_at IS NULL AND `+
			`cardinality(mfa_recovery_hashes)=0 AND mfa_last_totp_counter=-1 AND `+
			`((mfa_secret_ciphertext IS NULL AND mfa_pending_expires_at IS NULL) OR `+
			`(mfa_secret_ciphertext IS NOT NULL AND mfa_pending_expires_at IS NOT NULL AND `+
			`isfinite(mfa_pending_expires_at)))))) AS fields_ok `+
			`FROM users WHERE org_id=$1::uuid AND id=$2::uuid AND deleted_at IS NULL`,
		orgID, userID, MaxLoginUsernameBytes,
	).Scan(&u.ID, &u.OrgID, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive, &u.AuthVersion,
		&u.MustChangePassword, &u.MFAEnabled, &u.MFASecretCiphertext, &u.MFASecretNonce,
		&u.MFASecretKeyIdentity, &u.MFARecoveryCodesRemaining, &u.MFARecoveryKeyIdentity, &fieldsOK)
	switch {
	case err == nil && fieldsOK && ValidateLoginAccount(u, orgID) == nil:
		return u, nil
	case err == nil:
		return UserRow{}, ErrInvalidLoginAccount
	case errors.Is(err, pgx.ErrNoRows):
		return UserRow{}, ErrNotFound
	default:
		return UserRow{}, fmt.Errorf("storage: user by id: %w", err)
	}
}

// VerifySession uses one PostgreSQL statement and one statement_timestamp() to
// prove both the signed JWT window and the current account/session facts. No
// account value or authority time is returned to the middleware.
func (p *Postgres) VerifySession(ctx context.Context, identity auth.SessionIdentity) error {
	if !ValidLoginUUID(identity.UserID) || !ValidLoginUUID(identity.OrgID) ||
		!ValidLoginUUID(identity.SessionID) ||
		auth.RoleRank(identity.Role) == 0 || identity.AuthVersion < 1 ||
		identity.AuthVersion > 9007199254740991 || !auth.ValidSessionIdentityTimes(identity) {
		return auth.ErrSessionInvalid
	}
	var ok bool
	sessionKind := LoginSessionFull
	if identity.MustChangePassword {
		sessionKind = LoginSessionPasswordChange
	}
	err := p.pool.QueryRow(ctx,
		`WITH clock AS (SELECT statement_timestamp() AS authority) `+
			`SELECT true FROM clock,users u JOIN user_sessions s ON s.user_id=u.id AND s.org_id=u.org_id `+
			`WHERE u.id=$1::uuid AND u.org_id=$2::uuid AND u.role=$3::user_role_t `+
			`AND u.auth_version=$4 AND u.must_change_password=$5 AND u.is_active AND u.deleted_at IS NULL `+
			`AND s.id=$6::uuid AND s.auth_version=$4 AND s.session_kind=$7 `+
			`AND s.revoked_at IS NULL AND $8::timestamptz<=clock.authority `+
			`AND $9::timestamptz>clock.authority AND s.expires_at>clock.authority`,
		identity.UserID, identity.OrgID, identity.Role, identity.AuthVersion, identity.MustChangePassword,
		identity.SessionID, sessionKind, identity.NotBefore, identity.ExpiresAt,
	).Scan(&ok)
	switch {
	case err == nil && ok:
		return nil
	case err == nil, errors.Is(err, pgx.ErrNoRows):
		return auth.ErrSessionInvalid
	default:
		return fmt.Errorf("storage: verify session: %w", err)
	}
}

// ChangeOwnPassword 只允许修改调用者自己的 password_hash；旧摘要条件把验证与更新间的
// 竞态收敛为显式冲突。角色、启停状态及其它账户字段均不可由此接口改变。
func (p *Postgres) ChangeOwnPassword(ctx context.Context, orgID, userID, expectedHash, newHash string) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) ||
		!auth.ValidPasswordHash(expectedHash) || !auth.ValidPasswordHash(newHash) || expectedHash == newHash {
		return ErrInvalidLoginAccount
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE users SET password_hash=$3,must_change_password=FALSE `+
			`WHERE org_id=$1::uuid AND id=$2::uuid AND password_hash=$4 `+
			`AND is_active AND deleted_at IS NULL`,
		orgID, userID, newHash, expectedHash,
	)
	if err != nil {
		return fmt.Errorf("storage: change own password: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrAccountPasswordConflict
	}
	return nil
}

// RevokeOwnSessions invalidates every JWT generation issued before this
// transaction. The caller has already verified the plaintext password; the
// expected hash and authorization version close the verification/update race.
func (p *Postgres) RevokeOwnSessions(ctx context.Context, orgID, userID, expectedHash string, expectedAuthVersion int64) (int64, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || !auth.ValidPasswordHash(expectedHash) ||
		expectedAuthVersion < 1 || expectedAuthVersion >= 9007199254740991 {
		return 0, ErrInvalidLoginAccount
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: revoke own sessions: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var nextVersion int64
	err = tx.QueryRow(ctx, `UPDATE users
	      SET session_generation=session_generation+1
	    WHERE org_id=$1::uuid AND id=$2::uuid AND password_hash=$3
	      AND auth_version=$4 AND is_active AND deleted_at IS NULL
	RETURNING auth_version`, orgID, userID, expectedHash, expectedAuthVersion).Scan(&nextVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrAccountPasswordConflict
	}
	if err != nil {
		return 0, fmt.Errorf("storage: revoke own sessions: update: %w", err)
	}
	if nextVersion != expectedAuthVersion+1 {
		return 0, ErrInvalidLoginAccount
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.sessions_revoked','user',$2,
	       jsonb_build_object('auth_version',$3::bigint,'scope','all'))`,
		orgID, userID, nextVersion); err != nil {
		return 0, fmt.Errorf("storage: revoke own sessions: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("storage: revoke own sessions: commit: %w", err)
	}
	return nextVersion, nil
}
