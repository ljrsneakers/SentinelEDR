package storage

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ AccountSessionStore = (*Postgres)(nil)
var _ AccountRefreshSessionStore = (*Postgres)(nil)

// CreateLoginSession 以一次取得用户行锁后的PostgreSQL权威时刻，原子提交有界
// access会话与成功登录事实。API只在提交后签名，未提交凭据不能进入HTTP成功响应。
func (p *Postgres) CreateLoginSession(ctx context.Context, in LoginSessionInput) (LoginSessionResult, error) {
	if ValidateLoginSessionInput(in) != nil {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var result LoginSessionResult
	session, history := &result.Session, &result.History
	session.ID, session.OrgID, session.UserID = in.SessionID, in.OrgID, in.UserID
	session.SessionKind, session.AuthMethod, session.DisplayName = in.SessionKind, in.Method, ""
	history.OrgID, history.UserID = in.OrgID, in.UserID
	err = tx.QueryRow(ctx, `UPDATE users SET
       access_session_generation=access_session_generation+1,
	       login_history_generation=login_history_generation+1
     WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3
       AND access_session_generation<$4 AND login_history_generation<$4
       AND is_active AND deleted_at IS NULL
	     RETURNING access_session_generation,login_history_generation`,
		in.OrgID, in.UserID, in.ExpectedAuthVersion, MaxLoginGeneration).
		Scan(&session.Generation, &history.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginSessionResult{}, ErrAccountSessionConflict
	}
	if err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: advance: %w", err)
	}
	// 上面的generation UPDATE已经持有用户行锁。只能在下一条语句冻结时刻，
	// 避免先前等待行锁的时间被错误计入凭据有效期。
	var authority time.Time
	if err := tx.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&authority); err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: time: %w", err)
	}
	if authority.IsZero() || authority.Unix() < 0 {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	authority = authority.UTC().Truncate(time.Second)
	if _, err := authority.MarshalJSON(); err != nil {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	session.CreatedAt, history.OccurredAt = authority, authority
	session.ExpiresAt = authority.Add(in.AccessTTL)
	if !session.ExpiresAt.After(authority) {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	if _, err := session.ExpiresAt.MarshalJSON(); err != nil {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	if in.Refresh != nil {
		result.RefreshExpiresAt = authority.Add(in.Refresh.FamilyTTL)
		if !result.RefreshExpiresAt.After(session.ExpiresAt) {
			return LoginSessionResult{}, ErrInvalidAccountSession
		}
		if _, err := result.RefreshExpiresAt.MarshalJSON(); err != nil {
			return LoginSessionResult{}, ErrInvalidAccountSession
		}
		var activeIdentityMatches bool
		if err := tx.QueryRow(ctx, `SELECT public.sentineledr_refresh_active_key_identity_matches($1::bytea)`,
			in.Refresh.KeyIdentity).Scan(&activeIdentityMatches); err != nil {
			return LoginSessionResult{}, fmt.Errorf("storage: create login session: refresh identity: %w", err)
		}
		if !activeIdentityMatches {
			return LoginSessionResult{}, ErrInvalidAccountSession
		}
	}
	var storedLoginAt time.Time
	err = tx.QueryRow(ctx, `UPDATE users SET last_login_at=$4
	     WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3
	       AND access_session_generation=$5 AND login_history_generation=$6
	     RETURNING last_login_at`, in.OrgID, in.UserID, in.ExpectedAuthVersion, authority,
		session.Generation, history.Generation).Scan(&storedLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginSessionResult{}, ErrAccountSessionConflict
	}
	if err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: timestamp: %w", err)
	}
	if !storedLoginAt.Equal(authority) {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	history.Method, history.SessionKind = in.Method, in.SessionKind
	if !ValidAccountSession(*session) || !ValidLoginHistoryEntry(*history) {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}

	var stored AccountSession
	var refreshGeneration any
	var refreshCurrentHash, refreshCSRFHash, refreshKeyIdentity []byte
	var refreshExpiresAt *time.Time
	if in.Refresh != nil {
		refreshGeneration = in.Refresh.Generation
		refreshCurrentHash = in.Refresh.CurrentHash
		refreshCSRFHash = in.Refresh.CSRFHash
		refreshKeyIdentity = in.Refresh.KeyIdentity
		refreshExpiresAt = &result.RefreshExpiresAt
	}
	var refreshOK bool
	err = tx.QueryRow(ctx, `INSERT INTO user_sessions
	       (user_id,org_id,slot,id,generation,auth_version,session_kind,auth_method,created_at,expires_at,revoked_at,
	        refresh_generation,refresh_current_hash,refresh_previous_hash,refresh_previous_valid_until,
	        refresh_expires_at,refresh_csrf_hash,refresh_key_identity,display_name)
	     VALUES ($1::uuid,$2::uuid,($4::bigint % $9)::smallint,$3::uuid,$4,$5,$6,$15,$7,$8,NULL,
	       $10::bigint,$11::bytea,NULL,NULL,$12::timestamptz,$13::bytea,$14::bytea,'')
     ON CONFLICT (user_id,slot) DO UPDATE SET org_id=EXCLUDED.org_id,id=EXCLUDED.id,
       generation=EXCLUDED.generation,auth_version=EXCLUDED.auth_version,
	       session_kind=EXCLUDED.session_kind,auth_method=EXCLUDED.auth_method,created_at=EXCLUDED.created_at,
       expires_at=EXCLUDED.expires_at,revoked_at=NULL,display_name='',
       refresh_generation=EXCLUDED.refresh_generation,refresh_current_hash=EXCLUDED.refresh_current_hash,
	       refresh_previous_hash=NULL,refresh_previous_valid_until=NULL,
	       refresh_expires_at=EXCLUDED.refresh_expires_at,refresh_csrf_hash=EXCLUDED.refresh_csrf_hash,
	       refresh_key_identity=EXCLUDED.refresh_key_identity
	     RETURNING id::text,org_id::text,user_id::text,generation,session_kind,auth_method,display_name,
       created_at,expires_at,revoked_at,
       refresh_generation IS NOT DISTINCT FROM $10::bigint
       AND refresh_current_hash IS NOT DISTINCT FROM $11::bytea
	       AND refresh_expires_at IS NOT DISTINCT FROM $12::timestamptz
	       AND refresh_csrf_hash IS NOT DISTINCT FROM $13::bytea
	       AND refresh_key_identity IS NOT DISTINCT FROM $14::bytea`,
		in.UserID, in.OrgID, in.SessionID, session.Generation, in.ExpectedAuthVersion,
		in.SessionKind, session.CreatedAt, session.ExpiresAt, AccountSessionCapacity,
		refreshGeneration, refreshCurrentHash, refreshExpiresAt, refreshCSRFHash, refreshKeyIdentity, in.Method).
		Scan(&stored.ID, &stored.OrgID, &stored.UserID, &stored.Generation, &stored.SessionKind,
			&stored.AuthMethod, &stored.DisplayName, &stored.CreatedAt, &stored.ExpiresAt, &stored.RevokedAt, &refreshOK)
	if err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: store: %w", err)
	}
	if stored.ID != session.ID || stored.OrgID != session.OrgID || stored.UserID != session.UserID ||
		stored.Generation != session.Generation || stored.SessionKind != session.SessionKind ||
		stored.AuthMethod != session.AuthMethod || stored.DisplayName != session.DisplayName ||
		!stored.CreatedAt.Equal(session.CreatedAt) || !stored.ExpiresAt.Equal(session.ExpiresAt) ||
		stored.RevokedAt != nil || !ValidAccountSession(stored) || !refreshOK {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}

	var storedHistory LoginHistoryEntry
	err = tx.QueryRow(ctx, `INSERT INTO user_login_history
       (user_id,org_id,slot,generation,method,session_kind,occurred_at)
     VALUES ($1::uuid,$2::uuid,($3::bigint % $6)::smallint,$3,$4,$5,$7)
     ON CONFLICT (user_id,slot) DO UPDATE SET org_id=EXCLUDED.org_id,generation=EXCLUDED.generation,
       method=EXCLUDED.method,session_kind=EXCLUDED.session_kind,occurred_at=EXCLUDED.occurred_at
     RETURNING org_id::text,user_id::text,generation,method,session_kind,occurred_at`,
		in.UserID, in.OrgID, history.Generation, history.Method, history.SessionKind,
		LoginHistoryCapacity, history.OccurredAt).
		Scan(&storedHistory.OrgID, &storedHistory.UserID, &storedHistory.Generation,
			&storedHistory.Method, &storedHistory.SessionKind, &storedHistory.OccurredAt)
	if err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: history: %w", err)
	}
	if storedHistory.OrgID != history.OrgID || storedHistory.UserID != history.UserID ||
		storedHistory.Generation != history.Generation || storedHistory.Method != history.Method ||
		storedHistory.SessionKind != history.SessionKind ||
		!storedHistory.OccurredAt.Equal(history.OccurredAt) || !ValidLoginHistoryEntry(storedHistory) {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	if err := tx.Commit(ctx); err != nil {
		return LoginSessionResult{}, fmt.Errorf("storage: create login session: commit: %w", err)
	}
	result.Session, result.History = stored, storedHistory
	if !ValidLoginSessionResult(result) {
		return LoginSessionResult{}, ErrInvalidAccountSession
	}
	return result, nil
}

// ListOwnSessions 只列出仍可能承载授权的本人会话。除未撤销、access/refresh 未过期外，
// 槽位 auth_version 还必须等于用户当前 auth_version——这与 VerifySession 及 refresh
// 轮换的版本条件一致；改密、撤销全部会话或 MFA 变更后旧槽位已永久失效，不再展示。
// 槽位版本只在新登录覆盖时写入，失效槽不会复活；当前会话已通过同条件鉴权，恒在列。
func (p *Postgres) ListOwnSessions(ctx context.Context, orgID, userID string, limit int) ([]AccountSession, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || limit < 1 || limit > MaxAccountSessionLimit {
		return nil, ErrInvalidAccountSession
	}
	rows, err := p.pool.Query(ctx, `SELECT id::text,org_id::text,user_id::text,generation,
	       CASE WHEN session_kind IN ('full','password_change') THEN session_kind ELSE '' END,
	       CASE WHEN auth_method IN ('unknown','password','password_totp','password_recovery') THEN auth_method ELSE '' END,
	       CASE WHEN octet_length(display_name)<=$4 THEN display_name ELSE '' END,
	       created_at,COALESCE(refresh_expires_at,expires_at),revoked_at,
	       session_kind IN ('full','password_change')
	         AND auth_method IN ('unknown','password','password_totp','password_recovery')
	         AND octet_length(display_name)<=$4 AS fields_ok
     FROM user_sessions WHERE org_id=$1::uuid AND user_id=$2::uuid
       AND revoked_at IS NULL AND COALESCE(refresh_expires_at,expires_at)>now()
       AND EXISTS (SELECT 1 FROM users u WHERE u.id=user_sessions.user_id
         AND u.org_id=user_sessions.org_id AND u.auth_version=user_sessions.auth_version)
     ORDER BY generation DESC LIMIT $3`, orgID, userID, limit, MaxAccountSessionDisplayNameBytes)
	if err != nil {
		return nil, fmt.Errorf("storage: list own sessions: query: %w", err)
	}
	defer rows.Close()
	values := make([]AccountSession, 0, limit)
	for rows.Next() {
		var value AccountSession
		var fieldsOK bool
		if err := rows.Scan(&value.ID, &value.OrgID, &value.UserID, &value.Generation,
			&value.SessionKind, &value.AuthMethod, &value.DisplayName, &value.CreatedAt, &value.ExpiresAt,
			&value.RevokedAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list own sessions: scan: %w", err)
		}
		if !fieldsOK || len(values) >= limit {
			return nil, ErrInvalidAccountSession
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list own sessions: rows: %w", err)
	}
	if ValidateAccountSessions(values, orgID, userID, limit) != nil {
		return nil, ErrInvalidAccountSession
	}
	return values, nil
}

func (p *Postgres) SetOwnSessionDisplayName(ctx context.Context, orgID, userID, sessionID,
	displayName string) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || !ValidLoginUUID(sessionID) ||
		!ValidAccountSessionDisplayName(displayName) {
		return ErrInvalidAccountSession
	}
	var id string
	err := p.pool.QueryRow(ctx, `UPDATE user_sessions SET display_name=$4
     WHERE org_id=$1::uuid AND user_id=$2::uuid AND id=$3::uuid
       AND session_kind='full' AND revoked_at IS NULL
       AND COALESCE(refresh_expires_at,expires_at)>now()
     RETURNING id::text`, orgID, userID, sessionID, displayName).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("storage: set own session display name: %w", err)
	}
	if id != sessionID {
		return ErrInvalidAccountSession
	}
	return nil
}

func (p *Postgres) RotateRefreshSession(ctx context.Context, in RefreshRotationInput,
	replayGrace time.Duration) (RefreshRotationResult, error) {
	if ValidateRefreshRotationInput(in, replayGrace) != nil {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var configuredIdentity bool
	if err := tx.QueryRow(ctx, `SELECT public.sentineledr_refresh_key_identity_is_configured($1::bytea)`,
		in.KeyIdentity).Scan(&configuredIdentity); err != nil {
		return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: key identity: %w", err)
	}
	if !configuredIdentity {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}

	var result RefreshRotationResult
	var currentGeneration, sessionAuthVersion int64
	var currentHash, previousHash, csrfHash, familyKeyIdentity []byte
	var previousUntil, refreshExpiresAt, revokedAt *time.Time
	var active bool
	var deletedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT us.org_id::text,us.user_id::text,u.role::text,u.auth_version,
	       u.must_change_password,u.is_active,u.deleted_at,us.session_kind,us.auth_version,us.refresh_generation,
       us.refresh_current_hash,us.refresh_previous_hash,us.refresh_previous_valid_until,
	       us.refresh_expires_at,us.refresh_csrf_hash,us.refresh_key_identity,us.revoked_at
     FROM user_sessions us JOIN users u ON u.id=us.user_id AND u.org_id=us.org_id
     WHERE us.id=$1::uuid FOR UPDATE OF us`, in.SessionID).
		Scan(&result.OrgID, &result.UserID, &result.Role, &result.AuthVersion,
			&result.MustChangePassword, &active, &deletedAt, &result.SessionKind, &sessionAuthVersion,
			&currentGeneration,
			&currentHash, &previousHash, &previousUntil, &refreshExpiresAt, &csrfHash, &familyKeyIdentity, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if err != nil {
		return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: load: %w", err)
	}
	// Freeze the authority time only after the session row lock is held. A
	// separate statement prevents time spent waiting for the row lock from
	// being counted as a still-valid family or predecessor replay window.
	if err := tx.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&result.IssuedAt); err != nil {
		return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: time: %w", err)
	}
	if result.IssuedAt.IsZero() || result.IssuedAt.Unix() < 0 {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if _, err := result.IssuedAt.MarshalJSON(); err != nil {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if !active || deletedAt != nil || revokedAt != nil || result.MustChangePassword ||
		result.SessionKind != LoginSessionFull || sessionAuthVersion != result.AuthVersion ||
		currentGeneration < 1 || currentGeneration >= MaxLoginGeneration || len(currentHash) != 32 ||
		len(csrfHash) != 32 || refreshExpiresAt == nil || !refreshExpiresAt.After(result.IssuedAt) ||
		subtle.ConstantTimeCompare(csrfHash, in.CSRFHash) != 1 {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if familyKeyIdentity != nil && subtle.ConstantTimeCompare(familyKeyIdentity, in.KeyIdentity) != 1 {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	result.RefreshExpiresAt = *refreshExpiresAt
	result.AccessExpiresAt = result.IssuedAt.Add(in.AccessTTL)
	if result.AccessExpiresAt.After(result.RefreshExpiresAt) {
		result.AccessExpiresAt = result.RefreshExpiresAt
	}
	if !result.AccessExpiresAt.After(result.IssuedAt) {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}

	if in.PresentedGeneration == currentGeneration &&
		subtle.ConstantTimeCompare(currentHash, in.PresentedHash) == 1 {
		result.Generation = currentGeneration + 1
		result.Disposition = RefreshDispositionRotated
		previousValidUntil := result.IssuedAt.Add(replayGrace)
		if previousValidUntil.After(result.RefreshExpiresAt) {
			previousValidUntil = result.RefreshExpiresAt
		}
		command, execErr := tx.Exec(ctx, `UPDATE user_sessions SET
         refresh_previous_hash=refresh_current_hash,refresh_previous_valid_until=$2,
		 refresh_current_hash=$3,refresh_generation=$4,expires_at=$5,
		 refresh_key_identity=COALESCE(refresh_key_identity,$7::bytea)
	       WHERE id=$1::uuid AND revoked_at IS NULL AND refresh_generation=$6
	         AND (refresh_key_identity IS NULL OR refresh_key_identity=$7::bytea)`,
			in.SessionID, previousValidUntil, in.SuccessorHash, result.Generation,
			result.AccessExpiresAt, currentGeneration, in.KeyIdentity)
		if execErr != nil {
			return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: advance: %w", execErr)
		}
		if command.RowsAffected() != 1 {
			return RefreshRotationResult{}, ErrInvalidRefreshSession
		}
	} else if in.PresentedGeneration == currentGeneration-1 &&
		subtle.ConstantTimeCompare(previousHash, in.PresentedHash) == 1 &&
		previousUntil != nil && !result.IssuedAt.After(*previousUntil) {
		result.Generation = currentGeneration
		result.Disposition = RefreshDispositionReplayed
		command, execErr := tx.Exec(ctx, `UPDATE user_sessions SET expires_at=$2,
	         refresh_key_identity=COALESCE(refresh_key_identity,$4::bytea)
	       WHERE id=$1::uuid AND revoked_at IS NULL AND refresh_generation=$3
	         AND (refresh_key_identity IS NULL OR refresh_key_identity=$4::bytea)`,
			in.SessionID, result.AccessExpiresAt, currentGeneration, in.KeyIdentity)
		if execErr != nil {
			return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: replay: %w", execErr)
		}
		if command.RowsAffected() != 1 {
			return RefreshRotationResult{}, ErrInvalidRefreshSession
		}
	} else if in.PresentedGeneration < currentGeneration && len(previousHash) == 32 {
		command, execErr := tx.Exec(ctx, `UPDATE user_sessions SET revoked_at=COALESCE(revoked_at,$2)
	     WHERE id=$1::uuid AND revoked_at IS NULL`, in.SessionID, result.IssuedAt)
		if execErr != nil {
			return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: revoke reuse: %w", execErr)
		}
		if command.RowsAffected() != 1 {
			return RefreshRotationResult{}, ErrInvalidRefreshSession
		}
		if err := tx.Commit(ctx); err != nil {
			return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: reuse commit: %w", err)
		}
		return RefreshRotationResult{}, ErrRefreshSessionReuse
	} else {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if !ValidRefreshRotationResult(result) {
		return RefreshRotationResult{}, ErrInvalidRefreshSession
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshRotationResult{}, fmt.Errorf("storage: rotate refresh session: commit: %w", err)
	}
	return result, nil
}

func (p *Postgres) RevokeRefreshSession(ctx context.Context, sessionID string, csrfHash []byte) error {
	if !ValidLoginUUID(sessionID) || len(csrfHash) != 32 {
		return ErrInvalidRefreshSession
	}
	var id string
	err := p.pool.QueryRow(ctx, `UPDATE user_sessions SET revoked_at=COALESCE(revoked_at,now())
      WHERE id=$1::uuid AND refresh_csrf_hash=$2 AND refresh_generation IS NOT NULL
      RETURNING id::text`, sessionID, csrfHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("storage: revoke refresh session: %w", err)
	}
	if id != sessionID {
		return ErrInvalidRefreshSession
	}
	return nil
}

func (p *Postgres) RevokeOwnSession(ctx context.Context, orgID, userID, sessionID string) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || !ValidLoginUUID(sessionID) {
		return ErrInvalidAccountSession
	}
	var id string
	err := p.pool.QueryRow(ctx, `UPDATE user_sessions SET revoked_at=COALESCE(revoked_at,now())
      WHERE org_id=$1::uuid AND user_id=$2::uuid AND id=$3::uuid RETURNING id::text`,
		orgID, userID, sessionID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("storage: revoke own session: %w", err)
	}
	if id != sessionID {
		return ErrInvalidAccountSession
	}
	return nil
}

// RevokeOtherOwnSessions atomically proves the caller's current full session
// and revokes every other bounded ledger slot. It deliberately does not
// advance auth_version or any account generation: the current session remains
// usable while every other access/refresh authority is cut off.
func (p *Postgres) RevokeOtherOwnSessions(ctx context.Context, orgID, userID, currentSessionID string) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || !ValidLoginUUID(currentSessionID) {
		return ErrInvalidAccountSession
	}
	var currentOK bool
	var revokedCount int64
	err := p.pool.QueryRow(ctx, `WITH current_session AS (
		SELECT 1 FROM user_sessions us JOIN users u
		  ON u.id=us.user_id AND u.org_id=us.org_id
		WHERE us.org_id=$1::uuid AND us.user_id=$2::uuid AND us.id=$3::uuid
		  AND us.session_kind='full' AND us.revoked_at IS NULL AND us.expires_at>now()
		  AND u.auth_version=us.auth_version AND u.is_active AND u.deleted_at IS NULL
     ), revoked AS (
       UPDATE user_sessions us SET revoked_at=COALESCE(us.revoked_at,now())
       WHERE EXISTS (SELECT 1 FROM current_session)
         AND us.org_id=$1::uuid AND us.user_id=$2::uuid AND us.id<>$3::uuid
         AND us.revoked_at IS NULL
       RETURNING 1
     )
     SELECT EXISTS (SELECT 1 FROM current_session),count(*) FROM revoked`,
		orgID, userID, currentSessionID).Scan(&currentOK, &revokedCount)
	if err != nil {
		return fmt.Errorf("storage: revoke other own sessions: %w", err)
	}
	if !currentOK {
		return ErrNotFound
	}
	if revokedCount < 0 || revokedCount >= AccountSessionCapacity {
		return ErrInvalidAccountSession
	}
	return nil
}
