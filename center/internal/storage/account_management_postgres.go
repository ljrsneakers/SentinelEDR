package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/sentineledr/center/internal/auth"
)

var _ AccountManagementStore = (*Postgres)(nil)

func (p *Postgres) ListManagedAccounts(ctx context.Context, q ManagedAccountQuery) ([]ManagedAccount, error) {
	if err := ValidateManagedAccountQuery(q); err != nil {
		return nil, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("storage: list managed accounts: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users
	      WHERE id=$1::uuid AND org_id=$2::uuid
	        AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		q.ActorUserID, q.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAccountActorUnauthorized
	} else if err != nil {
		return nil, fmt.Errorf("storage: list managed accounts: authorize actor: %w", err)
	}
	if !actorOK {
		return nil, ErrAccountActorUnauthorized
	}
	limit := ClampManagedAccountLimit(q.Limit)
	args := []any{q.OrgID, MaxLoginUsernameBytes}
	query := `SELECT u.id::text,
	       CASE WHEN octet_length(u.username) BETWEEN 1 AND $2 THEN u.username ELSE '' END,
	       u.role::text,u.is_active,u.auth_version,u.must_change_password,u.mfa_enabled,u.created_at,
	       octet_length(u.username) BETWEEN 1 AND $2 AS fields_ok
	  FROM users u
	 WHERE u.org_id=$1::uuid AND u.deleted_at IS NULL`
	if !q.Before.IsZero() {
		args = append(args, q.Before, q.BeforeID)
		query += fmt.Sprintf(" AND (u.created_at,u.id) < ($%d,$%d::uuid)", len(args)-1, len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY u.created_at DESC,u.id DESC LIMIT $%d", len(args))

	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list managed accounts: query: %w", err)
	}
	defer rows.Close()
	items := make([]ManagedAccount, 0, limit)
	for rows.Next() {
		var item ManagedAccount
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Username, &item.Role, &item.IsActive, &item.AuthVersion,
			&item.MustChangePassword, &item.MFAEnabled, &item.CreatedAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list managed accounts: scan: %w", err)
		}
		if !fieldsOK || len(items) >= limit {
			return nil, ErrInvalidManagedAccounts
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list managed accounts: rows: %w", err)
	}
	if ValidateManagedAccounts(items, limit) != nil {
		return nil, ErrInvalidManagedAccounts
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("storage: list managed accounts: commit: %w", err)
	}
	return items, nil
}

func (p *Postgres) ListDeletedManagedAccounts(ctx context.Context, q ManagedDeletedAccountQuery) ([]ManagedDeletedAccount, error) {
	if err := ValidateManagedDeletedAccountQuery(q); err != nil {
		return nil, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("storage: list deleted managed accounts: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users
	      WHERE id=$1::uuid AND org_id=$2::uuid
	        AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		q.ActorUserID, q.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAccountActorUnauthorized
	} else if err != nil {
		return nil, fmt.Errorf("storage: list deleted managed accounts: authorize actor: %w", err)
	}
	if !actorOK {
		return nil, ErrAccountActorUnauthorized
	}
	limit := ClampManagedAccountLimit(q.Limit)
	args := []any{q.OrgID, MaxLoginUsernameBytes}
	query := `SELECT u.id::text,
	       CASE WHEN octet_length(u.username) BETWEEN 1 AND $2 THEN u.username ELSE '' END,
	       u.role::text,u.auth_version,u.created_at,u.deleted_at,
	       octet_length(u.username) BETWEEN 1 AND $2 AND NOT u.is_active AS fields_ok
	  FROM users u
	 WHERE u.org_id=$1::uuid AND u.deleted_at IS NOT NULL`
	if !q.Before.IsZero() {
		args = append(args, q.Before, q.BeforeID)
		query += fmt.Sprintf(" AND (u.deleted_at,u.id) < ($%d,$%d::uuid)", len(args)-1, len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY u.deleted_at DESC,u.id DESC LIMIT $%d", len(args))

	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list deleted managed accounts: query: %w", err)
	}
	defer rows.Close()
	items := make([]ManagedDeletedAccount, 0, limit)
	for rows.Next() {
		var item ManagedDeletedAccount
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Username, &item.Role, &item.AuthVersion,
			&item.CreatedAt, &item.DeletedAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list deleted managed accounts: scan: %w", err)
		}
		if !fieldsOK || len(items) >= limit {
			return nil, ErrInvalidManagedAccounts
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list deleted managed accounts: rows: %w", err)
	}
	if ValidateManagedDeletedAccounts(items, limit) != nil {
		return nil, ErrInvalidManagedAccounts
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("storage: list deleted managed accounts: commit: %w", err)
	}
	return items, nil
}

func (p *Postgres) CreateManagedAccount(ctx context.Context, in CreateManagedAccountInput) (ManagedAccount, error) {
	if ValidateCreateManagedAccountInput(in) != nil || !auth.ValidPasswordHash(in.PasswordHash) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: create managed account: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var result ManagedAccount
	err = tx.QueryRow(ctx, `INSERT INTO users (org_id,username,password_hash,role,is_active,must_change_password)
	     SELECT $1::uuid,$2,$3,$4::user_role_t,TRUE,TRUE
	       FROM users actor
	      WHERE actor.id=$5::uuid AND actor.org_id=$1::uuid
	        AND actor.role='owner'::user_role_t AND actor.is_active AND actor.deleted_at IS NULL
	     RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.Username, in.PasswordHash, in.Role, in.ActorUserID,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}
	if isAccountUniqueViolation(err) {
		return ManagedAccount{}, ErrAccountUsernameConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: create managed account: insert: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.Username != in.Username || result.Role != in.Role || !result.IsActive || !result.MustChangePassword {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
       (org_id,user_id,action,target_type,target_id,detail)
     VALUES ($1::uuid,$2::uuid,'user.created','user',$3,
       jsonb_build_object('role',$4::text))`, in.OrgID, in.ActorUserID, result.ID, result.Role); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: create managed account: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: create managed account: commit: %w", err)
	}
	return result, nil
}

func (p *Postgres) UpdateManagedAccount(ctx context.Context, in UpdateManagedAccountInput) (ManagedAccount, error) {
	if ValidateUpdateManagedAccountInput(in) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// All lifecycle changes for one organization share a transaction-scoped lock.
	// This serializes the last-owner check without granting the API UPDATE on the
	// organizations table.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: authorize actor: %w", err)
	}
	if !actorOK {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}

	var current ManagedAccount
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid AND deleted_at IS NULL FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	nextRole, nextActive := current.Role, current.IsActive
	if in.ChangeRole {
		nextRole = in.Role
	}
	if in.ChangeActive {
		nextActive = in.IsActive
	}
	if nextRole == current.Role && nextActive == current.IsActive {
		if err := tx.Commit(ctx); err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: update managed account: commit no-op: %w", err)
		}
		return current, nil
	}
	if current.Role == "owner" && current.IsActive && (nextRole != "owner" || !nextActive) {
		var activeOwners int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1::uuid
		      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`, in.OrgID).Scan(&activeOwners); err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: update managed account: count owners: %w", err)
		}
		if activeOwners <= 1 {
			return ManagedAccount{}, ErrLastActiveOwner
		}
	}

	var result ManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users SET role=$3::user_role_t,is_active=$4
	      WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$5
	      RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.TargetUserID, nextRole, nextActive, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: update: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.ID != current.ID ||
		result.Username != current.Username || result.Role != nextRole || result.IsActive != nextActive ||
		result.MustChangePassword != current.MustChangePassword || result.MFAEnabled != current.MFAEnabled ||
		result.AuthVersion != current.AuthVersion+1 ||
		!result.CreatedAt.Equal(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
       (org_id,user_id,action,target_type,target_id,detail)
     VALUES ($1::uuid,$2::uuid,'user.authorization_changed','user',$3,
       jsonb_build_object('from_role',$4::text,'to_role',$5::text,
         'from_active',$6::boolean,'to_active',$7::boolean,'auth_version',$8::bigint))`,
		in.OrgID, in.ActorUserID, result.ID, current.Role, result.Role,
		current.IsActive, result.IsActive, result.AuthVersion); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: update managed account: commit: %w", err)
	}
	return result, nil
}

// ResetManagedAccountPassword installs an operator-supplied temporary password
// without changing role or active state. Organization serialization and the
// target row lock make actor authorization and expected_auth_version part of
// the same transaction as the credential update and fixed audit fact.
func (p *Postgres) ResetManagedAccountPassword(ctx context.Context, in ResetManagedAccountPasswordInput) (ManagedAccount, error) {
	if ValidateResetManagedAccountPasswordInput(in) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 264))`, in.OrgID); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: authorize actor: %w", err)
	}
	if !actorOK {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}

	var current ManagedAccount
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid AND deleted_at IS NULL FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return ManagedAccount{}, ErrAccountVersionConflict
	}

	var result ManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users SET password_hash=$3,must_change_password=TRUE
	      WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$4
	      RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.TargetUserID, in.PasswordHash, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: update: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.ID != current.ID || result.Username != current.Username ||
		result.Role != current.Role || result.IsActive != current.IsActive || !result.MustChangePassword ||
		result.MFAEnabled != current.MFAEnabled ||
		result.AuthVersion != current.AuthVersion+1 || !result.CreatedAt.Equal(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.password_reset','user',$3,
	       jsonb_build_object('auth_version',$4::bigint,'must_change_password',TRUE))`,
		in.OrgID, in.ActorUserID, result.ID, result.AuthVersion); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account password: commit: %w", err)
	}
	return result, nil
}

// DeleteManagedAccount soft-deletes one account while preserving every UUID
// reference used by findings, comments, notifications and audit history. The
// organization lifecycle lock is shared with role/active changes so the last
// active owner proof remains valid through commit.
func (p *Postgres) DeleteManagedAccount(ctx context.Context, in DeleteManagedAccountInput) (DeletedManagedAccount, error) {
	if ValidateDeleteManagedAccountInput(in) != nil {
		return DeletedManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return DeletedManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: authorize actor: %w", err)
	}
	if !actorOK {
		return DeletedManagedAccount{}, ErrAccountActorUnauthorized
	}

	var current ManagedAccount
	var deletedAt pgtype.Timestamptz
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,deleted_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &deletedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeletedManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return DeletedManagedAccount{}, ErrInvalidManagedAccounts
	}
	if deletedAt.Valid {
		if current.IsActive || current.AuthVersion != in.ExpectedAuthVersion+1 || !validFindingTime(deletedAt.Time) {
			return DeletedManagedAccount{}, ErrNotFound
		}
		var auditOK bool
		if err := tx.QueryRow(ctx, `SELECT true FROM api_audit_activity
		      WHERE org_id=$1::uuid AND action='user.deleted' AND target_type='user' AND target_id=$2
		        AND auth_version=$3::bigint AND fields_ok LIMIT 1`,
			in.OrgID, current.ID, current.AuthVersion).Scan(&auditOK); errors.Is(err, pgx.ErrNoRows) {
			return DeletedManagedAccount{}, ErrNotFound
		} else if err != nil {
			return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: verify replay: %w", err)
		}
		if !auditOK {
			return DeletedManagedAccount{}, ErrNotFound
		}
		result := DeletedManagedAccount{ID: current.ID, AuthVersion: current.AuthVersion, DeletedAt: deletedAt.Time}
		if ValidateDeletedManagedAccount(result) != nil {
			return DeletedManagedAccount{}, ErrInvalidManagedAccounts
		}
		if err := tx.Commit(ctx); err != nil {
			return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: commit replay: %w", err)
		}
		return result, nil
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return DeletedManagedAccount{}, ErrAccountVersionConflict
	}
	if current.Role == "owner" && current.IsActive {
		var activeOwners int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1::uuid
		      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`, in.OrgID).Scan(&activeOwners); err != nil {
			return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: count owners: %w", err)
		}
		if activeOwners <= 1 {
			return DeletedManagedAccount{}, ErrLastActiveOwner
		}
	}

	var result DeletedManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users SET is_active=FALSE,deleted_at=now()
	      WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND deleted_at IS NULL
	      RETURNING id::text,auth_version,deleted_at`,
		in.OrgID, in.TargetUserID, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.AuthVersion, &result.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeletedManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: update: %w", err)
	}
	if ValidateDeletedManagedAccount(result) != nil || result.ID != current.ID ||
		result.AuthVersion != current.AuthVersion+1 {
		return DeletedManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.deleted','user',$3,
	       jsonb_build_object('role',$4::text,'was_active',$5::boolean,'auth_version',$6::bigint))`,
		in.OrgID, in.ActorUserID, result.ID, current.Role, current.IsActive, result.AuthVersion); err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return DeletedManagedAccount{}, fmt.Errorf("storage: delete managed account: commit: %w", err)
	}
	return result, nil
}

// RestoreManagedAccount restores the same historical UUID without restoring
// authority. The target remains inactive and receives a new temporary password;
// a separate versioned lifecycle update is required before it can sign in.
func (p *Postgres) RestoreManagedAccount(ctx context.Context, in RestoreManagedAccountInput) (ManagedAccount, error) {
	if ValidateRestoreManagedAccountInput(in) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: authorize actor: %w", err)
	}
	if !actorOK {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}

	var current ManagedAccount
	var deletedAt pgtype.Timestamptz
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,deleted_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &deletedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if !deletedAt.Valid {
		if current.IsActive || !current.MustChangePassword || current.AuthVersion != in.ExpectedAuthVersion+1 {
			return ManagedAccount{}, ErrAccountVersionConflict
		}
		var auditOK bool
		if err := tx.QueryRow(ctx, `SELECT true FROM api_audit_activity
		      WHERE org_id=$1::uuid AND action='user.restored' AND target_type='user' AND target_id=$2
		        AND auth_version=$3::bigint AND fields_ok LIMIT 1`,
			in.OrgID, current.ID, current.AuthVersion).Scan(&auditOK); errors.Is(err, pgx.ErrNoRows) {
			return ManagedAccount{}, ErrAccountVersionConflict
		} else if err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: restore managed account: verify replay: %w", err)
		}
		if !auditOK {
			return ManagedAccount{}, ErrAccountVersionConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: restore managed account: commit replay: %w", err)
		}
		return current, nil
	}
	if current.IsActive || !validFindingTime(deletedAt.Time) || deletedAt.Time.Before(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return ManagedAccount{}, ErrAccountVersionConflict
	}

	var result ManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users
	         SET password_hash=$3,must_change_password=TRUE,is_active=FALSE,deleted_at=NULL
	       WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$4 AND deleted_at IS NOT NULL
	       RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.TargetUserID, in.PasswordHash, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if isAccountUniqueViolation(err) {
		return ManagedAccount{}, ErrAccountUsernameConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: update: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.ID != current.ID || result.Username != current.Username ||
		result.Role != current.Role || result.IsActive || !result.MustChangePassword ||
		result.MFAEnabled != current.MFAEnabled ||
		result.AuthVersion != current.AuthVersion+1 || !result.CreatedAt.Equal(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.restored','user',$3,
	       jsonb_build_object('role',$4::text,'auth_version',$5::bigint,'is_active',FALSE,
	         'must_change_password',TRUE))`,
		in.OrgID, in.ActorUserID, result.ID, result.Role, result.AuthVersion); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: restore managed account: commit: %w", err)
	}
	return result, nil
}

// RevokeManagedAccountSessions advances only the target's session generation.
// It neither changes credentials nor grants authority. Exact response-loss
// replay is proven by the actor-specific audit row at expected+1.
func (p *Postgres) RevokeManagedAccountSessions(ctx context.Context, in RevokeManagedAccountSessionsInput) (ManagedAccount, error) {
	if ValidateRevokeManagedAccountSessionsInput(in) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: authorize actor: %w", err)
	}
	if !actorOK {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}
	var current ManagedAccount
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid AND deleted_at IS NULL FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if current.AuthVersion == in.ExpectedAuthVersion+1 {
		var auditOK bool
		if err := tx.QueryRow(ctx, `SELECT true FROM api_audit_activity
		      WHERE org_id=$1::uuid AND actor_user_id=$2 AND action='user.sessions_revoked'
		        AND target_type='user' AND target_id=$3 AND auth_version=$4::bigint
		        AND fields_ok LIMIT 1`,
			in.OrgID, in.ActorUserID, current.ID, current.AuthVersion).Scan(&auditOK); errors.Is(err, pgx.ErrNoRows) {
			return ManagedAccount{}, ErrAccountVersionConflict
		} else if err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: verify replay: %w", err)
		}
		if !auditOK {
			return ManagedAccount{}, ErrAccountVersionConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: commit replay: %w", err)
		}
		return current, nil
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	var result ManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users SET session_generation=session_generation+1
	      WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND deleted_at IS NULL
	      RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.TargetUserID, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: update: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.ID != current.ID || result.Username != current.Username ||
		result.Role != current.Role || result.IsActive != current.IsActive ||
		result.MustChangePassword != current.MustChangePassword || result.MFAEnabled != current.MFAEnabled ||
		result.AuthVersion != current.AuthVersion+1 ||
		!result.CreatedAt.Equal(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.sessions_revoked','user',$3,
	       jsonb_build_object('auth_version',$4::bigint,'scope','all'))`,
		in.OrgID, in.ActorUserID, result.ID, result.AuthVersion); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: revoke managed account sessions: commit: %w", err)
	}
	return result, nil
}

// ResetManagedAccountMFA is an explicit owner recovery action for another
// account whose TOTP device and recovery codes are no longer available. It
// clears all second-factor material, advances auth_version through the existing
// mfa_enabled trigger and commits the fixed audit fact in the same transaction.
func (p *Postgres) ResetManagedAccountMFA(ctx context.Context, in ResetManagedAccountMFAInput) (ManagedAccount, error) {
	if ValidateResetManagedAccountMFAInput(in) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	} else if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: authorize actor: %w", err)
	}
	if !actorOK {
		return ManagedAccount{}, ErrAccountActorUnauthorized
	}

	var current ManagedAccount
	var fieldsOK bool
	err = tx.QueryRow(ctx, `SELECT id::text,
	       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
	       role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at,
	       octet_length(username) BETWEEN 1 AND $3 AS fields_ok
	  FROM users WHERE org_id=$1::uuid AND id=$2::uuid AND deleted_at IS NULL FOR UPDATE`,
		in.OrgID, in.TargetUserID, MaxLoginUsernameBytes,
	).Scan(&current.ID, &current.Username, &current.Role, &current.IsActive, &current.AuthVersion,
		&current.MustChangePassword, &current.MFAEnabled, &current.CreatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrNotFound
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: read target: %w", err)
	}
	if !fieldsOK || ValidateManagedAccount(current) != nil {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if current.AuthVersion == in.ExpectedAuthVersion+1 && !current.MFAEnabled {
		var auditOK bool
		if err := tx.QueryRow(ctx, `SELECT true FROM api_audit_activity
		      WHERE org_id=$1::uuid AND actor_user_id=$2 AND action='user.mfa_reset'
		        AND target_type='user' AND target_id=$3 AND auth_version=$4::bigint
		        AND method='owner_recovery' AND fields_ok LIMIT 1`,
			in.OrgID, in.ActorUserID, current.ID, current.AuthVersion).Scan(&auditOK); errors.Is(err, pgx.ErrNoRows) {
			return ManagedAccount{}, ErrAccountVersionConflict
		} else if err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: verify replay: %w", err)
		}
		if !auditOK {
			return ManagedAccount{}, ErrAccountVersionConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: commit replay: %w", err)
		}
		return current, nil
	}
	if current.AuthVersion != in.ExpectedAuthVersion {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if !current.MFAEnabled {
		return ManagedAccount{}, ErrAccountMFAConflict
	}

	var result ManagedAccount
	err = tx.QueryRow(ctx, `UPDATE users
	         SET mfa_enabled=FALSE,mfa_enabled_at=NULL,mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
	             mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL,mfa_last_totp_counter=-1,
	             mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
	       WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3 AND mfa_enabled
	         AND deleted_at IS NULL
	       RETURNING id::text,username,role::text,is_active,auth_version,must_change_password,mfa_enabled,created_at`,
		in.OrgID, in.TargetUserID, in.ExpectedAuthVersion,
	).Scan(&result.ID, &result.Username, &result.Role, &result.IsActive, &result.AuthVersion,
		&result.MustChangePassword, &result.MFAEnabled, &result.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAccount{}, ErrAccountVersionConflict
	}
	if err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: update: %w", err)
	}
	if ValidateManagedAccount(result) != nil || result.ID != current.ID || result.Username != current.Username ||
		result.Role != current.Role || result.IsActive != current.IsActive ||
		result.MustChangePassword != current.MustChangePassword || result.MFAEnabled ||
		result.AuthVersion != current.AuthVersion+1 || !result.CreatedAt.Equal(current.CreatedAt) {
		return ManagedAccount{}, ErrInvalidManagedAccounts
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'user.mfa_reset','user',$3,
	       jsonb_build_object('auth_version',$4::bigint,'method','owner_recovery'))`,
		in.OrgID, in.ActorUserID, result.ID, result.AuthVersion); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ManagedAccount{}, fmt.Errorf("storage: reset managed account MFA: commit: %w", err)
	}
	return result, nil
}

func isAccountUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
