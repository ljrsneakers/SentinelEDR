package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (p *Postgres) RecordSuccessfulLogin(ctx context.Context, in LoginHistoryInput) (LoginHistoryEntry, error) {
	if ValidateLoginHistoryInput(in) != nil {
		return LoginHistoryEntry{}, ErrInvalidLoginHistory
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return LoginHistoryEntry{}, fmt.Errorf("storage: record login history: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var entry LoginHistoryEntry
	entry.OrgID = in.OrgID
	entry.UserID = in.UserID
	err = tx.QueryRow(ctx, `UPDATE users
   SET login_history_generation=login_history_generation+1,last_login_at=now()
 WHERE org_id=$1::uuid AND id=$2::uuid AND auth_version=$3
   AND login_history_generation<$4 AND is_active AND deleted_at IS NULL
 RETURNING login_history_generation,last_login_at`, in.OrgID, in.UserID,
		in.ExpectedAuthVersion, MaxLoginGeneration).Scan(&entry.Generation, &entry.OccurredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginHistoryEntry{}, ErrLoginHistoryConflict
	}
	if err != nil {
		return LoginHistoryEntry{}, fmt.Errorf("storage: record login history: advance: %w", err)
	}
	entry.Method = in.Method
	entry.SessionKind = in.SessionKind
	if !ValidLoginHistoryEntry(entry) {
		return LoginHistoryEntry{}, ErrInvalidLoginHistory
	}

	var stored LoginHistoryEntry
	err = tx.QueryRow(ctx, `INSERT INTO user_login_history
       (user_id,org_id,slot,generation,method,session_kind,occurred_at)
     VALUES ($1::uuid,$2::uuid,($3::bigint % $6)::smallint,$3,$4,$5,$7)
     ON CONFLICT (user_id,slot) DO UPDATE SET
       org_id=EXCLUDED.org_id,generation=EXCLUDED.generation,method=EXCLUDED.method,
       session_kind=EXCLUDED.session_kind,occurred_at=EXCLUDED.occurred_at
     RETURNING org_id::text,user_id::text,generation,method,session_kind,occurred_at`, in.UserID, in.OrgID,
		entry.Generation, entry.Method, entry.SessionKind, LoginHistoryCapacity, entry.OccurredAt).
		Scan(&stored.OrgID, &stored.UserID, &stored.Generation, &stored.Method, &stored.SessionKind, &stored.OccurredAt)
	if err != nil {
		return LoginHistoryEntry{}, fmt.Errorf("storage: record login history: store: %w", err)
	}
	if stored != entry || !ValidLoginHistoryEntry(stored) {
		return LoginHistoryEntry{}, ErrInvalidLoginHistory
	}
	if err := tx.Commit(ctx); err != nil {
		return LoginHistoryEntry{}, fmt.Errorf("storage: record login history: commit: %w", err)
	}
	return stored, nil
}

func (p *Postgres) ListOwnLoginHistory(ctx context.Context, orgID, userID string,
	beforeGeneration int64, limit int) ([]LoginHistoryEntry, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || beforeGeneration < 0 ||
		beforeGeneration > MaxLoginGeneration || limit < 1 || limit > MaxLoginHistoryLimit {
		return nil, ErrInvalidLoginHistory
	}
	rows, err := p.pool.Query(ctx, `SELECT org_id::text,user_id::text,generation,
       CASE WHEN method IN ('password','password_totp','password_recovery') THEN method ELSE '' END,
       CASE WHEN session_kind IN ('full','password_change') THEN session_kind ELSE '' END,
       occurred_at,
       method IN ('password','password_totp','password_recovery')
         AND session_kind IN ('full','password_change') AS fields_ok
  FROM user_login_history
 WHERE org_id=$1::uuid AND user_id=$2::uuid
   AND ($3::bigint=0 OR generation<$3::bigint)
 ORDER BY generation DESC
 LIMIT $4`, orgID, userID, beforeGeneration, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list login history: query: %w", err)
	}
	defer rows.Close()

	entries := make([]LoginHistoryEntry, 0, limit)
	for rows.Next() {
		var entry LoginHistoryEntry
		var fieldsOK bool
		if err := rows.Scan(&entry.OrgID, &entry.UserID, &entry.Generation, &entry.Method, &entry.SessionKind,
			&entry.OccurredAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list login history: scan: %w", err)
		}
		if !fieldsOK || len(entries) >= limit {
			return nil, ErrInvalidLoginHistory
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list login history: rows: %w", err)
	}
	if ValidateLoginHistoryPage(entries, orgID, userID, beforeGeneration, limit) != nil {
		return nil, ErrInvalidLoginHistory
	}
	return entries, nil
}
