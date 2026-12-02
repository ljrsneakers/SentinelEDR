package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (p *Postgres) GetNotificationPreferences(
	ctx context.Context, orgID, recipientUserID string,
) (NotificationPreferences, error) {
	if !validFindingUUID(orgID) || !validFindingUUID(recipientUserID) {
		return NotificationPreferences{}, ErrInvalidNotificationPreferences
	}
	value := DefaultNotificationPreferences()
	err := p.pool.QueryRow(ctx, `SELECT status_changed_enabled,comment_added_enabled,version
  FROM user_notification_preferences
 WHERE org_id=$1::uuid AND user_id=$2::uuid`, orgID, recipientUserID).Scan(
		&value.StatusChanged, &value.CommentAdded, &value.Version,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return value, nil
	}
	if err != nil {
		return NotificationPreferences{}, fmt.Errorf("storage: get notification preferences: %w", err)
	}
	if ValidateNotificationPreferences(value) != nil {
		return NotificationPreferences{}, ErrInvalidNotificationPreferences
	}
	return value, nil
}

func (p *Postgres) UpdateNotificationPreferences(
	ctx context.Context, update NotificationPreferencesUpdate,
) (NotificationPreferences, error) {
	if !validFindingUUID(update.OrgID) || !validFindingUUID(update.RecipientUserID) ||
		update.ExpectedVersion < 0 || update.ExpectedVersion >= MaxNotificationPreferenceVersion {
		return NotificationPreferences{}, ErrInvalidNotificationPreferences
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockNotificationRecipient(ctx, tx, update.RecipientUserID); err != nil {
		return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: lock recipient: %w", err)
	}
	current := DefaultNotificationPreferences()
	err = tx.QueryRow(ctx, `SELECT status_changed_enabled,comment_added_enabled,version
  FROM user_notification_preferences
 WHERE org_id=$1::uuid AND user_id=$2::uuid`, update.OrgID, update.RecipientUserID).Scan(
		&current.StatusChanged, &current.CommentAdded, &current.Version,
	)
	missing := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !missing {
		return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: read current: %w", err)
	}
	if ValidateNotificationPreferences(current) != nil {
		return NotificationPreferences{}, ErrInvalidNotificationPreferences
	}
	if current.StatusChanged == update.StatusChanged && current.CommentAdded == update.CommentAdded {
		if err := tx.Commit(ctx); err != nil {
			return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: commit no-op: %w", err)
		}
		return current, nil
	}
	if current.Version != update.ExpectedVersion {
		return NotificationPreferences{}, ErrNotificationPreferencesConflict
	}
	next := NotificationPreferences{Assigned: true, StatusChanged: update.StatusChanged,
		CommentAdded: update.CommentAdded, Version: current.Version + 1}
	if missing {
		_, err = tx.Exec(ctx, `INSERT INTO user_notification_preferences
       (org_id,user_id,status_changed_enabled,comment_added_enabled,version)
     VALUES ($1::uuid,$2::uuid,$3,$4,$5)`, update.OrgID, update.RecipientUserID,
			next.StatusChanged, next.CommentAdded, next.Version)
		if err != nil {
			return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: write: %w", err)
		}
	} else {
		tag, updateErr := tx.Exec(ctx, `UPDATE user_notification_preferences
   SET status_changed_enabled=$3,comment_added_enabled=$4,version=$5,updated_at=statement_timestamp()
 WHERE org_id=$1::uuid AND user_id=$2::uuid AND version=$6`, update.OrgID, update.RecipientUserID,
			next.StatusChanged, next.CommentAdded, next.Version, current.Version)
		if updateErr != nil {
			return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: write: %w", updateErr)
		}
		if tag.RowsAffected() != 1 {
			return NotificationPreferences{}, ErrNotificationPreferencesConflict
		}
	}
	if ValidateNotificationPreferences(next) != nil {
		return NotificationPreferences{}, ErrInvalidNotificationPreferences
	}
	if err := tx.Commit(ctx); err != nil {
		return NotificationPreferences{}, fmt.Errorf("storage: update notification preferences: commit: %w", err)
	}
	return next, nil
}

// notificationKindEnabled is called only while the recipient advisory lock is
// held. Absence means the safe product default: both optional kinds enabled.
func notificationKindEnabled(ctx context.Context, tx storeTx, orgID, recipientUserID, kind string) (bool, error) {
	if kind == NotificationKindAssigned {
		return true, nil
	}
	if kind != NotificationKindStatusChanged && kind != NotificationKindCommentAdded {
		return false, ErrInvalidNotificationPreferences
	}
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE((
       SELECT CASE $3::text
         WHEN 'status_changed' THEN status_changed_enabled
         WHEN 'comment_added' THEN comment_added_enabled
       END
         FROM user_notification_preferences
        WHERE org_id=$1::uuid AND user_id=$2::uuid
     ),TRUE)`, orgID, recipientUserID, kind).Scan(&enabled); err != nil {
		return false, err
	}
	return enabled, nil
}
