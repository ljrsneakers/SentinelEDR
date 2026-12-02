package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (p *Postgres) ListNotifications(ctx context.Context, query NotificationQuery) ([]Notification, error) {
	if !validFindingUUID(query.OrgID) || !validFindingUUID(query.RecipientUserID) || query.BeforeID < 0 {
		return nil, ErrInvalidNotificationResult
	}
	limit := ClampNotificationLimit(query.Limit)
	rows, err := p.pool.Query(ctx, `SELECT id::text,
       CASE WHEN kind IN ('assigned','status_changed','comment_added') THEN kind ELSE '' END,
       finding_id::text,created_at,read_at,
       kind IN ('assigned','status_changed','comment_added') AS fields_ok
  FROM user_notifications
 WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid
   AND ($3::bigint=0 OR id<$3::bigint)
 ORDER BY id DESC
 LIMIT $4`, query.OrgID, query.RecipientUserID, query.BeforeID, limit+1)
	if err != nil {
		return nil, fmt.Errorf("storage: list notifications: query: %w", err)
	}
	defer rows.Close()

	items := make([]Notification, 0, limit)
	for rows.Next() {
		// 查询取 limit+1 行以探测"是否还有下一页";一旦收满整页,多出的哨兵行是
		// 一条合法记录、只是不应外显——在此停止,而非把它误判成"超出上限"结果拒掉
		// (那会让任何超过一页的收件箱在每次列表调用上 500)。API 侧据
		// len(items)==limit 推断 NextBeforeID 游标。
		if len(items) >= limit {
			break
		}
		var item Notification
		var readAt pgtype.Timestamptz
		var fieldsOK bool
		if err := rows.Scan(&item.ID, &item.Kind, &item.FindingID, &item.CreatedAt, &readAt, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list notifications: scan: %w", err)
		}
		if readAt.Valid {
			value := readAt.Time
			item.ReadAt = &value
		}
		// 畸形行(kind 不在允许集合内)仍旧 fail-closed 拒绝。
		if !fieldsOK {
			return nil, ErrInvalidNotificationResult
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list notifications: rows: %w", err)
	}
	if ValidateNotifications(items, limit) != nil {
		return nil, ErrInvalidNotificationResult
	}
	return items, nil
}

func (p *Postgres) GetNotificationUnreadCount(
	ctx context.Context, orgID, recipientUserID string,
) (NotificationUnreadCount, error) {
	if !validFindingUUID(orgID) || !validFindingUUID(recipientUserID) {
		return NotificationUnreadCount{}, ErrInvalidNotificationUnreadCount
	}
	var value NotificationUnreadCount
	if err := p.pool.QueryRow(ctx, `SELECT COUNT(id)
  FROM user_notifications
 WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid AND read_at IS NULL`,
		orgID, recipientUserID,
	).Scan(&value.Unread); err != nil {
		return NotificationUnreadCount{}, fmt.Errorf("storage: get notification unread count: %w", err)
	}
	if ValidateNotificationUnreadCount(value) != nil {
		return NotificationUnreadCount{}, ErrInvalidNotificationUnreadCount
	}
	return value, nil
}

func (p *Postgres) MarkNotificationRead(ctx context.Context, read NotificationRead) (Notification, error) {
	if !validFindingUUID(read.OrgID) || !validFindingUUID(read.RecipientUserID) || read.NotificationID < 1 {
		return Notification{}, ErrInvalidNotificationResult
	}
	var item Notification
	var readAt pgtype.Timestamptz
	var fieldsOK bool
	err := p.pool.QueryRow(ctx, `UPDATE user_notifications
   SET read_at=COALESCE(read_at,now())
 WHERE id=$1::bigint AND org_id=$2::uuid AND recipient_user_id=$3::uuid
 RETURNING id::text,CASE WHEN kind IN ('assigned','status_changed','comment_added') THEN kind ELSE '' END,
           finding_id::text,created_at,read_at,kind IN ('assigned','status_changed','comment_added')`,
		read.NotificationID, read.OrgID, read.RecipientUserID,
	).Scan(&item.ID, &item.Kind, &item.FindingID, &item.CreatedAt, &readAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return Notification{}, ErrNotFound
	}
	if err != nil {
		return Notification{}, fmt.Errorf("storage: mark notification read: update: %w", err)
	}
	if readAt.Valid {
		value := readAt.Time
		item.ReadAt = &value
	}
	if !fieldsOK || ValidateNotifications([]Notification{item}, 1) != nil {
		return Notification{}, ErrInvalidNotificationResult
	}
	return item, nil
}

// MarkNotificationsReadThrough first serializes with every notification writer
// for this recipient. This makes the visible BIGINT watermark stable even
// though PostgreSQL sequence allocation itself does not follow commit order.
func (p *Postgres) MarkNotificationsReadThrough(
	ctx context.Context, read NotificationReadThrough,
) (NotificationReadThroughResult, error) {
	if !validFindingUUID(read.OrgID) || !validFindingUUID(read.RecipientUserID) || read.ThroughID < 1 {
		return NotificationReadThroughResult{}, ErrInvalidNotificationResult
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return NotificationReadThroughResult{}, fmt.Errorf("storage: mark notifications read through: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockNotificationRecipient(ctx, tx, read.RecipientUserID); err != nil {
		return NotificationReadThroughResult{}, fmt.Errorf("storage: mark notifications read through: lock recipient: %w", err)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM user_notifications
        WHERE id=$1::bigint AND org_id=$2::uuid AND recipient_user_id=$3::uuid
     )`, read.ThroughID, read.OrgID, read.RecipientUserID).Scan(&exists); err != nil {
		return NotificationReadThroughResult{}, fmt.Errorf("storage: mark notifications read through: verify watermark: %w", err)
	}
	if !exists {
		return NotificationReadThroughResult{}, ErrNotFound
	}
	tag, err := tx.Exec(ctx, `UPDATE user_notifications
   SET read_at=statement_timestamp()
 WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid
   AND id<=$3::bigint AND read_at IS NULL`, read.OrgID, read.RecipientUserID, read.ThroughID)
	if err != nil {
		return NotificationReadThroughResult{}, fmt.Errorf("storage: mark notifications read through: update: %w", err)
	}
	result := NotificationReadThroughResult{
		ThroughID: strconv.FormatInt(read.ThroughID, 10),
		Marked:    strconv.FormatInt(tag.RowsAffected(), 10),
	}
	if ValidateNotificationReadThroughResult(result) != nil {
		return NotificationReadThroughResult{}, ErrInvalidNotificationResult
	}
	if err := tx.Commit(ctx); err != nil {
		return NotificationReadThroughResult{}, fmt.Errorf("storage: mark notifications read through: commit: %w", err)
	}
	return result, nil
}

// lockNotificationRecipient is shared by notification writers and read-through.
// UUID identity is globally unique; hash collisions only reduce concurrency.
func lockNotificationRecipient(ctx context.Context, tx storeTx, recipientUserID string) error {
	return lockNotificationRecipients(ctx, tx, []string{recipientUserID})
}

// lockNotificationRecipients acquires unique recipient locks in canonical UUID
// order. Batch writers therefore cannot deadlock when their request order or
// Finding order maps to different recipient orders.
func lockNotificationRecipients(ctx context.Context, tx storeTx, recipientUserIDs []string) error {
	ids := append([]string(nil), recipientUserIDs...)
	sort.Strings(ids)
	previous := ""
	for _, id := range ids {
		if !validFindingUUID(id) {
			return ErrInvalidNotificationResult
		}
		if id == previous {
			continue
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,362))`, id); err != nil {
			return err
		}
		previous = id
	}
	return nil
}
