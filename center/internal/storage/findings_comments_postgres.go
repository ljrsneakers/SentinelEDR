package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ListFindingComments 读取同组织单Finding的追加式评论，正文和用户名在pgx物化前
// 先经CASE限界；任一坏行使整页失败。
func (p *Postgres) ListFindingComments(ctx context.Context, q FindingCommentQuery) ([]FindingComment, error) {
	if !validFindingUUID(q.OrgID) || !validFindingUUID(q.FindingID) || q.BeforeCommentID < 0 {
		return nil, ErrInvalidFindingComment
	}
	limit := ClampFindingCommentLimit(q.Limit)
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (
       SELECT 1 FROM findings WHERE id=$1::uuid AND org_id=$2::uuid
     )`, q.FindingID, q.OrgID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("storage: list finding comments: find target: %w", err)
	}
	if !exists {
		return nil, ErrNotFound
	}

	rows, err := p.pool.Query(ctx, `SELECT fc.id::text,fc.request_id::text,fc.finding_id::text,
       fc.user_id::text,
       CASE WHEN octet_length(u.username) BETWEEN 1 AND $3 THEN u.username ELSE '' END,
       CASE WHEN octet_length(fc.body) BETWEEN 1 AND $4 THEN fc.body ELSE '' END,
       fc.created_at,
       (u.id IS NOT NULL AND u.org_id=fc.org_id
        AND octet_length(u.username) BETWEEN 1 AND $3
        AND octet_length(fc.body) BETWEEN 1 AND $4) AS fields_ok
  FROM finding_comments fc
  LEFT JOIN users u ON u.id=fc.user_id AND u.org_id=fc.org_id
 WHERE fc.org_id=$1::uuid AND fc.finding_id=$2::uuid
   AND ($5::bigint=0 OR fc.id<$5::bigint)
 ORDER BY fc.id DESC
 LIMIT $6`, q.OrgID, q.FindingID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes,
		q.BeforeCommentID, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list finding comments: query: %w", err)
	}
	defer rows.Close()

	items := make([]FindingComment, 0, limit)
	for rows.Next() {
		var item FindingComment
		var fieldsOK bool
		if err := rows.Scan(&item.CommentID, &item.RequestID, &item.FindingID,
			&item.ActorUserID, &item.ActorUsername, &item.Body, &item.CreatedAt,
			&fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list finding comments: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidFindingComment
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list finding comments: rows: %w", err)
	}
	if ValidateFindingComments(items, limit) != nil {
		return nil, ErrInvalidFindingComment
	}
	return items, nil
}

// CreateFindingComment 只追加一行。完全相同的request_id重试返回原记录；同一
// request_id若绑定到其它事实则409，绝不first/last-wins覆盖。
func (p *Postgres) CreateFindingComment(ctx context.Context, create FindingCommentCreate) (FindingCommentWriteResult, error) {
	if !validFindingUUID(create.OrgID) || !validFindingUUID(create.ActorUserID) ||
		!validFindingUUID(create.FindingID) || !validFindingUUID(create.RequestID) ||
		!ValidFindingCommentBody(create.Body) {
		return FindingCommentWriteResult{}, ErrInvalidFindingComment
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if existing, found, err := findCommentByRequest(ctx, tx, create.OrgID, create.RequestID); err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: replay lookup: %w", err)
	} else if found {
		if !commentMatchesCreate(existing, create) {
			return FindingCommentWriteResult{}, ErrFindingCommentRequestConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: commit replay: %w", err)
		}
		return FindingCommentWriteResult{Comment: existing}, nil
	}

	var username string
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT
       CASE WHEN octet_length(username) BETWEEN 1 AND $3 THEN username ELSE '' END,
       (is_active AND deleted_at IS NULL AND octet_length(username) BETWEEN 1 AND $3)
  FROM users WHERE id=$1::uuid AND org_id=$2::uuid`, create.ActorUserID, create.OrgID,
		MaxLoginUsernameBytes).Scan(&username, &actorOK); errors.Is(err, pgx.ErrNoRows) {
		return FindingCommentWriteResult{}, ErrFindingCommentActorUnauthorized
	} else if err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: authorize actor: %w", err)
	} else if !actorOK || !ValidLoginUsername(username) {
		return FindingCommentWriteResult{}, ErrFindingCommentActorUnauthorized
	}

	// Freeze the current assignee while the immutable comment and any inbox row
	// commit. FOR SHARE permits concurrent comments, but serializes with the
	// existing assignment/status writers that take a stronger Finding row lock.
	var assigneeUserID string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(assignee_user_id::text,'')
  FROM findings
 WHERE id=$1::uuid AND org_id=$2::uuid
 FOR SHARE`, create.FindingID, create.OrgID).Scan(&assigneeUserID); errors.Is(err, pgx.ErrNoRows) {
		return FindingCommentWriteResult{}, ErrNotFound
	} else if err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: lock target: %w", err)
	} else if assigneeUserID != "" && !validFindingUUID(assigneeUserID) {
		return FindingCommentWriteResult{}, ErrInvalidFindingComment
	}

	var commentID string
	var createdAt time.Time
	err = tx.QueryRow(ctx, `INSERT INTO finding_comments(request_id,org_id,finding_id,user_id,body)
     SELECT $1::uuid,$2::uuid,f.id,$3::uuid,$5
       FROM findings f
      WHERE f.id=$4::uuid AND f.org_id=$2::uuid
     ON CONFLICT (org_id,request_id) DO NOTHING
     RETURNING id::text,created_at`, create.RequestID, create.OrgID, create.ActorUserID,
		create.FindingID, create.Body).Scan(&commentID, &createdAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if existing, found, lookupErr := findCommentByRequest(ctx, tx, create.OrgID, create.RequestID); lookupErr != nil {
			return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: conflict lookup: %w", lookupErr)
		} else if found {
			if !commentMatchesCreate(existing, create) {
				return FindingCommentWriteResult{}, ErrFindingCommentRequestConflict
			}
			if err := tx.Commit(ctx); err != nil {
				return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: commit conflict replay: %w", err)
			}
			return FindingCommentWriteResult{Comment: existing}, nil
		}
		return FindingCommentWriteResult{}, ErrNotFound
	}
	if err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: insert: %w", err)
	}
	comment := FindingComment{CommentID: commentID, RequestID: create.RequestID,
		FindingID: create.FindingID, ActorUserID: create.ActorUserID,
		ActorUsername: username, Body: create.Body, CreatedAt: createdAt}
	if ValidateFindingComments([]FindingComment{comment}, 1) != nil {
		return FindingCommentWriteResult{}, ErrInvalidFindingComment
	}
	if assigneeUserID != "" && assigneeUserID != create.ActorUserID {
		if err := lockNotificationRecipient(ctx, tx, assigneeUserID); err != nil {
			return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: lock recipient: %w", err)
		}
		enabled, err := notificationKindEnabled(ctx, tx, create.OrgID, assigneeUserID, NotificationKindCommentAdded)
		if err != nil {
			return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: read notification preference: %w", err)
		}
		if enabled {
			if _, err := tx.Exec(ctx, `INSERT INTO user_notifications
       (org_id,recipient_user_id,finding_id,source_comment_id,kind)
     VALUES ($1::uuid,$2::uuid,$3::uuid,$4::bigint,'comment_added')`,
				create.OrgID, assigneeUserID, create.FindingID, commentID); err != nil {
				return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: notify: %w", err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingCommentWriteResult{}, fmt.Errorf("storage: create finding comment: commit: %w", err)
	}
	return FindingCommentWriteResult{Comment: comment, Inserted: true}, nil
}

type findingCommentQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func findCommentByRequest(ctx context.Context, q findingCommentQueryer, orgID, requestID string) (FindingComment, bool, error) {
	var item FindingComment
	var fieldsOK bool
	err := q.QueryRow(ctx, `SELECT fc.id::text,fc.request_id::text,fc.finding_id::text,
       fc.user_id::text,
       CASE WHEN octet_length(u.username) BETWEEN 1 AND $3 THEN u.username ELSE '' END,
       CASE WHEN octet_length(fc.body) BETWEEN 1 AND $4 THEN fc.body ELSE '' END,
       fc.created_at,
       (u.id IS NOT NULL AND u.org_id=fc.org_id
        AND octet_length(u.username) BETWEEN 1 AND $3
        AND octet_length(fc.body) BETWEEN 1 AND $4)
  FROM finding_comments fc
  LEFT JOIN users u ON u.id=fc.user_id AND u.org_id=fc.org_id
 WHERE fc.org_id=$1::uuid AND fc.request_id=$2::uuid`, orgID, requestID,
		MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).Scan(&item.CommentID,
		&item.RequestID, &item.FindingID, &item.ActorUserID, &item.ActorUsername,
		&item.Body, &item.CreatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingComment{}, false, nil
	}
	if err != nil {
		return FindingComment{}, false, err
	}
	if !fieldsOK || ValidateFindingComments([]FindingComment{item}, 1) != nil {
		return FindingComment{}, false, ErrInvalidFindingComment
	}
	return item, true, nil
}

func commentMatchesCreate(comment FindingComment, create FindingCommentCreate) bool {
	return comment.RequestID == create.RequestID && comment.FindingID == create.FindingID &&
		comment.ActorUserID == create.ActorUserID && comment.Body == create.Body
}
