package storage

import (
	"context"
	"errors"
	"strconv"
	"time"
)

const (
	DefaultNotificationLimit               = 25
	MaxNotificationLimit                   = 100
	MaxNotificationBatchBytes              = 128 << 10
	MaxNotificationUnread                  = 1<<53 - 1
	MaxNotificationPreferenceVersion int64 = 1<<53 - 1
	NotificationKindAssigned               = "assigned"
	NotificationKindStatusChanged          = "status_changed"
	NotificationKindCommentAdded           = "comment_added"
)

var (
	ErrInvalidNotificationResult       = errors.New("invalid notification result")
	ErrInvalidNotificationUnreadCount  = errors.New("invalid notification unread count")
	ErrInvalidNotificationPreferences  = errors.New("invalid notification preferences")
	ErrNotificationPreferencesConflict = errors.New("notification preferences version conflict")
)

// Notification 是 JWT 用户本人收件箱的最小投影。它只携带可用于稳定深链的
// Finding identity，不复制标题、证据、评论或任意 HTML。
type Notification struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	FindingID string     `json:"finding_id"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

type NotificationQuery struct {
	OrgID           string
	RecipientUserID string
	Limit           int
	BeforeID        int64
}

type NotificationRead struct {
	OrgID           string
	RecipientUserID string
	NotificationID  int64
}

// NotificationReadThrough freezes one recipient-visible BIGINT watermark. The
// wire keeps both identifiers and counts as canonical decimals so browsers do
// not lose precision above Number.MAX_SAFE_INTEGER.
type NotificationReadThrough struct {
	OrgID           string
	RecipientUserID string
	ThroughID       int64
}

type NotificationReadThroughResult struct {
	ThroughID string `json:"through_id"`
	Marked    string `json:"marked"`
}

// NotificationUnreadCount 是浏览器可无损表示的本人全局未读总量。它来自独立的
// 精确 COUNT，不得由当前分页窗口长度推导。
type NotificationUnreadCount struct {
	Unread int64 `json:"unread"`
}

// NotificationPreferences is the authenticated user's effective inbox policy.
// Assignment notifications remain mandatory and are exposed only to make that
// contract explicit; clients cannot write the Assigned field.
type NotificationPreferences struct {
	Assigned      bool  `json:"assigned"`
	StatusChanged bool  `json:"status_changed"`
	CommentAdded  bool  `json:"comment_added"`
	Version       int64 `json:"version"`
}

type NotificationPreferencesUpdate struct {
	OrgID           string
	RecipientUserID string
	StatusChanged   bool
	CommentAdded    bool
	ExpectedVersion int64
}

type NotificationStore interface {
	ListNotifications(ctx context.Context, query NotificationQuery) ([]Notification, error)
	GetNotificationUnreadCount(ctx context.Context, orgID, recipientUserID string) (NotificationUnreadCount, error)
	MarkNotificationRead(ctx context.Context, read NotificationRead) (Notification, error)
	MarkNotificationsReadThrough(ctx context.Context, read NotificationReadThrough) (NotificationReadThroughResult, error)
	GetNotificationPreferences(ctx context.Context, orgID, recipientUserID string) (NotificationPreferences, error)
	UpdateNotificationPreferences(ctx context.Context, update NotificationPreferencesUpdate) (NotificationPreferences, error)
}

func DefaultNotificationPreferences() NotificationPreferences {
	return NotificationPreferences{Assigned: true, StatusChanged: true, CommentAdded: true}
}

func ValidateNotificationPreferences(value NotificationPreferences) error {
	if !value.Assigned || value.Version < 0 || value.Version > MaxNotificationPreferenceVersion {
		return ErrInvalidNotificationPreferences
	}
	return nil
}

func ValidateNotificationReadThroughResult(value NotificationReadThroughResult) error {
	throughID, throughErr := strconv.ParseInt(value.ThroughID, 10, 64)
	marked, markedErr := strconv.ParseInt(value.Marked, 10, 64)
	if throughErr != nil || throughID < 1 || strconv.FormatInt(throughID, 10) != value.ThroughID ||
		markedErr != nil || marked < 0 || marked > MaxNotificationUnread ||
		strconv.FormatInt(marked, 10) != value.Marked {
		return ErrInvalidNotificationResult
	}
	return nil
}

func ValidateNotificationUnreadCount(value NotificationUnreadCount) error {
	if value.Unread < 0 || value.Unread > MaxNotificationUnread {
		return ErrInvalidNotificationUnreadCount
	}
	return nil
}

func ClampNotificationLimit(limit int) int {
	if limit <= 0 {
		return DefaultNotificationLimit
	}
	if limit > MaxNotificationLimit {
		return MaxNotificationLimit
	}
	return limit
}

func ValidateNotifications(items []Notification, limit int) error {
	limit = ClampNotificationLimit(limit)
	if len(items) > limit {
		return ErrInvalidNotificationResult
	}
	used := 0
	var previous int64
	for i := range items {
		item := items[i]
		id, err := strconv.ParseInt(item.ID, 10, 64)
		if err != nil || id < 1 || strconv.FormatInt(id, 10) != item.ID ||
			!validFindingUUID(item.FindingID) || !validNotificationKind(item.Kind) ||
			!validFindingTime(item.CreatedAt) {
			return ErrInvalidNotificationResult
		}
		if i > 0 && id >= previous {
			return ErrInvalidNotificationResult
		}
		if item.ReadAt != nil && (!validFindingTime(*item.ReadAt) || item.ReadAt.Before(item.CreatedAt)) {
			return ErrInvalidNotificationResult
		}
		cost := 128 + len(item.ID) + len(item.Kind) + len(item.FindingID)
		if cost > MaxNotificationBatchBytes-used {
			return ErrInvalidNotificationResult
		}
		used += cost
		previous = id
	}
	return nil
}

func validNotificationKind(kind string) bool {
	return kind == NotificationKindAssigned || kind == NotificationKindStatusChanged ||
		kind == NotificationKindCommentAdded
}
