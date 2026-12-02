package storage

import (
	"context"
	"errors"
	"strings"
	"time"
)

const (
	AlertDeliveryRunning  = "running"
	AlertDeliveryAccepted = "accepted"
	AlertDeliveryUnknown  = "unknown"

	DefaultAlertDeliveryHistoryLimit = 25
	MaxAlertDeliveryHistoryLimit     = 100
)

var ErrInvalidAlertDeliveryHistory = errors.New("storage: invalid alert delivery history")

// AlertDeliveryAttempt 是 Worker 在真正调用外部 sender 前冻结的最小投递身份。
// ID 由 Finding+kind 确定性派生，使数据库提交成功但响应丢失时仍可用同一身份补写终态。
type AlertDeliveryAttempt struct {
	ID        string
	OrgID     string
	FindingID string
	Kind      string
}

// AlertDeliveryCompletion 只允许“上游明确接受”或“完成未知”。Provider error、panic、
// timeout 与传输错误都不能被武断解释为确定失败或自动重试依据。
type AlertDeliveryCompletion struct {
	AlertDeliveryAttempt
	Status string
}

// AlertDeliveryHistoryItem 是管理面可见的无秘密投影。它不包含正文、标题、地址、
// 去重键、provider 响应或错误。
type AlertDeliveryHistoryItem struct {
	ID                string     `json:"id"`
	FindingID         string     `json:"finding_id"`
	Kind              string     `json:"kind"`
	Status            string     `json:"status"`
	AttemptedAt       time.Time  `json:"attempted_at"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
	RetryOfID         string     `json:"retry_of_id,omitempty"`
	RetryAvailable    bool       `json:"retry_available"`
	RetryPayloadUntil *time.Time `json:"retry_payload_until,omitempty"`
}

type AlertDeliveryHistoryQuery struct {
	OrgID    string
	Kind     string
	Status   string
	Limit    int
	Before   time.Time
	BeforeID string
}

type AlertDeliveryHistoryWriter interface {
	StartAlertDelivery(ctx context.Context, attempt AlertDeliveryAttempt) error
	CompleteAlertDelivery(ctx context.Context, completion AlertDeliveryCompletion) error
}

type AlertDeliveryHistoryReader interface {
	ListAlertDeliveryHistory(ctx context.Context, query AlertDeliveryHistoryQuery) ([]AlertDeliveryHistoryItem, error)
}

func ClampAlertDeliveryHistoryLimit(limit int) int {
	if limit <= 0 {
		return DefaultAlertDeliveryHistoryLimit
	}
	if limit > MaxAlertDeliveryHistoryLimit {
		return MaxAlertDeliveryHistoryLimit
	}
	return limit
}

func ValidateAlertDeliveryAttempt(attempt AlertDeliveryAttempt) error {
	if !validFindingUUID(attempt.ID) || attempt.ID != strings.ToLower(attempt.ID) ||
		!validFindingUUID(attempt.OrgID) || attempt.OrgID != strings.ToLower(attempt.OrgID) ||
		!validFindingUUID(attempt.FindingID) || attempt.FindingID != strings.ToLower(attempt.FindingID) ||
		(attempt.Kind != AlertChannelTelegram && attempt.Kind != AlertChannelWebhook && attempt.Kind != AlertChannelEmail) {
		return ErrInvalidAlertDeliveryHistory
	}
	return nil
}

func ValidateAlertDeliveryCompletion(completion AlertDeliveryCompletion) error {
	if ValidateAlertDeliveryAttempt(completion.AlertDeliveryAttempt) != nil ||
		(completion.Status != AlertDeliveryAccepted && completion.Status != AlertDeliveryUnknown) {
		return ErrInvalidAlertDeliveryHistory
	}
	return nil
}

func ValidateAlertDeliveryHistory(items []AlertDeliveryHistoryItem, limit int) error {
	limit = ClampAlertDeliveryHistoryLimit(limit)
	if len(items) > limit {
		return ErrInvalidAlertDeliveryHistory
	}
	seen := make(map[string]struct{}, len(items))
	for i, item := range items {
		if !validFindingUUID(item.ID) || item.ID != strings.ToLower(item.ID) ||
			!validFindingUUID(item.FindingID) || item.FindingID != strings.ToLower(item.FindingID) ||
			(item.Kind != AlertChannelTelegram && item.Kind != AlertChannelWebhook && item.Kind != AlertChannelEmail) ||
			(item.Status != AlertDeliveryRunning && item.Status != AlertDeliveryAccepted && item.Status != AlertDeliveryUnknown) ||
			item.AttemptedAt.IsZero() ||
			(item.Status == AlertDeliveryRunning && item.CompletedAt != nil) ||
			(item.Status == AlertDeliveryAccepted && item.CompletedAt == nil) ||
			(item.CompletedAt != nil && item.CompletedAt.Before(item.AttemptedAt)) ||
			(item.RetryOfID != "" && (!validFindingUUID(item.RetryOfID) ||
				item.RetryOfID != strings.ToLower(item.RetryOfID))) ||
			(item.RetryAvailable && (item.Status != AlertDeliveryUnknown || item.RetryPayloadUntil == nil)) ||
			(item.RetryPayloadUntil != nil && item.Status != AlertDeliveryUnknown) {
			return ErrInvalidAlertDeliveryHistory
		}
		if _, ok := seen[item.ID]; ok {
			return ErrInvalidAlertDeliveryHistory
		}
		seen[item.ID] = struct{}{}
		if i > 0 {
			previous := items[i-1]
			if item.AttemptedAt.After(previous.AttemptedAt) ||
				item.AttemptedAt.Equal(previous.AttemptedAt) && item.ID >= previous.ID {
				return ErrInvalidAlertDeliveryHistory
			}
		}
	}
	return nil
}
