package storage

import (
	"context"
	"errors"
	"time"
)

const (
	AlertOutboxPrepared      = "prepared"
	AlertOutboxQueued        = "queued"
	AlertOutboxMaterializing = "materializing"
	AlertOutboxRunning       = "running"
	AlertOutboxAccepted      = "accepted"
	AlertOutboxUnknown       = "unknown"
	AlertOutboxUnavailable   = "unavailable"

	MaxAlertOutboxCiphertextBytes = 8192
	AlertOutboxNonceBytes         = 12
	AlertOutboxKeyIdentityBytes   = 32
	AlertOutboxPayloadTTL         = 7 * 24 * time.Hour
)

var (
	ErrInvalidAlertDeliveryOutbox = errors.New("storage: invalid alert delivery outbox")
	ErrAlertDeliveryRetryConflict = errors.New("storage: alert delivery retry conflict")
	ErrAlertDeliveryRetryNotFound = errors.New("storage: alert delivery retry not found")
	ErrAlertDeliveryRetryExpired  = errors.New("storage: alert delivery retry payload expired")
	ErrAlertDeliveryRetryActor    = errors.New("storage: alert delivery retry actor unauthorized")
	ErrAlertOutboxKeyState        = errors.New("storage: alert outbox key state invalid")
	ErrAlertOutboxKeyRetirement   = errors.New("storage: alert outbox previous key still required")
)

// AlertDeliveryPayload 是 Worker 在首次外发前保存的短期密文。正文不进入管理 API。
type AlertDeliveryPayload struct {
	AlertDeliveryAttempt
	Ciphertext  []byte
	Nonce       []byte
	KeyIdentity []byte
	ExpiresAt   time.Time
}

// AlertDeliveryRetryInput 只包含人工确认所需的固定身份；不接收正文或凭据。
type AlertDeliveryRetryInput struct {
	RequestID       string
	OrgID           string
	ActorUserID     string
	SourceAttemptID string
}

// AlertDeliveryRetry 是 API 可见的无秘密一次性请求状态。
type AlertDeliveryRetry struct {
	RequestID       string     `json:"request_id"`
	SourceAttemptID string     `json:"source_attempt_id"`
	AttemptID       string     `json:"attempt_id"`
	Kind            string     `json:"kind"`
	Status          string     `json:"status"`
	RequestedAt     time.Time  `json:"requested_at"`
	ClaimedAt       *time.Time `json:"claimed_at,omitempty"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
}

// AlertDeliveryRetryClaim 只在 Worker 内部出现，携带来源密文供独立 AEAD 边界解密。
type AlertDeliveryRetryClaim struct {
	AlertDeliveryRetry
	OrgID       string
	FindingID   string
	Ciphertext  []byte
	Nonce       []byte
	KeyIdentity []byte
	ExpiresAt   time.Time
}

// AlertOutboxKeyStatus 是 Worker-only 轮换状态的无秘密聚合投影。
type AlertOutboxKeyStatus struct {
	Phase                     string
	UnexpiredPreviousPayloads int64
	RetirementReady           bool
}

type AlertDeliveryOutboxWriter interface {
	PrepareAlertDeliveryPayload(context.Context, AlertDeliveryPayload) error
	CompleteAlertDeliveryPayload(context.Context, string, string) error
}

type AlertDeliveryRetryAPIStore interface {
	CreateAlertDeliveryRetry(context.Context, AlertDeliveryRetryInput) (AlertDeliveryRetry, error)
	GetAlertDeliveryRetry(context.Context, string, string) (AlertDeliveryRetry, error)
}

type AlertDeliveryRetryWorkerStore interface {
	ClaimAlertDeliveryRetry(context.Context) (AlertDeliveryRetryClaim, bool, error)
	MarkAlertDeliveryRetryUnavailable(context.Context, string) error
	StartAlertDeliveryRetry(context.Context, AlertDeliveryPayload, string) error
	CompleteAlertDeliveryRetry(context.Context, string, string) error
}

type AlertDeliveryOutboxRetentionStore interface {
	SweepAlertDeliveryOutbox(context.Context) (int64, error)
}

type AlertOutboxKeyStore interface {
	ReconcileAlertOutboxKeys(context.Context, []byte, []byte) (AlertOutboxKeyStatus, error)
	GetAlertOutboxKeyStatus(context.Context, []byte, []byte) (AlertOutboxKeyStatus, error)
}

func ValidateAlertDeliveryPayload(value AlertDeliveryPayload) error {
	if ValidateAlertDeliveryAttempt(value.AlertDeliveryAttempt) != nil ||
		len(value.Ciphertext) == 0 || len(value.Ciphertext) > MaxAlertOutboxCiphertextBytes ||
		len(value.Nonce) != AlertOutboxNonceBytes || len(value.KeyIdentity) != AlertOutboxKeyIdentityBytes ||
		value.ExpiresAt.IsZero() {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}

func ValidateAlertDeliveryRetryInput(value AlertDeliveryRetryInput) error {
	if !ValidLoginUUID(value.RequestID) || !ValidLoginUUID(value.OrgID) ||
		!ValidLoginUUID(value.ActorUserID) || !ValidLoginUUID(value.SourceAttemptID) {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}

func ValidateAlertDeliveryRetry(value AlertDeliveryRetry) error {
	if !ValidLoginUUID(value.RequestID) || value.AttemptID != value.RequestID ||
		!ValidLoginUUID(value.SourceAttemptID) ||
		(value.Kind != AlertChannelTelegram && value.Kind != AlertChannelWebhook && value.Kind != AlertChannelEmail) ||
		(value.Status != AlertOutboxQueued && value.Status != AlertOutboxMaterializing &&
			value.Status != AlertOutboxRunning && value.Status != AlertOutboxAccepted &&
			value.Status != AlertOutboxUnknown && value.Status != AlertOutboxUnavailable) ||
		value.RequestedAt.IsZero() ||
		(value.Status == AlertOutboxQueued && (value.ClaimedAt != nil || value.CompletedAt != nil)) ||
		(value.Status == AlertOutboxMaterializing && (value.ClaimedAt == nil || value.CompletedAt != nil)) ||
		((value.Status == AlertOutboxRunning) && (value.ClaimedAt == nil || value.CompletedAt != nil)) ||
		((value.Status == AlertOutboxAccepted || value.Status == AlertOutboxUnknown ||
			value.Status == AlertOutboxUnavailable) && value.CompletedAt == nil) {
		return ErrInvalidAlertDeliveryOutbox
	}
	if value.ClaimedAt != nil && value.ClaimedAt.Before(value.RequestedAt) ||
		value.CompletedAt != nil && value.CompletedAt.Before(value.RequestedAt) {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}

func ValidateAlertDeliveryRetryClaim(value AlertDeliveryRetryClaim) error {
	if ValidateAlertDeliveryRetry(value.AlertDeliveryRetry) != nil ||
		value.Status != AlertOutboxMaterializing || !ValidLoginUUID(value.OrgID) ||
		!ValidLoginUUID(value.FindingID) || len(value.Ciphertext) == 0 ||
		len(value.Ciphertext) > MaxAlertOutboxCiphertextBytes || len(value.Nonce) != AlertOutboxNonceBytes ||
		len(value.KeyIdentity) != AlertOutboxKeyIdentityBytes ||
		value.ExpiresAt.IsZero() {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}
