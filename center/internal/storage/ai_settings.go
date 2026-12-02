package storage

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxAIProviderBytes         = 16
	MaxAIModelBytes            = 128
	MaxAIEndpointBytes         = 2048
	MaxAIKeyCiphertext         = 16 << 10
	MaxAIKeyNonceBytes         = 32
	MaxAISettingsVersion int64 = 2147483647
)

var (
	ErrInvalidAISettings           = errors.New("storage: invalid ai settings")
	ErrAISettingsVersionConflict   = errors.New("storage: ai settings version conflict")
	ErrAISettingsActorUnauthorized = errors.New("storage: ai settings actor unauthorized")
)

// AISettings 是按组织持久化的模型配置。EncryptedAPIKey/KeyNonce 只在受信的
// 加解密服务与 PostgreSQL 之间流动，管理 API 的响应类型不得包含这两个字段。
type AISettings struct {
	OrgID           string
	Enabled         bool
	Provider        string
	Model           string
	Endpoint        string
	EncryptedAPIKey []byte
	KeyNonce        []byte
	Version         int64
	UpdatedAt       time.Time
}

type AISettingsWrite struct {
	Settings        AISettings
	ReplaceAPIKey   bool
	ActorUserID     string
	ExpectedVersion int64
}

type AISettingsStore interface {
	GetAISettings(ctx context.Context, orgID string) (AISettings, error)
	UpsertAISettings(ctx context.Context, in AISettingsWrite) (AISettings, error)
}

func ValidateAISettings(value AISettings) error {
	if !ValidLoginUUID(value.OrgID) || !validAIText(value.Provider, MaxAIProviderBytes, false) ||
		!validAIText(value.Model, MaxAIModelBytes, true) || !validAIText(value.Endpoint, MaxAIEndpointBytes, true) ||
		len(value.EncryptedAPIKey) > MaxAIKeyCiphertext || len(value.KeyNonce) > MaxAIKeyNonceBytes ||
		value.Version < 0 || value.Version > MaxAISettingsVersion ||
		(len(value.EncryptedAPIKey) == 0) != (len(value.KeyNonce) == 0) {
		return ErrInvalidAISettings
	}
	switch value.Provider {
	case "none", "deepseek", "anthropic", "local":
	default:
		return ErrInvalidAISettings
	}
	if value.Enabled && value.Provider == "none" {
		return ErrInvalidAISettings
	}
	if !value.UpdatedAt.IsZero() {
		if _, err := value.UpdatedAt.MarshalJSON(); err != nil {
			return ErrInvalidAISettings
		}
	}
	return nil
}

func validAIText(value string, maxBytes int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maxBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
