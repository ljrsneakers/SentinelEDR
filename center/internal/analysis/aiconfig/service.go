package aiconfig

// Package aiconfig 把按组织持久化的 AI 设置、密钥加密与运行期 Provider 解析收敛在
// 同一边界。密钥只以明文短暂存在于本进程内存，数据库与管理 API 均不返回原文。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

const (
	MaxAPIKeyBytes = 4096
	cacheTTL       = 5 * time.Second
)

var (
	ErrUnavailable       = errors.New("ai settings unavailable")
	ErrInvalid           = errors.New("ai settings invalid")
	ErrVersionConflict   = errors.New("ai settings version conflict")
	ErrActorUnauthorized = errors.New("ai settings actor unauthorized")
)

type View struct {
	Enabled   bool      `json:"enabled"`
	Provider  string    `json:"provider"`
	Model     string    `json:"model"`
	Endpoint  string    `json:"endpoint"`
	HasAPIKey bool      `json:"has_api_key"`
	Source    string    `json:"source"`
	Version   int64     `json:"version"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// Update 中 APIKey=nil 表示保留当前密钥，非 nil 空串表示明确清除，非空表示替换。
type Update struct {
	Enabled         bool
	Provider        string
	Model           string
	Endpoint        string
	APIKey          *string
	ExpectedVersion int64
}

type cacheEntry struct {
	provider ai.Provider
	expires  time.Time
}

type Service struct {
	store                storage.AISettingsStore
	fallback             ai.Config
	aead                 cipher.AEAD
	connectionFactory    func(ai.Config) (ai.Provider, error)
	connectionRandomRead io.Reader
	mu                   sync.Mutex
	cache                map[string]cacheEntry
	now                  func() time.Time
}

func New(store storage.AISettingsStore, fallback ai.Config, encodedMasterKey string) (*Service, error) {
	if store == nil {
		return nil, ErrUnavailable
	}
	var aead cipher.AEAD
	if strings.TrimSpace(encodedMasterKey) != "" {
		key, err := base64.RawURLEncoding.DecodeString(encodedMasterKey)
		if err != nil || len(key) != 32 {
			return nil, ErrInvalid
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, ErrInvalid
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, ErrInvalid
		}
	}
	return &Service{store: store, fallback: fallback, aead: aead, connectionFactory: ai.NewProvider,
		connectionRandomRead: rand.Reader, cache: make(map[string]cacheEntry), now: time.Now}, nil
}

func (s *Service) Settings(ctx context.Context, orgID string) (View, error) {
	value, err := s.store.GetAISettings(ctx, orgID)
	if errors.Is(err, storage.ErrNotFound) {
		return fallbackView(s.fallback), nil
	}
	if err != nil || storage.ValidateAISettings(value) != nil {
		return View{}, ErrUnavailable
	}
	return viewFromStored(value), nil
}

func (s *Service) Update(ctx context.Context, orgID, actorUserID string, update Update) (View, error) {
	if !storage.ValidLoginUUID(orgID) || !storage.ValidLoginUUID(actorUserID) ||
		update.ExpectedVersion < 0 || update.ExpectedVersion >= storage.MaxAISettingsVersion {
		return View{}, ErrInvalid
	}
	update.Provider = strings.ToLower(strings.TrimSpace(update.Provider))
	update.Model = strings.TrimSpace(update.Model)
	update.Endpoint = strings.TrimSpace(update.Endpoint)
	if update.Provider == "" {
		update.Provider = "none"
	}
	base := storage.AISettings{OrgID: orgID, Enabled: update.Enabled, Provider: update.Provider,
		Model: update.Model, Endpoint: update.Endpoint}
	if storage.ValidateAISettings(base) != nil {
		return View{}, ErrInvalid
	}

	apiKey := ""
	replaceKey := update.APIKey != nil
	var current storage.AISettings
	currentExists := false
	if update.ExpectedVersion > 0 || update.APIKey == nil {
		stored, err := s.store.GetAISettings(ctx, orgID)
		switch {
		case err == nil:
			current = stored
			currentExists = true
		case errors.Is(err, storage.ErrNotFound):
		default:
			return View{}, ErrUnavailable
		}
		if currentExists != (update.ExpectedVersion > 0) ||
			currentExists && current.Version != update.ExpectedVersion {
			return View{}, ErrVersionConflict
		}
	}
	if update.APIKey != nil {
		apiKey = *update.APIKey
		if !validAPIKey(apiKey, true) {
			return View{}, ErrInvalid
		}
	} else if currentExists {
		// 租户行只使用自己存储的密钥。operator 的环境 fallback 密钥仅由 ProviderFor 的
		// 无记录分支提供（且只与 fallback 端点配对），绝不复制进租户可控、可变的行——
		// 否则租户管理员首写省略 api_key 即可把这把共享密钥种入自己的行，再改 endpoint
		// 指向自控端点，经 /settings/ai/test 或后续 Analyze 以 Bearer 外泄。
		if update.Enabled && len(current.EncryptedAPIKey) > 0 {
			var err error
			apiKey, err = s.decrypt(current)
			if err != nil {
				return View{}, ErrUnavailable
			}
		}
	}
	if update.Enabled {
		if requiresAPIKey(update.Provider) {
			if update.APIKey == nil && currentExists && len(current.EncryptedAPIKey) == 0 {
				return View{}, ErrInvalid
			}
			if apiKey == "" {
				return View{}, ErrInvalid
			}
		}
		provider, err := ai.NewProvider(ai.Config{Provider: update.Provider, Model: update.Model,
			Endpoint: update.Endpoint, APIKey: apiKey, MaxTokens: 1024, Timeout: 60 * time.Second})
		if err != nil || provider == nil {
			return View{}, ErrInvalid
		}
	}
	if replaceKey && apiKey != "" {
		ciphertext, nonce, err := s.encrypt(orgID, apiKey)
		if err != nil {
			return View{}, ErrUnavailable
		}
		base.EncryptedAPIKey = ciphertext
		base.KeyNonce = nonce
	}
	result, err := s.store.UpsertAISettings(ctx, storage.AISettingsWrite{
		Settings: base, ReplaceAPIKey: replaceKey, ActorUserID: actorUserID,
		ExpectedVersion: update.ExpectedVersion,
	})
	if errors.Is(err, storage.ErrAISettingsVersionConflict) {
		return View{}, ErrVersionConflict
	}
	if errors.Is(err, storage.ErrAISettingsActorUnauthorized) {
		return View{}, ErrActorUnauthorized
	}
	if err != nil || storage.ValidateAISettings(result) != nil {
		return View{}, ErrUnavailable
	}
	s.invalidate(orgID)
	return viewFromStored(result), nil
}

// ProviderFor 实现 ai.ProviderResolver。数据库没有记录时保留环境变量兼容；已有记录
// 则以数据库为唯一来源，显式 disabled 不会被环境变量重新打开。
func (s *Service) ProviderFor(ctx context.Context, orgID string) (ai.Provider, error) {
	if !storage.ValidLoginUUID(orgID) {
		return nil, ErrInvalid
	}
	now := s.now()
	s.mu.Lock()
	entry, ok := s.cache[orgID]
	s.mu.Unlock()
	if ok && now.Before(entry.expires) {
		return entry.provider, nil
	}
	value, err := s.store.GetAISettings(ctx, orgID)
	var cfg ai.Config
	switch {
	case errors.Is(err, storage.ErrNotFound):
		cfg = s.fallback
	case err != nil:
		return nil, ErrUnavailable
	case !value.Enabled:
		s.remember(orgID, nil, now)
		return nil, nil
	default:
		key, decryptErr := s.decrypt(value)
		if decryptErr != nil {
			return nil, ErrUnavailable
		}
		if requiresAPIKey(value.Provider) && key == "" {
			return nil, ErrInvalid
		}
		cfg = ai.Config{Provider: value.Provider, Model: value.Model, Endpoint: value.Endpoint,
			APIKey: key, MaxTokens: 1024, Timeout: 60 * time.Second}
	}
	provider, err := ai.NewProvider(cfg)
	if err != nil {
		return nil, ErrInvalid
	}
	s.remember(orgID, provider, now)
	return provider, nil
}

func (s *Service) encrypt(orgID, plain string) ([]byte, []byte, error) {
	if s.aead == nil || !validAPIKey(plain, false) {
		return nil, nil, ErrUnavailable
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, ErrUnavailable
	}
	return s.aead.Seal(nil, nonce, []byte(plain), []byte(orgID)), nonce, nil
}

func (s *Service) decrypt(value storage.AISettings) (string, error) {
	if len(value.EncryptedAPIKey) == 0 {
		return "", nil
	}
	if s.aead == nil || len(value.KeyNonce) != s.aead.NonceSize() {
		return "", ErrUnavailable
	}
	plain, err := s.aead.Open(nil, value.KeyNonce, value.EncryptedAPIKey, []byte(value.OrgID))
	if err != nil || !validAPIKey(string(plain), false) {
		return "", ErrUnavailable
	}
	return string(plain), nil
}

func (s *Service) remember(orgID string, provider ai.Provider, now time.Time) {
	s.mu.Lock()
	s.cache[orgID] = cacheEntry{provider: provider, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
}

func (s *Service) invalidate(orgID string) {
	s.mu.Lock()
	delete(s.cache, orgID)
	s.mu.Unlock()
}

func viewFromStored(value storage.AISettings) View {
	return View{Enabled: value.Enabled, Provider: value.Provider, Model: value.Model,
		Endpoint: value.Endpoint, HasAPIKey: len(value.EncryptedAPIKey) > 0, Source: "database",
		Version: value.Version, UpdatedAt: value.UpdatedAt}
}

func fallbackView(cfg ai.Config) View {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" || provider == "disabled" {
		provider = "none"
	}
	return View{Enabled: provider != "none", Provider: provider, Model: strings.TrimSpace(cfg.Model),
		Endpoint: strings.TrimSpace(cfg.Endpoint), HasAPIKey: cfg.APIKey != "", Source: "environment", Version: 0}
}

func validAPIKey(value string, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) > MaxAPIKeyBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func requiresAPIKey(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "deepseek", "anthropic":
		return true
	default:
		return false
	}
}
