package aiconfig

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

const (
	connectionTestMaxTokens     = 16
	connectionTestTimeout       = 15 * time.Second
	connectionTestNonceBytes    = 18
	connectionTestMaxReplyBytes = 128
)

var (
	ErrConnectionNotTestable = errors.New("ai saved settings are not testable")
	ErrConnectionFailed      = errors.New("ai connection test failed")
)

type ConnectionTestResult struct {
	Status        string `json:"status"`
	TestedVersion int64  `json:"tested_version"`
}

// TestConnection 只测试一次冻结的数据库配置。调用方不给 endpoint/model/key/prompt，
// 因而这个入口不能把任意浏览器输入升级为新的外发能力。模型正文只用于核对随机 nonce，
// 绝不返回给管理 API；完成后再次读取并比较完整设置，避免并发更新后误报新版本成功。
func (s *Service) TestConnection(ctx context.Context, orgID string, expectedVersion int64) (ConnectionTestResult, error) {
	if ctx == nil || !storage.ValidLoginUUID(orgID) || expectedVersion <= 0 ||
		expectedVersion > storage.MaxAISettingsVersion {
		return ConnectionTestResult{}, ErrInvalid
	}
	snapshot, err := s.store.GetAISettings(ctx, orgID)
	if errors.Is(err, storage.ErrNotFound) {
		return ConnectionTestResult{}, ErrConnectionNotTestable
	}
	if err != nil || storage.ValidateAISettings(snapshot) != nil {
		return ConnectionTestResult{}, ErrUnavailable
	}
	if snapshot.Version != expectedVersion {
		return ConnectionTestResult{}, ErrVersionConflict
	}
	if !snapshot.Enabled || snapshot.Provider == "none" || snapshot.Version == 0 {
		return ConnectionTestResult{}, ErrConnectionNotTestable
	}

	key, err := s.decrypt(snapshot)
	if err != nil {
		return ConnectionTestResult{}, ErrUnavailable
	}
	if requiresAPIKey(snapshot.Provider) && key == "" {
		return ConnectionTestResult{}, ErrConnectionNotTestable
	}
	provider, err := s.buildConnectionProvider(ai.Config{
		Provider: snapshot.Provider, Model: snapshot.Model, Endpoint: snapshot.Endpoint, APIKey: key,
		MaxTokens: connectionTestMaxTokens, Timeout: connectionTestTimeout,
	})
	if err == ErrConnectionFailed {
		return ConnectionTestResult{}, ErrConnectionFailed
	}
	if err != nil || provider == nil {
		return ConnectionTestResult{}, ErrConnectionNotTestable
	}

	nonce, err := s.connectionNonce()
	if err != nil {
		return ConnectionTestResult{}, ErrUnavailable
	}
	probeCtx, cancel := context.WithTimeout(ctx, connectionTestTimeout)
	defer cancel()
	raw, _, err := ai.CompleteProvider(probeCtx, provider,
		"You are a connectivity probe. Return only the exact token supplied by the user.",
		"Return exactly this token: "+nonce)
	if err != nil || len(raw) > connectionTestMaxReplyBytes || !utf8.ValidString(raw) ||
		strings.TrimSpace(raw) != nonce {
		return ConnectionTestResult{}, ErrConnectionFailed
	}

	current, err := s.store.GetAISettings(ctx, orgID)
	if err != nil || storage.ValidateAISettings(current) != nil {
		return ConnectionTestResult{}, ErrUnavailable
	}
	if !sameConnectionSnapshot(snapshot, current) {
		return ConnectionTestResult{}, ErrVersionConflict
	}
	return ConnectionTestResult{Status: "ok", TestedVersion: snapshot.Version}, nil
}

func (s *Service) buildConnectionProvider(cfg ai.Config) (provider ai.Provider, err error) {
	defer func() {
		if recover() != nil {
			provider = nil
			err = ErrConnectionFailed
		}
	}()
	if s.connectionFactory == nil {
		return nil, ErrConnectionFailed
	}
	return s.connectionFactory(cfg)
}

func (s *Service) connectionNonce() (nonce string, err error) {
	defer func() {
		if recover() != nil {
			nonce = ""
			err = ErrUnavailable
		}
	}()
	reader := s.connectionRandomRead
	if reader == nil {
		reader = rand.Reader
	}
	raw := make([]byte, connectionTestNonceBytes)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func sameConnectionSnapshot(a, b storage.AISettings) bool {
	return a.OrgID == b.OrgID && a.Enabled == b.Enabled && a.Provider == b.Provider &&
		a.Model == b.Model && a.Endpoint == b.Endpoint && a.Version == b.Version &&
		bytes.Equal(a.EncryptedAPIKey, b.EncryptedAPIKey) && bytes.Equal(a.KeyNonce, b.KeyNonce)
}
