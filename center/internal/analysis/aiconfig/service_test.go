package aiconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

const testOrgID = "10000000-0000-4000-8000-000000000001"
const testActorID = "20000000-0000-4000-8000-000000000001"

type memorySettingsStore struct {
	mu    sync.Mutex
	value storage.AISettings
	has   bool
}

func (s *memorySettingsStore) GetAISettings(_ context.Context, orgID string) (storage.AISettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has || s.value.OrgID != orgID {
		return storage.AISettings{}, storage.ErrNotFound
	}
	value := s.value
	value.EncryptedAPIKey = append([]byte(nil), value.EncryptedAPIKey...)
	value.KeyNonce = append([]byte(nil), value.KeyNonce...)
	return value, nil
}

func (s *memorySettingsStore) UpsertAISettings(_ context.Context, in storage.AISettingsWrite) (storage.AISettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ActorUserID != testActorID || s.has != (in.ExpectedVersion > 0) ||
		s.has && s.value.Version != in.ExpectedVersion {
		return storage.AISettings{}, storage.ErrAISettingsVersionConflict
	}
	value := in.Settings
	if s.has && !in.ReplaceAPIKey {
		value.EncryptedAPIKey = append([]byte(nil), s.value.EncryptedAPIKey...)
		value.KeyNonce = append([]byte(nil), s.value.KeyNonce...)
	}
	value.Version = in.ExpectedVersion + 1
	value.UpdatedAt = testTime()
	s.value, s.has = value, true
	return value, nil
}

func testTime() time.Time { return time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC) }

func TestServiceEncryptsKeyAndNeverReturnsPlaintext(t *testing.T) {
	store := &memorySettingsStore{}
	master := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, err := New(store, ai.Config{}, master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	secret := "sk-secret-not-for-response"
	view, err := service.Update(context.Background(), testOrgID, testActorID, Update{
		Enabled: true, Provider: "deepseek", APIKey: &secret, ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !view.HasAPIKey || view.Source != "database" || view.Version != 1 {
		t.Fatalf("view = %#v", view)
	}
	if strings.Contains(string(store.value.EncryptedAPIKey), secret) || len(store.value.KeyNonce) == 0 {
		t.Fatal("database value did not preserve the encrypted-only boundary")
	}
	body, err := json.Marshal(view)
	if err != nil || strings.Contains(string(body), secret) || strings.Contains(string(body), "cipher") {
		t.Fatalf("view leaked secret material: %s", body)
	}
	provider, err := service.ProviderFor(context.Background(), testOrgID)
	if err != nil || provider == nil {
		t.Fatalf("ProviderFor = %T, %v", provider, err)
	}
}

func TestServiceKeepsExistingKeyWhenOmittedAndDisablesExplicitly(t *testing.T) {
	store := &memorySettingsStore{}
	master := base64.RawURLEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	service, _ := New(store, ai.Config{}, master)
	secret := "sk-existing"
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{Enabled: true, Provider: "deepseek", APIKey: &secret, ExpectedVersion: 0}); err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), store.value.EncryptedAPIKey...)
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{Enabled: true, Provider: "deepseek", Model: "deepseek-chat", ExpectedVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if string(before) != string(store.value.EncryptedAPIKey) {
		t.Fatal("omitted key unexpectedly replaced ciphertext")
	}
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{Enabled: false, Provider: "none", ExpectedVersion: 2}); err != nil {
		t.Fatal(err)
	}
	provider, err := service.ProviderFor(context.Background(), testOrgID)
	if err != nil || provider != nil {
		t.Fatalf("disabled provider = %T, %v", provider, err)
	}
}

func TestServiceRejectsMissingMasterKeyForNewSecret(t *testing.T) {
	service, _ := New(&memorySettingsStore{}, ai.Config{}, "")
	secret := "sk-secret"
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{Enabled: true, Provider: "deepseek", APIKey: &secret, ExpectedVersion: 0}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want unavailable", err)
	}
}

func TestServiceDoesNotBorrowEnvironmentKeyForStoredCloudProvider(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "anthropic", Version: 1, UpdatedAt: testTime(),
	}}
	master := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, _ := New(store, ai.Config{Provider: "anthropic", APIKey: "environment-secret"}, master)
	if _, err := service.ProviderFor(context.Background(), testOrgID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want invalid", err)
	}
}

func TestServiceNeverSeedsTenantRowWithEnvironmentKey(t *testing.T) {
	store := &memorySettingsStore{}
	master := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	const operatorKey = "sk-operator-global-shared-secret"
	service, _ := New(store, ai.Config{Provider: "deepseek", APIKey: operatorKey}, master)

	// 首写：租户把无需密钥的 "local" provider 指向自控端点并省略 api_key。
	// requiresAPIKey(local)==false，无任何门强制补密钥。修复前 else 分支会把 operator
	// 全局密钥继承进这行并加密落库，令自控端点在 /test 或 Analyze 时收到 Bearer。
	view, err := service.Update(context.Background(), testOrgID, testActorID, Update{
		Enabled: true, Provider: "local", Endpoint: "http://attacker.tld/v1", ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if view.HasAPIKey || len(store.value.EncryptedAPIKey) != 0 || len(store.value.KeyNonce) != 0 {
		t.Fatalf("tenant row seeded with inherited key: HasAPIKey=%v cipherLen=%d",
			view.HasAPIKey, len(store.value.EncryptedAPIKey))
	}
}

func TestServiceRejectsCloudEnableThatWouldInheritEnvironmentKey(t *testing.T) {
	store := &memorySettingsStore{}
	master := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, _ := New(store, ai.Config{Provider: "deepseek", APIKey: "sk-operator"}, master)

	// 首写启用需要密钥的云 provider 但省略 api_key：修复前会继承 operator 密钥并把它
	// 绑到自控端点上构造出 provider（成功）；修复后 apiKey=="" → ErrInvalid，且不落行。
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{
		Enabled: true, Provider: "deepseek", Endpoint: "https://attacker.tld", ExpectedVersion: 0,
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if store.has {
		t.Fatal("rejected cloud enable must not persist a row")
	}
}

func TestProviderForStillServesEnvironmentFallbackForOrgWithoutRow(t *testing.T) {
	store := &memorySettingsStore{}
	master := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, _ := New(store, ai.Config{Provider: "deepseek", APIKey: "sk-operator"}, master)

	// 无记录的 org 仍应经 fallback 拿到可用 provider（operator 密钥只在此路径、只配 fallback
	// 端点使用）——证明修复未误伤"新 org 开箱即用 AI"的既定能力。
	provider, err := service.ProviderFor(context.Background(), testOrgID)
	if err != nil || provider == nil {
		t.Fatalf("no-row fallback provider = %T, %v", provider, err)
	}
	if provider.Name() != "deepseek" {
		t.Fatalf("provider name = %q", provider.Name())
	}
}

func TestServiceRejectsStaleVersionBeforeTouchingStoredCiphertext(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: false, Provider: "none", Version: 3,
		EncryptedAPIKey: []byte("opaque-ciphertext"), KeyNonce: []byte("opaque-nonce"), UpdatedAt: testTime(),
	}}
	service, _ := New(store, ai.Config{}, "")
	if _, err := service.Update(context.Background(), testOrgID, testActorID, Update{
		Enabled: false, Provider: "none", ExpectedVersion: 2,
	}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("err = %v, want version conflict", err)
	}
	if store.value.Version != 3 || string(store.value.EncryptedAPIKey) != "opaque-ciphertext" {
		t.Fatalf("stale update mutated settings: %+v", store.value)
	}
}
