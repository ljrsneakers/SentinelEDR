package aiconfig

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

type connectionProbeProvider struct {
	namePanic bool
	complete  func(context.Context, string, string) (string, error)
}

func (p connectionProbeProvider) Name() string {
	if p.namePanic {
		panic("provider-identity-secret")
	}
	return "probe"
}
func (connectionProbeProvider) Model() string { return "probe-model" }
func (p connectionProbeProvider) Complete(ctx context.Context, system, user string) (string, error) {
	return p.complete(ctx, system, user)
}

func echoConnectionNonce(_ context.Context, _, user string) (string, error) {
	const prefix = "Return exactly this token: "
	if !strings.HasPrefix(user, prefix) {
		return "", errors.New("unexpected prompt")
	}
	return strings.TrimPrefix(user, prefix), nil
}

func newConnectionTestService(t *testing.T, store *memorySettingsStore) *Service {
	t.Helper()
	service, err := New(store, ai.Config{Provider: "deepseek", APIKey: "environment-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	service.connectionRandomRead = strings.NewReader(strings.Repeat("n", connectionTestNonceBytes))
	return service
}

func TestConnectionUsesOnlySavedSnapshotAndMinimalProviderBudget(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "local", Model: "saved-model",
		Endpoint: "http://local-ai:8000/v1", Version: 7, UpdatedAt: testTime(),
	}}
	service := newConnectionTestService(t, store)
	service.connectionFactory = func(cfg ai.Config) (ai.Provider, error) {
		if cfg.Provider != "local" || cfg.Model != "saved-model" ||
			cfg.Endpoint != "http://local-ai:8000/v1" || cfg.APIKey != "" ||
			cfg.MaxTokens != connectionTestMaxTokens || cfg.Timeout != connectionTestTimeout {
			t.Fatalf("connection config = %#v", cfg)
		}
		return connectionProbeProvider{complete: echoConnectionNonce}, nil
	}
	result, err := service.TestConnection(context.Background(), testOrgID, 7)
	if err != nil || result.Status != "ok" || result.TestedVersion != 7 {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestConnectionRejectsFallbackDisabledStaleAndMissingKeyBeforeProvider(t *testing.T) {
	tests := []struct {
		name  string
		store *memorySettingsStore
		want  error
	}{
		{name: "environment fallback", store: &memorySettingsStore{}, want: ErrConnectionNotTestable},
		{name: "disabled", store: &memorySettingsStore{has: true, value: storage.AISettings{
			OrgID: testOrgID, Provider: "none", Version: 1,
		}}, want: ErrConnectionNotTestable},
		{name: "cloud key missing", store: &memorySettingsStore{has: true, value: storage.AISettings{
			OrgID: testOrgID, Enabled: true, Provider: "deepseek", Version: 1,
		}}, want: ErrConnectionNotTestable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := newConnectionTestService(t, tt.store)
			service.connectionFactory = func(ai.Config) (ai.Provider, error) {
				t.Fatal("provider factory called for non-testable settings")
				return nil, nil
			}
			if _, err := service.TestConnection(context.Background(), testOrgID, 1); !errors.Is(err, tt.want) {
				t.Fatalf("err=%v want=%v", err, tt.want)
			}
		})
	}

	stale := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "local", Endpoint: "http://local-ai:8000/v1", Version: 2,
	}}
	service := newConnectionTestService(t, stale)
	service.connectionFactory = func(ai.Config) (ai.Provider, error) {
		t.Fatal("provider factory called for stale version")
		return nil, nil
	}
	if _, err := service.TestConnection(context.Background(), testOrgID, 1); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale err=%v", err)
	}
}

func TestConnectionSynthesizesProviderFailuresAndRejectsUntrustedReplies(t *testing.T) {
	const secret = "provider-secret-body"
	baseStore := func() *memorySettingsStore {
		return &memorySettingsStore{has: true, value: storage.AISettings{
			OrgID: testOrgID, Enabled: true, Provider: "local", Endpoint: "http://local-ai:8000/v1", Version: 1,
		}}
	}
	tests := []struct {
		name     string
		provider connectionProbeProvider
	}{
		{name: "error", provider: connectionProbeProvider{complete: func(context.Context, string, string) (string, error) {
			return "", errors.New(secret)
		}}},
		{name: "panic", provider: connectionProbeProvider{complete: func(context.Context, string, string) (string, error) {
			panic(secret)
		}}},
		{name: "identity panic", provider: connectionProbeProvider{namePanic: true, complete: echoConnectionNonce}},
		{name: "wrong reply", provider: connectionProbeProvider{complete: func(context.Context, string, string) (string, error) {
			return secret, nil
		}}},
		{name: "invalid utf8 reply", provider: connectionProbeProvider{complete: func(context.Context, string, string) (string, error) {
			return string([]byte{0xff, 0xfe}), nil
		}}},
		{name: "control reply", provider: connectionProbeProvider{complete: func(_ context.Context, _, user string) (string, error) {
			return strings.TrimPrefix(user, "Return exactly this token: ") + "\x00", nil
		}}},
		{name: "oversized reply", provider: connectionProbeProvider{complete: func(context.Context, string, string) (string, error) {
			return strings.Repeat("x", connectionTestMaxReplyBytes+1), nil
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := newConnectionTestService(t, baseStore())
			service.connectionFactory = func(ai.Config) (ai.Provider, error) { return tt.provider, nil }
			_, err := service.TestConnection(context.Background(), testOrgID, 1)
			if !errors.Is(err, ErrConnectionFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestConnectionSynthesizesFactoryAndRandomReaderPanics(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "local", Endpoint: "http://local-ai:8000/v1", Version: 1,
	}}
	service := newConnectionTestService(t, store)
	service.connectionFactory = func(ai.Config) (ai.Provider, error) { panic("factory-secret") }
	if _, err := service.TestConnection(context.Background(), testOrgID, 1); !errors.Is(err, ErrConnectionFailed) {
		t.Fatalf("factory panic err=%v", err)
	}

	service = newConnectionTestService(t, store)
	service.connectionFactory = func(ai.Config) (ai.Provider, error) {
		return connectionProbeProvider{complete: echoConnectionNonce}, nil
	}
	service.connectionRandomRead = panicReader{}
	if _, err := service.TestConnection(context.Background(), testOrgID, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("random panic err=%v", err)
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("random-reader-secret") }

func TestConnectionDetectsSettingsChangeAfterProviderSuccess(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "local", Endpoint: "http://local-ai:8000/v1", Version: 3,
	}}
	service := newConnectionTestService(t, store)
	service.connectionFactory = func(ai.Config) (ai.Provider, error) {
		return connectionProbeProvider{complete: func(ctx context.Context, system, user string) (string, error) {
			store.mu.Lock()
			store.value.Version = 4
			store.value.Model = "new-model"
			store.mu.Unlock()
			return echoConnectionNonce(ctx, system, user)
		}}, nil
	}
	if _, err := service.TestConnection(context.Background(), testOrgID, 3); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("err=%v want version conflict", err)
	}
}

func TestConnectionHonorsHardDeadline(t *testing.T) {
	store := &memorySettingsStore{has: true, value: storage.AISettings{
		OrgID: testOrgID, Enabled: true, Provider: "local", Endpoint: "http://local-ai:8000/v1", Version: 1,
	}}
	service := newConnectionTestService(t, store)
	service.connectionFactory = func(ai.Config) (ai.Provider, error) {
		return connectionProbeProvider{complete: func(ctx context.Context, _, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if _, err := service.TestConnection(ctx, testOrgID, 1); !errors.Is(err, ErrConnectionFailed) {
		t.Fatalf("err=%v want connection failed", err)
	}
}
