package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/alerting/outbox"
	"github.com/sentineledr/center/internal/storage"
)

const (
	retryOrgID     = "11111111-1111-4111-8111-111111111111"
	retryFindingID = "22222222-2222-4222-8222-222222222222"
	retrySourceID  = "33333333-3333-4333-8333-333333333333"
	retryRequestID = "44444444-4444-4444-8444-444444444444"
)

type retryWorkerStore struct {
	sourcePayload storage.AlertDeliveryPayload
	claim         storage.AlertDeliveryRetryClaim
	claimed       bool
	claimCalls    int
	started       int
	completed     int
	status        string
	unavailable   int
	panicClaim    bool
	panicComplete bool
}

func (s *retryWorkerStore) PrepareAlertDeliveryPayload(_ context.Context, payload storage.AlertDeliveryPayload) error {
	s.sourcePayload = payload
	return nil
}

func (s *retryWorkerStore) CompleteAlertDeliveryPayload(context.Context, string, string) error {
	return nil
}

func (s *retryWorkerStore) ClaimAlertDeliveryRetry(context.Context) (storage.AlertDeliveryRetryClaim, bool, error) {
	s.claimCalls++
	if s.panicClaim {
		panic("claim-secret")
	}
	if s.claimed {
		return storage.AlertDeliveryRetryClaim{}, false, nil
	}
	s.claimed = true
	return s.claim, true, nil
}

func (s *retryWorkerStore) MarkAlertDeliveryRetryUnavailable(context.Context, string) error {
	s.unavailable++
	return nil
}

func (s *retryWorkerStore) StartAlertDeliveryRetry(_ context.Context, payload storage.AlertDeliveryPayload,
	sourceAttemptID string,
) error {
	if sourceAttemptID != retrySourceID || payload.ID != retryRequestID {
		return errors.New("bad identity")
	}
	s.started++
	return nil
}

func (s *retryWorkerStore) CompleteAlertDeliveryRetry(_ context.Context, _ string, status string) error {
	if s.panicComplete {
		panic("complete-secret")
	}
	s.completed++
	s.status = status
	return nil
}

type retrySender struct {
	calls  int
	orgID  string
	text   string
	err    error
	panicV any
}

func (s *retrySender) Send(context.Context, string) error { return errors.New("unscoped") }

func (s *retrySender) SendForOrg(_ context.Context, orgID, text string) error {
	s.calls++
	s.orgID, s.text = orgID, text
	if s.panicV != nil {
		panic(s.panicV)
	}
	return s.err
}

func preparedRetryWorker(t *testing.T) (*retryWorkerStore, *outbox.Service) {
	t.Helper()
	store := &retryWorkerStore{}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	service, err := outbox.New(store, key)
	if err != nil {
		t.Fatal(err)
	}
	attempt := storage.AlertDeliveryAttempt{ID: retrySourceID, OrgID: retryOrgID,
		FindingID: retryFindingID, Kind: storage.AlertChannelTelegram}
	if err := service.Prepare(context.Background(), attempt, "retry body sentinel"); err != nil {
		t.Fatal(err)
	}
	requested := time.Now().UTC().Add(-time.Second)
	claimed := requested.Add(time.Millisecond)
	store.claim = storage.AlertDeliveryRetryClaim{
		AlertDeliveryRetry: storage.AlertDeliveryRetry{RequestID: retryRequestID,
			SourceAttemptID: retrySourceID, AttemptID: retryRequestID,
			Kind: storage.AlertChannelTelegram, Status: storage.AlertOutboxMaterializing,
			RequestedAt: requested, ClaimedAt: &claimed},
		OrgID: retryOrgID, FindingID: retryFindingID,
		Ciphertext: store.sourcePayload.Ciphertext, Nonce: store.sourcePayload.Nonce,
		KeyIdentity: store.sourcePayload.KeyIdentity, ExpiresAt: store.sourcePayload.ExpiresAt,
	}
	return store, service
}

func TestProcessAlertDeliveryRetrySendsExactlyOnceAndCompletesAccepted(t *testing.T) {
	store, service := preparedRetryWorker(t)
	sender := &retrySender{}
	processAlertDeliveryRetry(context.Background(), store, service,
		map[string]alertDeliveryRetrySender{storage.AlertChannelTelegram: sender},
		time.Second, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	processAlertDeliveryRetry(context.Background(), store, service,
		map[string]alertDeliveryRetrySender{storage.AlertChannelTelegram: sender},
		time.Second, slog.Default())
	if sender.calls != 1 || sender.orgID != retryOrgID || sender.text != "retry body sentinel" ||
		store.started != 1 || store.completed != 1 || store.status != storage.AlertDeliveryAccepted ||
		store.claimCalls != 2 {
		t.Fatalf("sender=%+v store=%+v", sender, store)
	}
}

func TestProcessAlertDeliveryRetryPanicIsUnknownAndSecretFree(t *testing.T) {
	store, service := preparedRetryWorker(t)
	sender := &retrySender{panicV: "sender-panic-secret"}
	var logs bytes.Buffer
	processAlertDeliveryRetry(context.Background(), store, service,
		map[string]alertDeliveryRetrySender{storage.AlertChannelTelegram: sender},
		time.Second, slog.New(slog.NewTextHandler(&logs, nil)))
	if sender.calls != 1 || store.status != storage.AlertDeliveryUnknown ||
		strings.Contains(logs.String(), "sender-panic-secret") ||
		strings.Contains(logs.String(), "retry body sentinel") {
		t.Fatalf("status=%q logs=%q", store.status, logs.String())
	}
}

func TestProcessAlertDeliveryRetryMissingSenderStopsBeforeAttempt(t *testing.T) {
	store, service := preparedRetryWorker(t)
	processAlertDeliveryRetry(context.Background(), store, service, nil, time.Second, slog.Default())
	if store.unavailable != 1 || store.started != 0 || store.completed != 0 {
		t.Fatalf("store=%+v", store)
	}
}

func TestProcessAlertDeliveryRetryClaimPanicIsolated(t *testing.T) {
	store, service := preparedRetryWorker(t)
	store.panicClaim = true
	var logs bytes.Buffer
	processAlertDeliveryRetry(context.Background(), store, service, nil, time.Second,
		slog.New(slog.NewTextHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "alert delivery retry claim failed") ||
		strings.Contains(logs.String(), "claim-secret") {
		t.Fatalf("logs=%q", logs.String())
	}
}
