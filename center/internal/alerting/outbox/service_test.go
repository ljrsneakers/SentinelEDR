package outbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	testOrgID     = "11111111-1111-4111-8111-111111111111"
	testFindingID = "22222222-2222-4222-8222-222222222222"
	testSourceID  = "33333333-3333-4333-8333-333333333333"
	testRetryID   = "44444444-4444-4444-8444-444444444444"
)

type captureWriter struct {
	payload storage.AlertDeliveryPayload
	status  string
	err     error
}

func (w *captureWriter) PrepareAlertDeliveryPayload(_ context.Context, payload storage.AlertDeliveryPayload) error {
	w.payload = payload
	return w.err
}

func (w *captureWriter) CompleteAlertDeliveryPayload(_ context.Context, _ string, status string) error {
	w.status = status
	return w.err
}

func newTestService(t *testing.T, writer *captureWriter) *Service {
	t.Helper()
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	service, err := New(writer, key)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC) }
	service.random = zeroReader{}
	return service
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestServiceEncryptsInitialPayloadAndRekeysManualRetry(t *testing.T) {
	writer := &captureWriter{}
	service := newTestService(t, writer)
	attempt := storage.AlertDeliveryAttempt{ID: testSourceID, OrgID: testOrgID,
		FindingID: testFindingID, Kind: storage.AlertChannelTelegram}
	if err := service.Prepare(context.Background(), attempt, "bounded alert body"); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if string(writer.payload.Ciphertext) == "bounded alert body" ||
		len(writer.payload.Nonce) != storage.AlertOutboxNonceBytes {
		t.Fatalf("payload was not sealed: %+v", writer.payload)
	}
	claimed := service.now().Add(time.Second)
	claim := storage.AlertDeliveryRetryClaim{
		AlertDeliveryRetry: storage.AlertDeliveryRetry{RequestID: testRetryID,
			SourceAttemptID: testSourceID, AttemptID: testRetryID,
			Kind: storage.AlertChannelTelegram, Status: storage.AlertOutboxMaterializing,
			RequestedAt: service.now(), ClaimedAt: &claimed},
		OrgID: testOrgID, FindingID: testFindingID, Ciphertext: writer.payload.Ciphertext,
		Nonce: writer.payload.Nonce, KeyIdentity: writer.payload.KeyIdentity,
		ExpiresAt: writer.payload.ExpiresAt,
	}
	text, err := service.OpenClaim(claim)
	if err != nil || text != "bounded alert body" {
		t.Fatalf("OpenClaim=(%q,%v)", text, err)
	}
	retryPayload, err := service.SealRetry(claim, text)
	if err != nil || retryPayload.ID != testRetryID ||
		string(retryPayload.Ciphertext) == string(writer.payload.Ciphertext) {
		t.Fatalf("SealRetry=(%+v,%v)", retryPayload, err)
	}
}

func TestServiceRejectsWrongAADExpiredAndInvalidKey(t *testing.T) {
	writer := &captureWriter{}
	service := newTestService(t, writer)
	attempt := storage.AlertDeliveryAttempt{ID: testSourceID, OrgID: testOrgID,
		FindingID: testFindingID, Kind: storage.AlertChannelTelegram}
	if err := service.Prepare(context.Background(), attempt, "secret sentinel"); err != nil {
		t.Fatal(err)
	}
	claimed := service.now().Add(time.Second)
	claim := storage.AlertDeliveryRetryClaim{
		AlertDeliveryRetry: storage.AlertDeliveryRetry{RequestID: testRetryID,
			SourceAttemptID: testSourceID, AttemptID: testRetryID,
			Kind: storage.AlertChannelTelegram, Status: storage.AlertOutboxMaterializing,
			RequestedAt: service.now(), ClaimedAt: &claimed},
		OrgID: testOrgID, FindingID: "55555555-5555-4555-8555-555555555555",
		Ciphertext: writer.payload.Ciphertext, Nonce: writer.payload.Nonce,
		KeyIdentity: writer.payload.KeyIdentity, ExpiresAt: writer.payload.ExpiresAt,
	}
	if _, err := service.OpenClaim(claim); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong AAD error=%v", err)
	}
	claim.FindingID = testFindingID
	claim.ExpiresAt = service.now()
	if _, err := service.OpenClaim(claim); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired error=%v", err)
	}
	if _, err := New(writer, "not-a-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid key error=%v", err)
	}
}

func TestServiceUsesActiveForWritesAndExactIdentityForReads(t *testing.T) {
	writer := &captureWriter{}
	oldKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	newKey := base64.RawURLEncoding.EncodeToString([]byte{
		1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
		1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	})
	oldService, err := New(writer, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldService.now = func() time.Time { return time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC) }
	oldService.random = zeroReader{}
	attempt := storage.AlertDeliveryAttempt{ID: testSourceID, OrgID: testOrgID,
		FindingID: testFindingID, Kind: storage.AlertChannelTelegram}
	if err := oldService.Prepare(context.Background(), attempt, "old-key payload"); err != nil {
		t.Fatal(err)
	}
	oldPayload := writer.payload

	activeService, err := New(writer, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	activeService.now = oldService.now
	activeService.random = zeroReader{}
	claimed := activeService.now().Add(time.Second)
	claim := storage.AlertDeliveryRetryClaim{
		AlertDeliveryRetry: storage.AlertDeliveryRetry{RequestID: testRetryID,
			SourceAttemptID: testSourceID, AttemptID: testRetryID,
			Kind: storage.AlertChannelTelegram, Status: storage.AlertOutboxMaterializing,
			RequestedAt: activeService.now(), ClaimedAt: &claimed},
		OrgID: testOrgID, FindingID: testFindingID, Ciphertext: oldPayload.Ciphertext,
		Nonce: oldPayload.Nonce, KeyIdentity: oldPayload.KeyIdentity, ExpiresAt: oldPayload.ExpiresAt,
	}
	text, err := activeService.OpenClaim(claim)
	if err != nil || text != "old-key payload" {
		t.Fatalf("previous-key OpenClaim=(%q,%v)", text, err)
	}
	claim.KeyIdentity = make([]byte, storage.AlertOutboxKeyIdentityBytes)
	if _, err := activeService.OpenClaim(claim); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown identity error=%v", err)
	}

	retry, err := activeService.SealRetry(storage.AlertDeliveryRetryClaim{
		AlertDeliveryRetry: storage.AlertDeliveryRetry{RequestID: testRetryID,
			SourceAttemptID: testSourceID, AttemptID: testRetryID,
			Kind: storage.AlertChannelTelegram, Status: storage.AlertOutboxMaterializing,
			RequestedAt: activeService.now(), ClaimedAt: &claimed},
		OrgID: testOrgID, FindingID: testFindingID, Ciphertext: oldPayload.Ciphertext,
		Nonce: oldPayload.Nonce, KeyIdentity: oldPayload.KeyIdentity, ExpiresAt: oldPayload.ExpiresAt,
	}, text)
	if err != nil {
		t.Fatal(err)
	}
	activeIdentity, _ := activeService.ActiveKeyIdentity()
	if !bytes.Equal(retry.KeyIdentity, activeIdentity) || bytes.Equal(retry.KeyIdentity, oldPayload.KeyIdentity) {
		t.Fatal("retry payload was not sealed with active key identity")
	}
}

func TestServiceRejectsDuplicateAndNonCanonicalKeys(t *testing.T) {
	writer := &captureWriter{}
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := New(writer, key, key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate keys error=%v", err)
	}
	if _, err := New(writer, " "+key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-canonical key error=%v", err)
	}
}

func TestServiceCompletionMapsOnlyFixedStates(t *testing.T) {
	writer := &captureWriter{}
	service := newTestService(t, writer)
	if err := service.Complete(context.Background(), testSourceID, storage.AlertDeliveryAccepted); err != nil ||
		writer.status != storage.AlertOutboxAccepted {
		t.Fatalf("accepted=(%q,%v)", writer.status, err)
	}
	if err := service.Complete(context.Background(), testSourceID, "failed"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid completion error=%v", err)
	}
}
