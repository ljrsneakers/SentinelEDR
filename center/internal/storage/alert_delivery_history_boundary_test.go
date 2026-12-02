package storage

import (
	_ "embed"
	"errors"
	"strings"
	"testing"
	"time"
)

//go:embed alert_delivery_outbox_postgres.go
var alertDeliveryOutboxPostgresSource string

const (
	testAlertDeliveryID1 = "11111111-1111-4111-8111-111111111111"
	testAlertDeliveryID2 = "22222222-2222-4222-8222-222222222222"
	testAlertFindingID   = "33333333-3333-4333-8333-333333333333"
)

func validAlertDeliveryAttempt() AlertDeliveryAttempt {
	return AlertDeliveryAttempt{
		ID: testAlertDeliveryID1, OrgID: DefaultOrgID,
		FindingID: testAlertFindingID, Kind: AlertChannelTelegram,
	}
}

func TestAlertDeliveryAttemptAndCompletionValidation(t *testing.T) {
	attempt := validAlertDeliveryAttempt()
	if err := ValidateAlertDeliveryAttempt(attempt); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{AlertDeliveryAccepted, AlertDeliveryUnknown} {
		if err := ValidateAlertDeliveryCompletion(AlertDeliveryCompletion{AlertDeliveryAttempt: attempt, Status: status}); err != nil {
			t.Fatalf("status %q: %v", status, err)
		}
	}
	bad := attempt
	bad.Kind = "sms"
	if !errors.Is(ValidateAlertDeliveryAttempt(bad), ErrInvalidAlertDeliveryHistory) {
		t.Fatal("unsupported kind accepted")
	}
	if !errors.Is(ValidateAlertDeliveryCompletion(AlertDeliveryCompletion{AlertDeliveryAttempt: attempt, Status: "failed"}), ErrInvalidAlertDeliveryHistory) {
		t.Fatal("definite failed status accepted")
	}
}

func TestValidateAlertDeliveryHistoryRejectsBadOrUnorderedPages(t *testing.T) {
	now := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	done := now.Add(time.Second)
	items := []AlertDeliveryHistoryItem{
		{ID: testAlertDeliveryID2, FindingID: testAlertFindingID, Kind: AlertChannelWebhook,
			Status: AlertDeliveryAccepted, AttemptedAt: now, CompletedAt: &done},
		{ID: testAlertDeliveryID1, FindingID: testAlertFindingID, Kind: AlertChannelTelegram,
			Status: AlertDeliveryUnknown, AttemptedAt: now},
	}
	if err := ValidateAlertDeliveryHistory(items, 2); err != nil {
		t.Fatal(err)
	}
	items[1].ID = testAlertDeliveryID2
	if !errors.Is(ValidateAlertDeliveryHistory(items, 2), ErrInvalidAlertDeliveryHistory) {
		t.Fatal("duplicate ID accepted")
	}
	items[1].ID = testAlertDeliveryID1
	items[1].AttemptedAt = now.Add(time.Minute)
	if !errors.Is(ValidateAlertDeliveryHistory(items, 2), ErrInvalidAlertDeliveryHistory) {
		t.Fatal("unordered page accepted")
	}
}

func TestCreateAlertDeliveryRetryDoesNotReadPayloadColumns(t *testing.T) {
	start := strings.Index(alertDeliveryOutboxPostgresSource, "func (p *Postgres) CreateAlertDeliveryRetry")
	end := strings.Index(alertDeliveryOutboxPostgresSource, "func (p *Postgres) GetAlertDeliveryRetry")
	if start < 0 || end <= start {
		t.Fatal("cannot isolate CreateAlertDeliveryRetry")
	}
	createSource := alertDeliveryOutboxPostgresSource[start:end]
	for _, forbidden := range []string{"o.ciphertext", "o.nonce"} {
		if strings.Contains(createSource, forbidden) {
			t.Fatalf("API retry creation reads payload column %q", forbidden)
		}
	}
}
