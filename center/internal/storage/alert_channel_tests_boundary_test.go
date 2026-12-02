package storage

import (
	"errors"
	"testing"
	"time"
)

func validStorageAlertChannelTest(status string) AlertChannelTest {
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	item := AlertChannelTest{
		RequestID: "33333333-3333-4333-8333-333333333333", Kind: AlertChannelTelegram,
		TestedVersion: 4, Status: status, RequestedAt: requested,
	}
	if status != AlertChannelTestQueued && status != AlertChannelTestStale {
		claimed := requested.Add(time.Second)
		item.ClaimedAt = &claimed
	}
	if status != AlertChannelTestQueued && status != AlertChannelTestRunning {
		completed := requested.Add(2 * time.Second)
		item.CompletedAt = &completed
	}
	return item
}

func TestValidateAlertChannelTestStates(t *testing.T) {
	for _, status := range []string{
		AlertChannelTestQueued, AlertChannelTestRunning, AlertChannelTestSucceeded,
		AlertChannelTestUnknown, AlertChannelTestUnavailable, AlertChannelTestStale,
	} {
		if err := ValidateAlertChannelTest(validStorageAlertChannelTest(status)); err != nil {
			t.Fatalf("status %s: %v", status, err)
		}
	}
}

func TestValidateAlertChannelTestRejectsAmbiguousState(t *testing.T) {
	for _, mutate := range []func(*AlertChannelTest){
		func(v *AlertChannelTest) { v.RequestID = "not-a-uuid" },
		func(v *AlertChannelTest) { v.Kind = "sms" },
		func(v *AlertChannelTest) { v.Status = "failed" },
		func(v *AlertChannelTest) { v.TestedVersion = 0 },
		func(v *AlertChannelTest) { v.CompletedAt = nil },
		func(v *AlertChannelTest) { v.ClaimedAt = nil },
		func(v *AlertChannelTest) {
			before := v.RequestedAt.Add(-time.Second)
			v.ClaimedAt = &before
		},
	} {
		item := validStorageAlertChannelTest(AlertChannelTestSucceeded)
		mutate(&item)
		if err := ValidateAlertChannelTest(item); !errors.Is(err, ErrInvalidAlertChannelTestResult) {
			t.Fatalf("item=%+v err=%v", item, err)
		}
	}
}

func TestValidateAlertChannelTestInputBinding(t *testing.T) {
	in := AlertChannelTestInput{
		RequestID: "33333333-3333-4333-8333-333333333333", Kind: AlertChannelTelegram, ExpectedVersion: 4,
	}
	item := validStorageAlertChannelTest(AlertChannelTestQueued)
	if err := ValidateAlertChannelTestForInput(item, in); err != nil {
		t.Fatal(err)
	}
	item.Kind = AlertChannelWebhook
	if err := ValidateAlertChannelTestForInput(item, in); !errors.Is(err, ErrInvalidAlertChannelTestResult) {
		t.Fatalf("err=%v", err)
	}
}
