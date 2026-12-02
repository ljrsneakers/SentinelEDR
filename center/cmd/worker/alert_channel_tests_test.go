package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/storage"
)

type fakeAlertChannelTestWorkerStore struct {
	mu             sync.Mutex
	test           storage.AlertChannelTest
	available      bool
	claimErr       error
	completeErr    error
	claimPanic     bool
	completePanic  bool
	claims         int
	completed      int
	completedID    string
	completedState string
}

func (f *fakeAlertChannelTestWorkerStore) ClaimAlertChannelTest(context.Context) (storage.AlertChannelTest, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimPanic {
		panic("claim-secret-sentinel")
	}
	f.claims++
	if !f.available {
		return storage.AlertChannelTest{}, false, f.claimErr
	}
	f.available = false
	return f.test, true, f.claimErr
}

func (f *fakeAlertChannelTestWorkerStore) CompleteAlertChannelTest(_ context.Context, id, status string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.completePanic {
		panic("complete-secret-sentinel")
	}
	f.completed++
	f.completedID, f.completedState = id, status
	return f.completeErr
}

type fakeAlertChannelTestSender struct {
	mu      sync.Mutex
	calls   int
	message string
	err     error
	panics  bool
}

func (f *fakeAlertChannelTestSender) Send(_ context.Context, message string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panics {
		panic("provider-secret-sentinel")
	}
	f.calls++
	f.message = message
	return f.err
}

func runningAlertChannelTest(kind string) storage.AlertChannelTest {
	requested := time.Date(2026, 8, 26, 8, 0, 0, 0, time.UTC)
	claimed := requested.Add(time.Second)
	return storage.AlertChannelTest{
		OrgID:     "10000000-0000-4000-8000-000000000001",
		RequestID: "33333333-3333-4333-8333-333333333333", Kind: kind,
		TestedVersion: 4, Status: storage.AlertChannelTestRunning,
		RequestedAt: requested, ClaimedAt: &claimed,
	}
}

type fakeVersionedAlertChannelTestSender struct {
	orgID   string
	version int64
	calls   int
	err     error
}

func (*fakeVersionedAlertChannelTestSender) Send(context.Context, string) error {
	panic("unscoped send must not be called")
}

func (f *fakeVersionedAlertChannelTestSender) SendForOrgVersion(_ context.Context, orgID string,
	version int64, _ string,
) error {
	f.orgID, f.version = orgID, version
	f.calls++
	return f.err
}

func TestProcessAlertChannelTestUsesFrozenTenantCredentialVersion(t *testing.T) {
	test := runningAlertChannelTest(storage.AlertChannelTelegram)
	store := &fakeAlertChannelTestWorkerStore{test: test, available: true}
	sender := &fakeVersionedAlertChannelTestSender{}
	processAlertChannelTest(context.Background(), store,
		map[string]alertChannelTestSender{storage.AlertChannelTelegram: sender},
		time.Second, testAlertChannelLogger())
	if sender.calls != 1 || sender.orgID != test.OrgID || sender.version != test.TestedVersion ||
		store.completedState != storage.AlertChannelTestSucceeded {
		t.Fatalf("sender=%+v completed=%q", sender, store.completedState)
	}

	store = &fakeAlertChannelTestWorkerStore{test: test, available: true}
	sender = &fakeVersionedAlertChannelTestSender{err: alertconfig.ErrUnavailable}
	processAlertChannelTest(context.Background(), store,
		map[string]alertChannelTestSender{storage.AlertChannelTelegram: sender},
		time.Second, testAlertChannelLogger())
	if store.completedState != storage.AlertChannelTestUnavailable {
		t.Fatalf("completed=%q", store.completedState)
	}
}

func testAlertChannelLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestProcessAlertChannelTestSuccessUsesFixedMessage(t *testing.T) {
	store := &fakeAlertChannelTestWorkerStore{
		test: runningAlertChannelTest(storage.AlertChannelTelegram), available: true,
	}
	sender := &fakeAlertChannelTestSender{}
	processAlertChannelTest(context.Background(), store,
		map[string]alertChannelTestSender{storage.AlertChannelTelegram: sender}, time.Second, testAlertChannelLogger())
	if sender.calls != 1 || sender.message != alertChannelTestMessage {
		t.Fatalf("calls=%d message=%q", sender.calls, sender.message)
	}
	if store.completed != 1 || store.completedID != store.test.RequestID ||
		store.completedState != storage.AlertChannelTestSucceeded {
		t.Fatalf("completed=%d id=%q state=%q", store.completed, store.completedID, store.completedState)
	}
}

func TestProcessAlertChannelTestFailurePanicAndMissingSenderAreTerminal(t *testing.T) {
	for _, tt := range []struct {
		name   string
		sender *fakeAlertChannelTestSender
		want   string
	}{
		{name: "error", sender: &fakeAlertChannelTestSender{err: errors.New("provider-secret-sentinel")}, want: storage.AlertChannelTestUnknown},
		{name: "panic", sender: &fakeAlertChannelTestSender{panics: true}, want: storage.AlertChannelTestUnknown},
		{name: "unavailable", sender: nil, want: storage.AlertChannelTestUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeAlertChannelTestWorkerStore{
				test: runningAlertChannelTest(storage.AlertChannelWebhook), available: true,
			}
			senders := map[string]alertChannelTestSender{}
			if tt.sender != nil {
				senders[storage.AlertChannelWebhook] = tt.sender
			}
			processAlertChannelTest(context.Background(), store, senders, time.Second, testAlertChannelLogger())
			if store.completedState != tt.want {
				t.Fatalf("state=%q want=%q", store.completedState, tt.want)
			}
		})
	}
}

func TestProcessAlertChannelTestConcurrentClaimSendsOnce(t *testing.T) {
	store := &fakeAlertChannelTestWorkerStore{
		test: runningAlertChannelTest(storage.AlertChannelTelegram), available: true,
	}
	sender := &fakeAlertChannelTestSender{}
	senders := map[string]alertChannelTestSender{storage.AlertChannelTelegram: sender}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			processAlertChannelTest(context.Background(), store, senders, time.Second, testAlertChannelLogger())
		}()
	}
	wg.Wait()
	if sender.calls != 1 || store.completed != 1 || store.claims != 2 {
		t.Fatalf("send=%d complete=%d claims=%d", sender.calls, store.completed, store.claims)
	}
}

func TestAlertChannelTestStorePanicsAreContained(t *testing.T) {
	claim := &fakeAlertChannelTestWorkerStore{claimPanic: true}
	processAlertChannelTest(context.Background(), claim, nil, time.Second, testAlertChannelLogger())

	complete := &fakeAlertChannelTestWorkerStore{
		test: runningAlertChannelTest(storage.AlertChannelTelegram), available: true, completePanic: true,
	}
	processAlertChannelTest(context.Background(), complete,
		map[string]alertChannelTestSender{storage.AlertChannelTelegram: &fakeAlertChannelTestSender{}},
		time.Second, testAlertChannelLogger())
}
