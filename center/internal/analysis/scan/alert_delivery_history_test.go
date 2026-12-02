package scan

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/sentineledr/center/internal/alerting/dedup"
	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

const alertHistoryFindingID = "44444444-4444-4444-8444-444444444444"

type fakeAlertDeliveryHistoryWriter struct {
	mu          sync.Mutex
	starts      []storage.AlertDeliveryAttempt
	completions []storage.AlertDeliveryCompletion
	startErr    error
	completeErr error
	panicStart  bool
	panicDone   bool
}

func (f *fakeAlertDeliveryHistoryWriter) StartAlertDelivery(_ context.Context, attempt storage.AlertDeliveryAttempt) error {
	if f.panicStart {
		panic("history-start-secret")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, attempt)
	return f.startErr
}

func (f *fakeAlertDeliveryHistoryWriter) CompleteAlertDelivery(_ context.Context, completion storage.AlertDeliveryCompletion) error {
	if f.panicDone {
		panic("history-complete-secret")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completions = append(f.completions, completion)
	return f.completeErr
}

func testAlertHistoryProcessor(sender Alerter, history storage.AlertDeliveryHistoryWriter) *Processor {
	p := NewProcessor(nil, nil, nil, ai.RiskHigh, nil, nil).
		WithSuppressor(dedup.New(0)).
		WithAlertRoute(storage.AlertChannelTelegram, sender).
		WithAlertDeliveryHistory(history)
	p.refs.Store(webshellRecord().AgentID, storage.AgentRef{OrgID: storage.DefaultOrgID})
	return p
}

func TestAlertDeliveryHistoryRecordsAcceptedAndUnknown(t *testing.T) {
	for _, test := range []struct {
		name       string
		sender     Alerter
		wantStatus string
	}{
		{name: "accepted", sender: &captureAlerter{}, wantStatus: storage.AlertDeliveryAccepted},
		{name: "sender error", sender: &failingAlerter{err: errors.New("provider-secret")}, wantStatus: storage.AlertDeliveryUnknown},
		{name: "sender panic", sender: &panicAlerter{}, wantStatus: storage.AlertDeliveryUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			history := &fakeAlertDeliveryHistoryWriter{}
			processor := testAlertHistoryProcessor(test.sender, history)
			rec := webshellRecord()
			processor.dispatchAlert(context.Background(), rec,
				ai.Finding{FilePath: rec.Event.Entities["file"]},
				ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95},
				alertHistoryFindingID)

			history.mu.Lock()
			defer history.mu.Unlock()
			if len(history.starts) != 1 || len(history.completions) != 1 {
				t.Fatalf("starts/completions=%d/%d", len(history.starts), len(history.completions))
			}
			if history.completions[0].Status != test.wantStatus ||
				history.starts[0].ID != history.completions[0].ID ||
				history.starts[0].FindingID != alertHistoryFindingID {
				t.Fatalf("history=%+v / %+v", history.starts[0], history.completions[0])
			}
		})
	}
}

func TestAlertDeliveryHistoryFailureNeverBlocksExternalSend(t *testing.T) {
	for _, history := range []*fakeAlertDeliveryHistoryWriter{
		{startErr: errors.New("database-secret"), completeErr: errors.New("database-secret")},
		{panicStart: true, panicDone: true},
	} {
		sender := &captureAlerter{}
		processor := testAlertHistoryProcessor(sender, history)
		rec := webshellRecord()
		processor.dispatchAlert(context.Background(), rec,
			ai.Finding{FilePath: rec.Event.Entities["file"]},
			ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95},
			alertHistoryFindingID)
		if len(sender.sent) != 1 {
			t.Fatalf("deliveries=%d want=1", len(sender.sent))
		}
	}
}

func TestAlertDeliveryHistoryDiagnosticPanicNeverBlocksSendOrDedupCommit(t *testing.T) {
	history := &fakeAlertDeliveryHistoryWriter{
		startErr: errors.New("database-secret"), completeErr: errors.New("database-secret"),
	}
	sender := &captureAlerter{}
	processor := testAlertHistoryProcessor(sender, history)
	processor.log = slog.New(responderPanicHandler{})
	rec := webshellRecord()
	for range 2 {
		processor.dispatchAlert(context.Background(), rec,
			ai.Finding{FilePath: rec.Event.Entities["file"]},
			ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95},
			alertHistoryFindingID)
	}
	if len(sender.sent) != 1 {
		t.Fatalf("deliveries=%d want=1", len(sender.sent))
	}
}
