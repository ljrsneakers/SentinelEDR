package ssh

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: the brute-force cooldown (lastAlert) is committed only after the
// pipeline accepts the alert. A rejected alert (SSH is non-blocking, so a full
// pipeline rejects at once) leaves the cooldown open and the next failure from
// the same source raises the alert — and its block_ip recommendation — again.
func TestBruteRejectedAlertRetriedOnNextFailure(t *testing.T) {
	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		t.Run(rejection.Error(), func(t *testing.T) {
			base := time.Date(2026, 10, 14, 4, 0, 0, 0, time.UTC)
			cur := base
			var logs bytes.Buffer
			d := New(Config{Window: 5 * time.Minute, MaxFailures: 3}, slog.New(slog.NewTextHandler(&logs, nil)))
			d.now = func() time.Time { return cur }
			fail := Record{Outcome: OutcomeFailed, IP: "45.9.148.99", User: "SSH_RECEIPT_USER", Times: 1}

			offers := 0
			reject := func(model.Event) error { offers++; return rejection }
			for i := 0; i < 3; i++ {
				d.handle(fail, reject)
			}
			if offers != 1 || !d.lastAlert[fail.IP].IsZero() {
				t.Fatalf("offers=%d lastAlert=%v, want one rejected alert and no cooldown", offers, d.lastAlert[fail.IP])
			}
			if out := logs.String(); !strings.Contains(out, "ssh event delivery failed; will retry") ||
				strings.Contains(out, fail.IP) || strings.Contains(out, fail.User) {
				t.Fatalf("rejection log not fixed text: %s", out)
			}

			cur = base.Add(10 * time.Second)
			var accepted []model.Event
			accept := func(e model.Event) error { accepted = append(accepted, e); return nil }
			d.handle(fail, accept)
			if len(accepted) != 1 || accepted[0].Data["recommend"] != "block_ip" || !d.lastAlert[fail.IP].Equal(cur) {
				t.Fatalf("retry accepted=%d lastAlert=%v, want one block_ip alert committed at %v", len(accepted), d.lastAlert[fail.IP], cur)
			}

			cur = base.Add(20 * time.Second)
			d.handle(fail, accept)
			if len(accepted) != 1 {
				t.Fatalf("accepted alert did not start the cooldown: %d alerts", len(accepted))
			}
		})
	}
}

// TestAcceptedLoginRejectionKeepsNoState: an accepted-login event is stateless;
// a rejection must neither panic nor create brute-force state.
func TestAcceptedLoginRejectionKeepsNoState(t *testing.T) {
	d := New(Config{Window: time.Minute, MaxFailures: 2}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	offers := 0
	d.handle(Record{Outcome: OutcomeAccepted, IP: "45.9.148.99", Port: 22, Method: "publickey", User: "root"},
		func(model.Event) error { offers++; return collector.ErrQueueFull })
	if offers != 1 || len(d.fails) != 0 || len(d.lastAlert) != 0 {
		t.Fatalf("offers=%d fails=%d lastAlert=%d", offers, len(d.fails), len(d.lastAlert))
	}
}
