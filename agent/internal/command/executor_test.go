package command

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeFW is a test double capturing the calls the executor makes.
type fakeFW struct {
	blocked    []string // ip strings blocked
	unblocked  []string
	ttls       []time.Duration
	blockErr   error
	unblockErr error
	blockPanic any
}

func (f *fakeFW) BlockIP(ctx context.Context, ip net.IP, ttl time.Duration) error {
	if f.blockPanic != nil {
		panic(f.blockPanic)
	}
	if f.blockErr != nil {
		return f.blockErr
	}
	f.blocked = append(f.blocked, ip.String())
	f.ttls = append(f.ttls, ttl)
	return nil
}

func (f *fakeFW) UnblockIP(ctx context.Context, ip net.IP) error {
	if f.unblockErr != nil {
		return f.unblockErr
	}
	f.unblocked = append(f.unblocked, ip.String())
	return nil
}

// testLogger returns a logger that discards all output.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type panicLogHandler struct {
	value any
}

func (h panicLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h panicLogHandler) Handle(context.Context, slog.Record) error {
	panic(h.value)
}
func (h panicLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panicLogHandler) WithGroup(string) slog.Handler      { return h }

const (
	testCommandID1 = "00000000-0000-4000-8000-000000000001"
	testCommandID2 = "00000000-0000-4000-8000-000000000002"
	testCommandID3 = "00000000-0000-4000-8000-000000000003"
	testCommandID4 = "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"
)

func TestRunBlockAndUnblock(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	cmds := []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "1.2.3.4", TTLSec: 3600, Reason: "bad actor"},
		{ID: testCommandID2, Action: ActionUnblockIP, IP: "5.6.7.8"},
	}
	acks := e.Run(context.Background(), cmds)

	if len(acks) != 2 {
		t.Fatalf("got %d acks, want 2", len(acks))
	}
	for _, a := range acks {
		if a.Status != StatusAcked {
			t.Fatalf("ack %s: got status %q, want %q (detail %q)", a.ID, a.Status, StatusAcked, a.Detail)
		}
	}

	if len(fw.blocked) != 1 || fw.blocked[0] != "1.2.3.4" {
		t.Fatalf("blocked = %v, want [1.2.3.4]", fw.blocked)
	}
	if len(fw.unblocked) != 1 || fw.unblocked[0] != "5.6.7.8" {
		t.Fatalf("unblocked = %v, want [5.6.7.8]", fw.unblocked)
	}
	if len(fw.ttls) != 1 || fw.ttls[0] != time.Hour {
		t.Fatalf("ttls = %v, want [%v]", fw.ttls, time.Hour)
	}
}

func TestRunInvalidIP(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "not-an-ip"},
	})

	if len(acks) != 1 {
		t.Fatalf("got %d acks, want 1", len(acks))
	}
	if acks[0].Status != StatusFailed {
		t.Fatalf("got status %q, want %q", acks[0].Status, StatusFailed)
	}
	if !strings.Contains(acks[0].Detail, "invalid ip") {
		t.Fatalf("detail = %q, want it to contain %q", acks[0].Detail, "invalid ip")
	}
	if len(fw.blocked) != 0 {
		t.Fatalf("blocked = %v, want empty (no dispatch on invalid ip)", fw.blocked)
	}
}

func TestRunInvalidIPDoesNotEchoInput(t *testing.T) {
	const secret = "sensitive-invalid-ip"
	var logs bytes.Buffer
	e := New(&fakeFW{}, slog.New(slog.NewTextHandler(&logs, nil)))
	acks := e.Run(context.Background(), []Command{{
		ID: testCommandID1, Action: ActionBlockIP, IP: secret,
	}})
	if len(acks) != 1 || acks[0].Detail != "invalid ip" {
		t.Fatalf("ack=%+v, want synthetic invalid ip", acks)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("invalid ip input leaked to logs: %s", logs.String())
	}
}

func TestRunUnknownAction(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: "nuke", IP: "1.2.3.4"},
	})

	if len(acks) != 1 {
		t.Fatalf("got %d acks, want 1", len(acks))
	}
	if acks[0].Status != StatusFailed {
		t.Fatalf("got status %q, want %q", acks[0].Status, StatusFailed)
	}
	if !strings.Contains(acks[0].Detail, "unknown action") {
		t.Fatalf("detail = %q, want it to contain %q", acks[0].Detail, "unknown action")
	}
	if len(fw.blocked) != 0 || len(fw.unblocked) != 0 {
		t.Fatalf("nothing should be dispatched: blocked=%v unblocked=%v", fw.blocked, fw.unblocked)
	}
}

func TestRunUnknownActionDoesNotEchoInput(t *testing.T) {
	const secret = "sensitive-action"
	var logs bytes.Buffer
	e := New(&fakeFW{}, slog.New(slog.NewTextHandler(&logs, nil)))
	acks := e.Run(context.Background(), []Command{{
		ID: testCommandID1, Action: secret, IP: "45.9.148.99",
	}})
	if len(acks) != 1 || acks[0].Detail != "unknown action" {
		t.Fatalf("ack=%+v, want synthetic unknown action", acks)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("unknown action leaked to logs: %s", logs.String())
	}
}

func TestRunBlockError(t *testing.T) {
	wantErr := errors.New("nftables: permission denied")
	fw := &fakeFW{blockErr: wantErr}
	var logs bytes.Buffer
	e := New(fw, slog.New(slog.NewTextHandler(&logs, nil)))

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "1.2.3.4"},
	})

	if len(acks) != 1 {
		t.Fatalf("got %d acks, want 1", len(acks))
	}
	if acks[0].Status != StatusFailed {
		t.Fatalf("got status %q, want %q", acks[0].Status, StatusFailed)
	}
	if acks[0].Detail != "command execution failed" {
		t.Fatalf("detail = %q, want synthetic failure", acks[0].Detail)
	}
	if strings.Contains(logs.String(), wantErr.Error()) {
		t.Fatalf("backend error leaked to logs: %s", logs.String())
	}
}

func TestRunFirewallPanicIsSyntheticAndLaterCommandContinues(t *testing.T) {
	const secret = "sensitive-firewall-panic-sentinel"
	var logs bytes.Buffer
	bad := &fakeFW{blockPanic: secret}
	e := New(bad, slog.New(slog.NewTextHandler(&logs, nil)))
	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99"},
		{ID: testCommandID2, Action: "unknown", IP: "8.8.8.8"},
	})
	if len(acks) != 2 {
		t.Fatalf("acks=%d, want 2", len(acks))
	}
	if acks[0].ID != testCommandID1 || acks[0].Status != StatusFailed || acks[0].Detail != "command execution failed" {
		t.Fatalf("panic ack = %+v, want synthetic failure", acks[0])
	}
	if acks[1].ID != testCommandID2 || acks[1].Status != StatusFailed || !strings.Contains(acks[1].Detail, "unknown action") {
		t.Fatalf("later command did not run: %+v", acks[1])
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("panic value leaked to logs: %s", logs.String())
	}
}

func TestRunLoggerPanicDoesNotChangeOutcomeOrStopBatch(t *testing.T) {
	const secret = "sensitive-command-logger-panic"

	t.Run("success log", func(t *testing.T) {
		fw := &fakeFW{}
		e := New(fw, slog.New(panicLogHandler{value: secret}))
		acks := e.Run(context.Background(), []Command{
			{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99"},
			{ID: testCommandID2, Action: ActionUnblockIP, IP: "8.8.8.8"},
		})
		if len(acks) != 2 || acks[0].Status != StatusAcked || acks[1].Status != StatusAcked {
			t.Fatalf("logger panic changed successful outcomes: %+v", acks)
		}
		if len(fw.blocked) != 1 || len(fw.unblocked) != 1 {
			t.Fatalf("logger panic stopped batch: blocked=%v unblocked=%v", fw.blocked, fw.unblocked)
		}
	})

	t.Run("recovery log", func(t *testing.T) {
		fw := &fakeFW{blockPanic: secret}
		e := New(fw, slog.New(panicLogHandler{value: secret}))
		acks := e.Run(context.Background(), []Command{
			{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99"},
			{ID: testCommandID2, Action: "unknown", IP: "8.8.8.8"},
		})
		if len(acks) != 2 || acks[0].Detail != "command execution failed" || acks[1].Detail != "unknown action" {
			t.Fatalf("recovery logger panic escaped or stopped batch: %+v", acks)
		}
	})
}

func TestRunInvalidIDIsNotEchoedInAck(t *testing.T) {
	const secret = "sensitive-invalid-command-id"
	for _, tc := range []struct {
		name string
		id   string
	}{
		{name: "empty", id: ""},
		{name: "short text", id: "bad"},
		{name: "non hex", id: "00000000-0000-4000-8000-00000000000g"},
		{name: "wrong hyphen", id: "00000000_0000-4000-8000-000000000001"},
		{name: "control", id: "00000000-0000-4000-8000-0000000000\n1"},
		{name: "oversized", id: strings.Repeat(secret, maxCommandIDBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeFW{blockPanic: secret}
			acks := New(fw, testLogger()).Run(context.Background(), []Command{{
				ID: tc.id, Action: ActionBlockIP, IP: "45.9.148.99",
			}})
			if len(acks) != 1 || acks[0].Status != StatusFailed || acks[0].ID != "" || acks[0].Detail != "invalid command" {
				t.Fatalf("invalid ID was echoed or accepted: %+v", acks)
			}
			if len(fw.blocked) != 0 || len(fw.unblocked) != 0 {
				t.Fatalf("invalid ID reached firewall: blocked=%v unblocked=%v", fw.blocked, fw.unblocked)
			}
			if strings.Contains(acks[0].Detail, secret) {
				t.Fatalf("invalid ID leaked through ack detail: %+v", acks[0])
			}
		})
	}

	var disabled *Executor
	acks := disabled.Run(context.Background(), []Command{{ID: "bad", Action: ActionBlockIP, IP: "45.9.148.99"}})
	if len(acks) != 1 || acks[0].ID != "" || acks[0].Status != StatusFailed {
		t.Fatalf("nil executor echoed malformed ID: %+v", acks)
	}
}

func TestRunRejectsMalformedCommandFieldsBeforeFirewall(t *testing.T) {
	const secret = "sensitive-invalid-command-sentinel"
	tests := []struct {
		name string
		cmd  Command
	}{
		{name: "empty id", cmd: Command{Action: ActionBlockIP, IP: "45.9.148.99"}},
		{name: "oversized id", cmd: Command{ID: strings.Repeat(secret, 20), Action: ActionBlockIP, IP: "45.9.148.99"}},
		{name: "control action", cmd: Command{ID: testCommandID1, Action: "block_ip\n" + secret, IP: "45.9.148.99"}},
		{name: "oversized ip", cmd: Command{ID: testCommandID1, Action: ActionBlockIP, IP: strings.Repeat("1", maxCommandIPBytes+1)}},
		{name: "control reason", cmd: Command{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", Reason: secret + "\nforged"}},
		{name: "oversized reason", cmd: Command{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", Reason: strings.Repeat("x", maxCommandReasonBytes+1)}},
		{name: "negative ttl", cmd: Command{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", TTLSec: -1}},
	}
	// A 32-bit int cannot represent a duration-overflowing second count, so that
	// architecture is already safe by type range; exercise the explicit guard on 64-bit.
	if strconv.IntSize == 64 {
		overflowTTL := maxCommandTTLSeconds + int64(1)
		tests = append(tests, struct {
			name string
			cmd  Command
		}{name: "overflow ttl", cmd: Command{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", TTLSec: int(overflowTTL)}})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			fw := &fakeFW{}
			e := New(fw, slog.New(slog.NewTextHandler(&logs, nil)))
			acks := e.Run(context.Background(), []Command{tc.cmd})
			if len(acks) != 1 || acks[0].Status != StatusFailed || acks[0].Detail != "invalid command" {
				t.Fatalf("ack=%+v, want synthetic invalid command", acks)
			}
			if len(fw.blocked) != 0 || len(fw.unblocked) != 0 {
				t.Fatalf("malformed command reached firewall: blocked=%v unblocked=%v", fw.blocked, fw.unblocked)
			}
			if strings.Contains(logs.String(), secret) {
				t.Fatalf("malformed field leaked to logs: %s", logs.String())
			}
		})
	}
}

func TestRunNilExecutor(t *testing.T) {
	var e *Executor
	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "1.2.3.4"},
	})

	if len(acks) != 1 {
		t.Fatalf("got %d acks, want 1", len(acks))
	}
	if acks[0].Status != StatusFailed {
		t.Fatalf("got status %q, want %q", acks[0].Status, StatusFailed)
	}
	if acks[0].Detail != "executor disabled" {
		t.Fatalf("detail = %q, want %q", acks[0].Detail, "executor disabled")
	}
}

func TestRunEmpty(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	acks := e.Run(context.Background(), []Command{})
	if acks == nil {
		t.Fatalf("acks = nil, want non-nil empty slice")
	}
	if len(acks) != 0 {
		t.Fatalf("got %d acks, want 0", len(acks))
	}
}

func TestRunOrderPreserved(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	cmds := []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "1.1.1.1"},
		{ID: testCommandID2, Action: ActionUnblockIP, IP: "2.2.2.2"},
		{ID: testCommandID3, Action: ActionBlockIP, IP: "3.3.3.3"},
	}
	acks := e.Run(context.Background(), cmds)

	if len(acks) != 3 {
		t.Fatalf("got %d acks, want 3", len(acks))
	}
	wantIDs := []string{testCommandID1, testCommandID2, testCommandID3}
	for i, want := range wantIDs {
		if acks[i].ID != want {
			t.Fatalf("acks[%d].ID = %q, want %q", i, acks[i].ID, want)
		}
	}
}

// TestRunMixedBatchResilience locks the package's headline guarantee: one bad
// command must not abort the batch or suppress the good ones. A batch mixing a
// valid block, an unparseable-IP block, an unknown action, and a valid unblock
// must yield exactly one ack per command in order — failed for the two bad
// entries, acked for the two good — and the firewall must have seen *only* the
// two valid dispatches (no partial/fall-through side effects from the bad ones).
func TestRunMixedBatchResilience(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", TTLSec: 60, Reason: "brute"},
		{ID: testCommandID2, Action: ActionBlockIP, IP: "999.999.999.999"},
		{ID: testCommandID3, Action: "shutdown", IP: "8.8.8.8"},
		{ID: testCommandID4, Action: ActionUnblockIP, IP: "8.8.4.4"},
	})

	want := []struct {
		id     string
		status string
	}{
		{testCommandID1, StatusAcked},
		{testCommandID2, StatusFailed},
		{testCommandID3, StatusFailed},
		{testCommandID4, StatusAcked},
	}
	if len(acks) != len(want) {
		t.Fatalf("got %d acks, want %d", len(acks), len(want))
	}
	for i, w := range want {
		if acks[i].ID != w.id || acks[i].Status != w.status {
			t.Fatalf("acks[%d] = {%q,%q}, want {%q,%q} (detail %q)",
				i, acks[i].ID, acks[i].Status, w.id, w.status, acks[i].Detail)
		}
	}
	// Only the two well-formed commands may reach the host firewall.
	if len(fw.blocked) != 1 || fw.blocked[0] != "45.9.148.99" {
		t.Fatalf("blocked = %v, want [45.9.148.99]", fw.blocked)
	}
	if len(fw.unblocked) != 1 || fw.unblocked[0] != "8.8.4.4" {
		t.Fatalf("unblocked = %v, want [8.8.4.4]", fw.unblocked)
	}
}

// TestRunReasonNotExposedToFirewaller locks the privacy boundary: center reason
// text is accepted for wire compatibility but must not reach logs, acks, or the
// privileged Firewaller interface.
func TestRunReasonNotExposedToFirewaller(t *testing.T) {
	const secret = "sensitive-center-reason-sentinel"
	var logs bytes.Buffer
	fw := &fakeFW{}
	e := New(fw, slog.New(slog.NewTextHandler(&logs, nil)))

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", Reason: secret},
	})
	if len(acks) != 1 || acks[0].Status != StatusAcked {
		t.Fatalf("acks = %+v, want successful block", acks)
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(acks[0].Detail, secret) {
		t.Fatalf("reason escaped command boundary: logs=%q ack=%+v", logs.String(), acks[0])
	}
}

// TestRunTTLForwardedVerbatim locks the lease-layering invariant: the executor
// translates TTLSec seconds -> time.Duration and forwards it unchanged. In
// particular TTLSec==0 must reach the backend as a zero duration (the manager's
// "use default" signal) — the executor must never invent a default of its own,
// or two independent policy layers would fight over the lease length.
func TestRunTTLForwardedVerbatim(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99", TTLSec: 0},
		{ID: testCommandID2, Action: ActionBlockIP, IP: "45.9.148.99", TTLSec: 7200},
	})
	if len(fw.ttls) != 2 {
		t.Fatalf("got %d ttls, want 2", len(fw.ttls))
	}
	if fw.ttls[0] != 0 {
		t.Fatalf("TTLSec=0 must forward as zero duration (manager default), got %v", fw.ttls[0])
	}
	if fw.ttls[1] != 2*time.Hour {
		t.Fatalf("TTLSec=7200 must forward as 2h, got %v", fw.ttls[1])
	}
}

// TestRunNilFirewaller completes the "executor disabled" guard: New(nil, ...)
// (which the composition root uses when auto-block is off) must ack every
// command as disabled rather than dispatching or panicking. TestRunNilExecutor
// covers the nil-receiver half; this covers the nil-backend half.
func TestRunNilFirewaller(t *testing.T) {
	e := New(nil, testLogger())
	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID1, Action: ActionBlockIP, IP: "45.9.148.99"},
	})
	if len(acks) != 1 {
		t.Fatalf("got %d acks, want 1", len(acks))
	}
	if acks[0].Status != StatusFailed || acks[0].Detail != "executor disabled" {
		t.Fatalf("ack = {%q,%q}, want {failed,executor disabled}", acks[0].Status, acks[0].Detail)
	}
}

// TestRunTrimsWhitespaceIP locks the defensive trim: an IP arriving with
// surrounding whitespace is still parsed and dispatched in canonical form. This
// guards strings.TrimSpace against being "simplified" away, which would turn a
// harmless formatting quirk into a dropped enforcement.
func TestRunTrimsWhitespaceIP(t *testing.T) {
	fw := &fakeFW{}
	e := New(fw, testLogger())

	acks := e.Run(context.Background(), []Command{
		{ID: testCommandID4, Action: ActionBlockIP, IP: "  45.9.148.99\t"},
	})
	if acks[0].Status != StatusAcked {
		t.Fatalf("padded IP must be accepted, got %q (detail %q)", acks[0].Status, acks[0].Detail)
	}
	if len(fw.blocked) != 1 || fw.blocked[0] != "45.9.148.99" {
		t.Fatalf("blocked = %v, want canonical [45.9.148.99]", fw.blocked)
	}
}
