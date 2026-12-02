package ssh

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

func countBrute(evs []model.Event) int {
	n := 0
	for _, e := range evs {
		if e.Title == "SSH brute-force detected" {
			n++
		}
	}
	return n
}

func TestBruteForceTrigger(t *testing.T) {
	base := time.Date(2026, 8, 5, 3, 0, 0, 0, time.UTC)
	cur := base
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5, Whitelist: []string{"10.0.0.0/8"}}, slog.Default())
	d.now = func() time.Time { return cur }

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }
	fail := func(ip string) { d.handle(Record{Outcome: OutcomeFailed, IP: ip, User: "root", Times: 1}, emit) }

	// Whitelisted IP must never trigger, regardless of volume.
	for i := 0; i < 10; i++ {
		fail("10.1.2.3")
	}
	// 4 failures from a real IP: below threshold.
	for i := 0; i < 4; i++ {
		fail("1.2.3.4")
	}
	if got := countBrute(events); got != 0 {
		t.Fatalf("expected no brute-force yet, got %d", got)
	}
	// 5th failure crosses the threshold.
	fail("1.2.3.4")
	if got := countBrute(events); got != 1 {
		t.Fatalf("expected exactly 1 brute-force event, got %d", got)
	}
}

// TestBruteForceViaKeyboardInteractive is the end-to-end regression for the PAM
// blind spot: a brute-force against a VALID account on a keyboard-interactive/pam
// host emits neither a "Failed password" nor an "Invalid user" line. Before the
// fix the parser matched only password/publickey, so every such line was dropped
// (Parse ok=false), handle() never ran, and the attack went completely
// uncounted. Driving real log LINES through Parse+handle proves the whole path
// now scores these failures and trips the threshold.
func TestBruteForceViaKeyboardInteractive(t *testing.T) {
	base := time.Date(2026, 9, 2, 3, 0, 0, 0, time.UTC)
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5}, slog.Default())
	d.now = func() time.Time { return base }

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }
	const lineFmt = "Sep 2 03:00:%02d host sshd[1234]: Failed keyboard-interactive/pam for root from 45.9.148.99 port 40000 ssh2"

	for i := 0; i < 5; i++ {
		rec, ok := Parse(fmt.Sprintf(lineFmt, i))
		if !ok {
			t.Fatalf("keyboard-interactive line %d failed to parse", i)
		}
		d.handle(rec, emit)
	}
	if got := countBrute(events); got != 1 {
		t.Fatalf("keyboard-interactive brute-force must trip exactly once, got %d", got)
	}
}

func TestSlidingWindowExpiry(t *testing.T) {
	base := time.Date(2026, 8, 5, 3, 0, 0, 0, time.UTC)
	cur := base
	d := New(Config{Window: time.Minute, MaxFailures: 3}, slog.Default())
	d.now = func() time.Time { return cur }

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }
	fail := func() { d.handle(Record{Outcome: OutcomeFailed, IP: "9.9.9.9", User: "x", Times: 1}, emit) }

	fail()
	fail() // 2 within window
	cur = base.Add(2 * time.Minute)
	fail()
	fail() // previous two expired; only 2 count now
	if got := countBrute(events); got != 0 {
		t.Fatalf("expected window expiry to prevent trigger, got %d", got)
	}
}

// TestSlowTrickleDoesNotFalselyAccumulate locks in M4.448a: the window must
// slide on REAL failure times, not on a "now" rewritten into every retained
// entry on each event. An IP that fails once per interval just under the Window
// never has MaxFailures failures inside any single Window, so it must never trip
// the brute-force threshold no matter how long it continues. Before the fix
// handle() collapsed every kept timestamp to now, so the whole window ratcheted
// forward and the count climbed monotonically to the threshold — a false
// brute-force (and a false block_ip recommendation) against a slow, benign
// source such as a misconfigured client or a monitoring probe.
func TestSlowTrickleDoesNotFalselyAccumulate(t *testing.T) {
	base := time.Date(2026, 9, 2, 4, 0, 0, 0, time.UTC)
	cur := base
	// Window 5m, threshold 5. Fail once every 4 minutes: each consecutive pair
	// overlaps (4m < 5m) so a naive collapse keeps ratcheting, yet no 5 failures
	// ever share one 5-minute window (5 span 16m). 20 events span 76 minutes.
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5}, slog.Default())
	d.now = func() time.Time { return cur }

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }
	for i := 0; i < 20; i++ {
		d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.148.99", User: "root", Times: 1}, emit)
		cur = cur.Add(4 * time.Minute)
	}

	if got := countBrute(events); got != 0 {
		t.Fatalf("slow trickle (1 failure / 4m, Window 5m) must never trip brute-force, got %d", got)
	}
	// Only the failures genuinely inside the last window may remain: at this
	// cadence at most 2 (the current one plus the prior 4m-old one). A larger
	// slice would mean old failures were ratcheted forward instead of aging out.
	d.mu.Lock()
	n := len(d.fails["45.9.148.99"])
	d.mu.Unlock()
	if n > 2 {
		t.Fatalf("retained in-window failures = %d, want <= 2 (older must age out, not ratchet forward)", n)
	}
}

func TestRepeatedCollapseCounts(t *testing.T) {
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5}, slog.Default())
	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	// One collapsed line representing 5 attempts should trip the threshold.
	d.handle(Record{Outcome: OutcomeFailed, IP: "2.2.2.2", User: "root", Times: 5}, emit)
	if got := countBrute(events); got != 1 {
		t.Fatalf("expected repeated-collapse to trigger once, got %d", got)
	}
}

// TestTrackedIPsBoundedUnderFlood locks the DoS-resistance bound: no matter how
// many distinct source IPs appear, the sliding-window maps stay capped at
// MaxTrackedIPs. Before the fix these maps only window-filtered per-IP slice
// *contents*, never their keys, so a distributed brute-force cycling through
// fresh source addresses (SSH is the internet's most-targeted brute service)
// grew them without limit — an agent memory-exhaustion DoS. All failures share a
// single fixed clock, so the once-per-Window sweep fires only on the first call
// and the hard cap alone must hold the line.
func TestTrackedIPsBoundedUnderFlood(t *testing.T) {
	base := time.Date(2026, 8, 7, 3, 0, 0, 0, time.UTC)
	cur := base
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5, MaxTrackedIPs: 4}, slog.Default())
	d.now = func() time.Time { return cur }

	emit := func(model.Event) error { return nil }
	// One failure each from far more distinct IPs than the cap allows.
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("45.9.%d.%d", i/256, i%256)
		d.handle(Record{Outcome: OutcomeFailed, IP: ip, User: "root", Times: 1}, emit)
	}

	d.mu.Lock()
	nFails := len(d.fails)
	nAlerts := len(d.lastAlert)
	d.mu.Unlock()
	if nFails > 4 {
		t.Fatalf("fails map must stay capped at MaxTrackedIPs=4, got %d", nFails)
	}
	// |lastAlert| <= |fails| is the invariant that keeps alert bookkeeping bounded.
	if nAlerts > nFails {
		t.Fatalf("lastAlert (%d) must never exceed fails (%d)", nAlerts, nFails)
	}
}

// TestStaleIPsPruned proves the time-gated sweep actually reclaims memory: an IP
// whose only failure has aged past the window is deleted from the map on a later
// failure from a different IP, not left to linger. This is the steady-state
// counterpart to the hard cap — without it a long-lived agent seeing a slow
// trickle of one-off scanners would accrete dead keys between cap evictions.
func TestStaleIPsPruned(t *testing.T) {
	base := time.Date(2026, 8, 7, 3, 0, 0, 0, time.UTC)
	cur := base
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5}, slog.Default())
	d.now = func() time.Time { return cur }
	emit := func(model.Event) error { return nil }

	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.1.1", User: "root", Times: 1}, emit)
	// Advance past the window so the first IP is stale, then a fresh IP fails and
	// triggers the sweep (>= Window since lastPrune).
	cur = base.Add(6 * time.Minute)
	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.2.2", User: "root", Times: 1}, emit)

	d.mu.Lock()
	_, staleTracked := d.fails["45.9.1.1"]
	_, freshTracked := d.fails["45.9.2.2"]
	n := len(d.fails)
	d.mu.Unlock()
	if staleTracked {
		t.Fatal("an IP whose failures aged out of the window must be pruned")
	}
	if !freshTracked {
		t.Fatal("the fresh IP must remain tracked")
	}
	if n != 1 {
		t.Fatalf("only the fresh IP should remain, got %d", n)
	}
}

// TestActiveAttackerSurvivesCapEviction proves the bound never sacrifices the
// attacker it is currently observing: even with the map already full of other
// IPs, the IP being processed reaches the threshold and fires, and is not the
// one evicted (its newest timestamp is `now`, the map maximum). This guards the
// core correctness property — bounding memory must not blind the detector to a
// live, in-progress brute-force.
func TestActiveAttackerSurvivesCapEviction(t *testing.T) {
	base := time.Date(2026, 8, 7, 3, 0, 0, 0, time.UTC)
	cur := base
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 5, MaxTrackedIPs: 2}, slog.Default())
	d.now = func() time.Time { return cur }

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	// Fill the map with filler IPs at t0.
	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.3.1", User: "x", Times: 1}, emit)
	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.3.2", User: "x", Times: 1}, emit)

	// A strictly-later collapsed burst from the attacker crosses the threshold in
	// one line. It momentarily overflows the cap, but eviction must spare it.
	cur = base.Add(1 * time.Second)
	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.9.9", User: "root", Times: 5}, emit)

	if got := countBrute(events); got != 1 {
		t.Fatalf("active attacker must still trigger under cap pressure, got %d", got)
	}
	d.mu.Lock()
	_, attackerTracked := d.fails["45.9.9.9"]
	n := len(d.fails)
	d.mu.Unlock()
	if !attackerTracked {
		t.Fatal("the IP being processed must never be the eviction victim")
	}
	if n > 2 {
		t.Fatalf("map must be back within the cap after eviction, got %d", n)
	}
}

func TestBruteDeliveryFailureDoesNotCommitCooldown(t *testing.T) {
	base := time.Date(2026, 8, 13, 4, 0, 0, 0, time.UTC)
	var logs bytes.Buffer
	d := New(Config{Window: 5 * time.Minute, MaxFailures: 2}, slog.New(slog.NewTextHandler(&logs, nil)))
	d.now = func() time.Time { return base }
	rec := Record{Outcome: OutcomeFailed, IP: "45.9.148.99", User: "SSH_USER_SECRET", Times: 2}

	d.handle(rec, func(model.Event) error { panic("SSH_DELIVERY_SECRET") })
	if !d.lastAlert[rec.IP].IsZero() {
		t.Fatal("failed delivery committed alert cooldown")
	}
	if strings.Contains(logs.String(), "SSH_DELIVERY_SECRET") {
		t.Fatalf("panic value leaked to logs: %s", logs.String())
	}
	var events []model.Event
	d.handle(rec, func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 1 || d.lastAlert[rec.IP] != base {
		t.Fatalf("healthy retry failed: events=%d lastAlert=%v", len(events), d.lastAlert[rec.IP])
	}
}

func TestEventsDoNotExposeUsername(t *testing.T) {
	secret := "SSH_USERNAME_SECRET"
	d := New(Config{Window: time.Minute, MaxFailures: 1}, nil)
	var events []model.Event
	emit := func(event model.Event) error { events = append(events, event); return nil }
	d.handle(Record{Outcome: OutcomeAccepted, IP: "45.9.148.99", Port: 22, Method: "publickey", User: secret}, emit)
	d.handle(Record{Outcome: OutcomeInvalid, IP: "45.9.148.98", Port: 22, User: secret, Invalid: true, Times: 1}, emit)
	if len(events) != 2 {
		t.Fatalf("events=%d, want 2", len(events))
	}
	for _, event := range events {
		if strings.Contains(fmt.Sprintf("%#v", event), secret) {
			t.Fatalf("username leaked in event: %#v", event)
		}
		if _, ok := event.Entities["user"]; ok {
			t.Fatalf("user entity must be omitted: %#v", event.Entities)
		}
	}
}

func TestFailureSliceBoundedByThreshold(t *testing.T) {
	d := New(Config{Window: time.Minute, MaxFailures: 3}, nil)
	d.handle(Record{Outcome: OutcomeFailed, IP: "45.9.148.99", Times: maxRepeatedAttempts}, func(model.Event) error { return nil })
	if got := len(d.fails["45.9.148.99"]); got != 3 {
		t.Fatalf("failure slice len=%d, want threshold 3", got)
	}

	d = New(Config{Window: time.Minute, MaxFailures: maxRepeatedAttempts + 100}, nil)
	if d.cfg.MaxFailures != maxRepeatedAttempts {
		t.Fatalf("MaxFailures=%d, want cap %d", d.cfg.MaxFailures, maxRepeatedAttempts)
	}
}

func TestHandleRejectsNonIPRecord(t *testing.T) {
	d := New(Config{MaxFailures: 1}, nil)
	called := false
	d.handle(Record{Outcome: OutcomeAccepted, IP: "not-an-ip", User: "x"}, func(model.Event) error { called = true; return nil })
	d.handle(Record{Outcome: OutcomeFailed, IP: "not-an-ip", Times: 10}, func(model.Event) error { called = true; return nil })
	if called || len(d.fails) != 0 {
		t.Fatalf("invalid IP mutated state or emitted: called=%v fails=%v", called, d.fails)
	}
}
