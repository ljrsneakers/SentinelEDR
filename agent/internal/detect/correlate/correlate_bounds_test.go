package correlate

import (
	"math"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// TestMaxLoginsEvictsOldest locks the DoS-resistance bound: tracked-login state
// is capped at MaxLogins and, at capacity, the *oldest* login is evicted to make
// room — never a newer one. A regression that grew state unbounded, or evicted
// the wrong (freshest) entry, would either leak memory under a login flood or
// silently drop a live session and lose a real attack chain. Uses white-box
// access to m.logins (same package) plus a behavioural cross-check.
func TestMaxLoginsEvictsOldest(t *testing.T) {
	base := time.Date(2026, 8, 6, 3, 0, 0, 0, time.UTC)
	cur := base
	// Cap at 2 so the third accepted login must force one eviction.
	m := newTestManager(t, Config{MaxLogins: 2}, &cur,
		map[string]int{"alice": 1001, "bob": 1002, "carol": 1003})
	got, emit := collect()

	m.Observe(sshAccepted("45.9.148.10", "alice", 1, cur), emit)
	cur = base.Add(1 * time.Minute)
	m.Observe(sshAccepted("45.9.148.11", "bob", 2, cur), emit)
	cur = base.Add(2 * time.Minute)
	m.Observe(sshAccepted("45.9.148.12", "carol", 3, cur), emit)

	m.mu.Lock()
	n := len(m.logins)
	_, aliceTracked := m.logins[1001]
	_, carolTracked := m.logins[1003]
	m.mu.Unlock()
	if n != 2 {
		t.Fatalf("tracked logins must stay capped at 2, got %d", n)
	}
	if aliceTracked {
		t.Fatal("the oldest login (alice) must have been evicted")
	}
	if !carolTracked {
		t.Fatal("the newest login (carol) must be retained")
	}

	// Behavioural proof the *right* entry was dropped: both follow-on commands
	// land well within the 5m window, so only eviction (not expiry) can explain
	// alice failing to chain while carol still does.
	cur = base.Add(2*time.Minute + 10*time.Second)
	m.Observe(procEvent(1001, "reverse_shell", "reverse_shell", 95, model.SevCritical, 4, cur), emit)
	if len(*got) != 0 {
		t.Fatalf("evicted login must not chain, got %d events", len(*got))
	}
	m.Observe(procEvent(1003, "reverse_shell", "reverse_shell", 95, model.SevCritical, 5, cur), emit)
	if len(*got) != 1 {
		t.Fatalf("retained login must still chain, got %d events", len(*got))
	}
}

// TestPruneReclaimsExpiredLogin is the other half of the DoS-resistance story:
// a login older than the window is actually reclaimed from the map on the next
// observeLogin (pruneLocked), not merely ignored at read time. TestWindowExpiry
// proves an expired login does not chain; this proves its memory is freed, so a
// long-lived agent that sees a steady trickle of logins cannot accrete dead
// entries between capacity-triggered evictions.
func TestPruneReclaimsExpiredLogin(t *testing.T) {
	base := time.Date(2026, 8, 6, 3, 0, 0, 0, time.UTC)
	cur := base
	m := newTestManager(t, Config{Window: 5 * time.Minute}, &cur,
		map[string]int{"alice": 1001, "bob": 1002})
	_, emit := collect()

	m.Observe(sshAccepted("45.9.148.10", "alice", 1, cur), emit)
	// Advance past the window; the next accepted login runs pruneLocked first.
	cur = base.Add(6 * time.Minute)
	m.Observe(sshAccepted("45.9.148.11", "bob", 2, cur), emit)

	m.mu.Lock()
	_, aliceStillTracked := m.logins[1001]
	n := len(m.logins)
	m.mu.Unlock()
	if aliceStillTracked {
		t.Fatal("an expired login must be pruned from state, not linger")
	}
	if n != 1 {
		t.Fatalf("only the fresh login should remain after prune, got %d", n)
	}
}

// TestEventUIDCoercion pins the join-key extraction that gates *every*
// correlation: if eventUID stops recognising the concrete type the process
// collector emits (an int in Data["uid"], mirrored as the numeric uid string in
// Entities["user"]), no chain can ever fire. It also locks the precedence
// (Data["uid"] wins over the entity) and the several defensive numeric kinds a
// decoded map[string]any could carry.
func TestEventUIDCoercion(t *testing.T) {
	data := func(v any) model.Event {
		return model.Event{Data: map[string]any{"uid": v}, Entities: map[string]string{}}
	}
	user := func(s string) model.Event {
		return model.Event{Entities: map[string]string{"user": s}}
	}
	cases := []struct {
		name string
		ev   model.Event
		want int
		ok   bool
	}{
		{"data int zero (root)", data(0), 0, true},
		{"data int", data(1000), 1000, true},
		{"data int64", data(int64(1001)), 1001, true},
		{"data uint64", data(uint64(1002)), 1002, true},
		{"data float64 (JSON-decoded)", data(float64(1003)), 1003, true},
		{"data numeric string", data("1004"), 1004, true},
		{"entities user fallback", user("1005"), 1005, true},
		{"data wins over entities", model.Event{
			Data:     map[string]any{"uid": 7},
			Entities: map[string]string{"user": "9"},
		}, 7, true},
		{"missing everything", model.Event{Entities: map[string]string{}}, 0, false},
		{"non-numeric data and user", model.Event{
			Data:     map[string]any{"uid": "root"},
			Entities: map[string]string{"user": "root"},
		}, 0, false},
		{"nil uid, empty user", model.Event{
			Data:     map[string]any{"uid": nil},
			Entities: map[string]string{},
		}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := eventUID(c.ev)
			if got != c.want || ok != c.ok {
				t.Fatalf("eventUID = (%d, %v), want (%d, %v)", got, ok, c.want, c.ok)
			}
		})
	}
}

// TestChainSeverityFloorHigh locks the "a two-signal chain is never merely
// informational" invariant: any high-risk process that clears MinScore lifts the
// correlation to at least High regardless of the process event's own severity
// label, while a Critical process is preserved (only Critical chains are eligible
// for the opt-in auto-block, so this floor must not silently promote to Critical).
func TestChainSeverityFloorHigh(t *testing.T) {
	base := time.Date(2026, 8, 6, 3, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		procSev model.Severity
		want    model.Severity
	}{
		{"low raised to high", model.SevLow, model.SevHigh},
		{"medium raised to high", model.SevMedium, model.SevHigh},
		{"high stays high", model.SevHigh, model.SevHigh},
		{"critical preserved", model.SevCritical, model.SevCritical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cur := base
			m := newTestManager(t, Config{}, &cur, map[string]int{"root": 0})
			got, emit := collect()
			m.Observe(sshAccepted("45.9.148.99", "root", 1, cur), emit)
			cur = base.Add(5 * time.Second)
			// Score >= MinScore so it counts as high-risk irrespective of the label.
			m.Observe(procEvent(0, "reverse_shell", "reverse_shell", 70, c.procSev, 2, cur), emit)
			if len(*got) != 1 {
				t.Fatalf("want 1 event, got %d", len(*got))
			}
			if (*got)[0].Severity != c.want {
				t.Fatalf("chain severity = %q, want %q", (*got)[0].Severity, c.want)
			}
		})
	}
}

// TestEmittedTTLNoOverflowCollapse locks CORR-C2: the dedup-key TTL is computed
// with a saturating double, so an operator-set correlate window large enough that
// the naive 2*Window overflows int64 negative does NOT collapse the dedup.
// validateDurationSeconds (core/config) accepts window_seconds up to
// floor(MaxInt64/time.Second)=9223372036; that Window (~9.22e18 ns) is itself
// valid, but 2*Window wraps to ≈-1.71s. A negative TTL makes pruneEmittedLocked
// delete every key on every observeCommand (the prune runs before the dedup
// check), so each repeated post-login command would re-emit — alert amplification
// and, under Block, a re-issued block_ip. Here two identical high-risk commands
// under such a window must still yield a single de-duplicated correlation, and the
// live key must survive the prune. Reverting emittedTTL to `2*m.cfg.Window` makes
// this test see 2 events (and 0 surviving keys) — the falsification proof.
func TestEmittedTTLNoOverflowCollapse(t *testing.T) {
	base := time.Date(2026, 8, 6, 3, 0, 0, 0, time.UTC)
	cur := base
	// The largest window_seconds config validation accepts; Window stays under
	// MaxInt64 but 2*Window overflows negative without the saturating guard.
	overflowWindow := time.Duration(9223372036) * time.Second
	m := newTestManager(t, Config{Window: overflowWindow}, &cur,
		map[string]int{"root": 0})
	got, emit := collect()

	m.Observe(sshAccepted("45.9.148.99", "root", 1, cur), emit)
	cur = base.Add(30 * time.Second)
	p := procEvent(0, "reverse_shell", "reverse_shell", 95, model.SevCritical, 2, cur)
	m.Observe(p, emit)
	// A second identical command (same ip|pid|rule). With a negative (overflowed)
	// TTL the prune at the top of observeCommand evicts the just-written key and
	// this re-emits; with the saturating TTL it stays de-duped.
	cur = base.Add(60 * time.Second)
	m.Observe(p, emit)

	if len(*got) != 1 {
		t.Fatalf("overflowed dedup TTL collapsed de-dup: want 1 correlation, got %d", len(*got))
	}
	m.mu.Lock()
	n := len(m.emitted)
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("saturating TTL must retain the live dedup key, got %d keys", n)
	}
}

// TestEmittedTTLSaturationBoundary is a white-box unit check on the saturating
// helper itself: normal windows double exactly, and only a window past MaxInt64/2
// saturates (never wraps negative).
func TestEmittedTTLSaturationBoundary(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"default 5m doubles", 5 * time.Minute, 10 * time.Minute},
		{"exactly half maxint doubles", time.Duration(math.MaxInt64 / 2), time.Duration(math.MaxInt64/2) * 2},
		{"just past half saturates", time.Duration(math.MaxInt64/2) + 1, math.MaxInt64},
		{"max accepted window saturates", time.Duration(9223372036) * time.Second, math.MaxInt64},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := emittedTTL(c.in); got != c.want {
				t.Fatalf("emittedTTL(%d) = %d, want %d", c.in, got, c.want)
			}
			if emittedTTL(c.in) <= 0 {
				t.Fatalf("emittedTTL(%d) must stay positive, got %d", c.in, emittedTTL(c.in))
			}
		})
	}
}

// TestChainScoreCappedAt100 locks the score arithmetic: the chain is graver than
// either signal (+5) but must saturate at 100, and the raw pre-bump process score
// is still recorded verbatim in Data for forensic transparency.
func TestChainScoreCappedAt100(t *testing.T) {
	base := time.Date(2026, 8, 6, 3, 0, 0, 0, time.UTC)
	cur := base
	m := newTestManager(t, Config{}, &cur, map[string]int{"root": 0})
	got, emit := collect()

	m.Observe(sshAccepted("45.9.148.99", "root", 1, cur), emit)
	cur = base.Add(5 * time.Second)
	// 98 + 5 = 103 must clamp to 100.
	m.Observe(procEvent(0, "reverse_shell", "reverse_shell", 98, model.SevCritical, 2, cur), emit)
	if len(*got) != 1 {
		t.Fatalf("want 1 event, got %d", len(*got))
	}
	if s := (*got)[0].Score; s != 100 {
		t.Fatalf("chain score must saturate at 100, got %d", s)
	}
	if ps := (*got)[0].Data["process_score"]; ps != 98 {
		t.Fatalf("process_score must record the raw 98, got %v", ps)
	}
}
