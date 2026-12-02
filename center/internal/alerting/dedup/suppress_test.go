package dedup

// White-box tests: same package so a fake clock can be injected via newWithClock
// and the internal seen-map can be inspected after reaping. This lets the
// sliding-window behavior be asserted deterministically without sleeping.

import (
	"testing"
	"time"
)

// fakeClock is a manually-advanced clock. now() reads the current instant;
// advance moves it forward. Not concurrency-safe (tests drive it serially).
type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time          { return f.t }
func (f *fakeClock) advance(d time.Duration) { f.t = f.t.Add(d) }

// base is a fixed, arbitrary instant so tests never depend on wall-clock time.
func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)}
}

func TestAdmitFirstOccurrenceAllows(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(time.Minute, fc.now)

	allow, collapsed := s.Admit("k")
	if !allow || collapsed != 0 {
		t.Fatalf("first occurrence: allow=%v collapsed=%d, want true/0", allow, collapsed)
	}
}

func TestAdmitSuppressesRepeatsWithinWindow(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)

	if allow, _ := s.Admit("k"); !allow {
		t.Fatal("first must be allowed")
	}
	// Two repeats well inside the window are suppressed.
	fc.advance(1 * time.Minute)
	if allow, _ := s.Admit("k"); allow {
		t.Fatal("repeat at +1m must be suppressed")
	}
	fc.advance(1 * time.Minute)
	if allow, _ := s.Admit("k"); allow {
		t.Fatal("repeat at +2m must be suppressed")
	}
}

func TestAdmitReallowsAfterWindowWithRollup(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)

	if allow, _ := s.Admit("k"); !allow {
		t.Fatal("first must be allowed")
	}
	// Three suppressed repeats during the window.
	for i := 0; i < 3; i++ {
		fc.advance(1 * time.Minute)
		if allow, _ := s.Admit("k"); allow {
			t.Fatalf("repeat #%d must be suppressed", i)
		}
	}
	// At exactly window since the last (first) delivery, it fires again and reports
	// the 3 collapsed repeats. Last delivery was at base (t=0); we've advanced 3m so
	// far, advance 2m more to reach exactly +5m.
	fc.advance(2 * time.Minute)
	allow, collapsed := s.Admit("k")
	if !allow {
		t.Fatal("must re-allow once the window elapses")
	}
	if collapsed != 3 {
		t.Fatalf("collapsed = %d, want 3 (repeats suppressed during the window)", collapsed)
	}
	// After re-firing, the counter resets: an immediate repeat is suppressed again
	// and a subsequent re-fire reports 0 collapsed (nothing between).
	fc.advance(1 * time.Minute)
	if allow, _ := s.Admit("k"); allow {
		t.Fatal("repeat right after re-fire must be suppressed")
	}
	fc.advance(5 * time.Minute)
	if allow, collapsed := s.Admit("k"); !allow || collapsed != 1 {
		t.Fatalf("re-fire = allow %v collapsed %d, want true/1", allow, collapsed)
	}
}

func TestAdmitDistinctKeysAreIndependent(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)

	if allow, _ := s.Admit("a"); !allow {
		t.Fatal("first 'a' must be allowed")
	}
	// A different key is not affected by 'a' being within its window.
	if allow, _ := s.Admit("b"); !allow {
		t.Fatal("first 'b' must be allowed independently of 'a'")
	}
	// 'a' repeat still suppressed; 'b' repeat still suppressed — each tracked apart.
	if allow, _ := s.Admit("a"); allow {
		t.Fatal("'a' repeat must be suppressed")
	}
	if allow, _ := s.Admit("b"); allow {
		t.Fatal("'b' repeat must be suppressed")
	}
}

func TestAdmitNilSuppressorAllowsAll(t *testing.T) {
	var s *Suppressor // disabled sentinel
	for i := 0; i < 3; i++ {
		if allow, collapsed := s.Admit("k"); !allow || collapsed != 0 {
			t.Fatalf("nil suppressor call #%d: allow=%v collapsed=%d, want true/0", i, allow, collapsed)
		}
	}
	if s.Window() != 0 {
		t.Fatalf("nil suppressor Window = %v, want 0", s.Window())
	}
}

func TestNewClampsWindow(t *testing.T) {
	if got := New(0).Window(); got != DefaultWindow {
		t.Fatalf("New(0) window = %v, want DefaultWindow %v", got, DefaultWindow)
	}
	if got := New(-time.Second).Window(); got != DefaultWindow {
		t.Fatalf("New(-1s) window = %v, want DefaultWindow %v", got, DefaultWindow)
	}
	if got := New(7 * time.Minute).Window(); got != 7*time.Minute {
		t.Fatalf("New(7m) window = %v, want 7m", got)
	}
}

func TestReapEvictsFullyExpiredEntries(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)
	s.maxKeys = 2 // force a reap on the third distinct key

	// Two keys fired at t=0.
	s.Admit("k1")
	s.Admit("k2")
	if len(s.seen) != 2 {
		t.Fatalf("seen size = %d, want 2 after two distinct keys", len(s.seen))
	}

	// Advance past the window so k1/k2 are fully expired, then a third distinct key
	// trips the capacity check and reaps them before inserting.
	fc.advance(5 * time.Minute)
	if allow, _ := s.Admit("k3"); !allow {
		t.Fatal("k3 (new key) must be allowed")
	}
	if len(s.seen) != 1 {
		t.Fatalf("seen size = %d after reap, want 1 (only k3 survives)", len(s.seen))
	}
	if _, ok := s.seen["k3"]; !ok {
		t.Fatal("k3 must be the surviving entry")
	}
}

func TestCapacityFailOpenKeepsUnexpiredEntriesBounded(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)
	s.maxKeys = 2

	s.Admit("k1")
	fc.advance(1 * time.Minute) // k1 still inside its window
	s.Admit("k2")

	// 容量已满且两个活跃键均不可回收：第三个键须放行但不入表，内存不能突破上限。
	if allow, _ := s.Admit("k3"); !allow {
		t.Fatal("k3 must be allowed")
	}
	if len(s.seen) != 2 {
		t.Fatalf("seen size = %d, want hard bound 2", len(s.seen))
	}
	if _, tracked := s.seen["k3"]; tracked {
		t.Fatal("k3 must remain untracked while all capacity is active")
	}
	// 未追踪键的重复继续 fail-open，不能因容量压力静默吞告警；既有活跃键仍被抑制。
	if allow, _ := s.Admit("k3"); !allow {
		t.Fatal("untracked k3 repeat must fail open")
	}
	if allow, _ := s.Admit("k1"); allow {
		t.Fatal("tracked active k1 repeat must remain suppressed")
	}
}

func TestRollbackReallowsFailedDelivery(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)

	allow, collapsed, ticket := s.Reserve("k")
	if !allow || collapsed != 0 || ticket == 0 {
		t.Fatalf("reserve = %v/%d/%d, want true/0/nonzero", allow, collapsed, ticket)
	}
	s.Rollback("k", ticket)
	if allow, _, retry := s.Reserve("k"); !allow || retry == 0 {
		t.Fatalf("retry after rollback = allow %v ticket %d, want true/nonzero", allow, retry)
	}
}

func TestStaleRollbackCannotEraseNewerWindow(t *testing.T) {
	fc := newFakeClock()
	s := newWithClock(5*time.Minute, fc.now)

	_, _, initialTicket := s.Reserve("k")
	s.Commit("k", initialTicket)
	fc.advance(5 * time.Minute)
	_, _, oldTicket := s.Reserve("k")
	allow, _, newTicket := s.Reserve("k")
	if !allow || newTicket == 0 || newTicket == oldTicket {
		t.Fatalf("new window = allow %v tickets %d/%d", allow, oldTicket, newTicket)
	}
	s.Commit("k", newTicket)
	s.Rollback("k", oldTicket)
	if allow, _ := s.Admit("k"); allow {
		t.Fatal("stale rollback erased the newer active window")
	}
}

func TestRollbackNoStateSentinelsAreSafe(t *testing.T) {
	var disabled *Suppressor
	disabled.Commit("k", 1)
	disabled.Rollback("k", 1)

	s := newWithClock(time.Minute, newFakeClock().now)
	s.Commit("k", 0)
	s.Commit("missing", 99)
	_, _, pending := s.Reserve("k")
	s.Commit("k", pending+1)
	if len(s.seen["k"].pending) != 1 {
		t.Fatal("unknown commit ticket changed pending state")
	}
	s.Rollback("k", pending)
	s.Rollback("k", 0)
	s.Rollback("missing", 99)
	if len(s.seen) != 0 {
		t.Fatalf("sentinel rollbacks created state: %v", s.seen)
	}
}

func TestPendingReservationsPerKeyAreBoundedFailOpen(t *testing.T) {
	s := newWithClock(time.Minute, newFakeClock().now)
	for i := 0; i < maxPendingPerKey; i++ {
		allow, _, ticket := s.Reserve("hot-key")
		if !allow || ticket == 0 {
			t.Fatalf("reservation %d = allow %v ticket %d", i, allow, ticket)
		}
	}
	allow, _, ticket := s.Reserve("hot-key")
	if !allow || ticket != 0 {
		t.Fatalf("overflow reservation = allow %v ticket %d, want fail-open true/0", allow, ticket)
	}
	if got := len(s.seen["hot-key"].pending); got != maxPendingPerKey {
		t.Fatalf("pending reservations = %d, want hard bound %d", got, maxPendingPerKey)
	}
}

func TestTicketWrapSkipsZero(t *testing.T) {
	s := newWithClock(time.Minute, newFakeClock().now)
	s.next = ^uint64(0)
	allow, _, ticket := s.Reserve("k")
	if !allow || ticket != 1 {
		t.Fatalf("wrapped reserve = allow %v ticket %d, want true/1", allow, ticket)
	}
}
