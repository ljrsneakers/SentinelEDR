package response

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// routableIP is a genuinely routable public placeholder (falls in no reserved
// range), used wherever a test expects a block to actually go through. Reserved /
// doc-range IPs (e.g. 203.0.113.x TEST-NET-3) are refused by classifyReserved, so
// they cannot stand in for a blockable target. Same placeholder the center's
// responder/threatintel tests use, keeping the "must be routable" convention aligned.
const routableIP = "45.9.148.99"

// fakeBlocker records blocked/unblocked IPs and can be made to fail.
type fakeBlocker struct {
	mu           sync.Mutex
	blocked      map[string]bool
	blockErr     error
	unblockErr   error
	listErr      error
	panicName    any
	panicBlock   any
	panicUnblock any
	panicList    any
	blockCall    int
	unblockCall  int
}

func newFakeBlocker() *fakeBlocker { return &fakeBlocker{blocked: map[string]bool{}} }

func (b *fakeBlocker) Name() string {
	if b.panicName != nil {
		panic(b.panicName)
	}
	return "fake"
}

func (b *fakeBlocker) Block(_ context.Context, ip net.IP) error {
	if b.panicBlock != nil {
		panic(b.panicBlock)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blockCall++
	if b.blockErr != nil {
		return b.blockErr
	}
	b.blocked[ip.String()] = true
	return nil
}

func (b *fakeBlocker) Unblock(_ context.Context, ip net.IP) error {
	if b.panicUnblock != nil {
		panic(b.panicUnblock)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unblockCall++
	if b.unblockErr != nil {
		return b.unblockErr
	}
	delete(b.blocked, ip.String())
	return nil
}

func (b *fakeBlocker) List(_ context.Context) ([]string, error) {
	if b.panicList != nil {
		panic(b.panicList)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.listErr != nil {
		return nil, b.listErr
	}
	var out []string
	for ip := range b.blocked {
		out = append(out, ip)
	}
	return out, nil
}

func (b *fakeBlocker) isBlocked(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blocked[ip]
}

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type panicResponseLogHandler struct{}

func (panicResponseLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (panicResponseLogHandler) Handle(context.Context, slog.Record) error {
	panic("sensitive-response-log-sentinel")
}
func (h panicResponseLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panicResponseLogHandler) WithGroup(string) slog.Handler      { return h }

func panicResponseLogger() *slog.Logger { return slog.New(panicResponseLogHandler{}) }

func bruteEvent(ip string) model.Event {
	return model.Event{
		Type: model.EventSSH, Severity: model.SevHigh, Title: "SSH brute-force detected",
		Entities: map[string]string{"ip": ip},
		Data:     map[string]any{"recommend": "block_ip"},
	}
}

func collect() (func(model.Event), *[]model.Event) {
	var mu sync.Mutex
	var evs []model.Event
	return func(e model.Event) {
		mu.Lock()
		evs = append(evs, e)
		mu.Unlock()
	}, &evs
}

func TestHandleBlocksAndAudits(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, testLogger())
	emit, evs := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)

	if !b.isBlocked(routableIP) {
		t.Fatal("ip should be blocked")
	}
	if len(*evs) != 1 || (*evs)[0].Type != model.EventResponse {
		t.Fatalf("expected one response audit event, got %+v", *evs)
	}
	if got := (*evs)[0].Data["action"]; got != "blocked" {
		t.Fatalf("action = %v, want blocked", got)
	}
}

func TestHandleLoggerPanicDoesNotChangeOutcome(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, panicResponseLogger())
	emit, events := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)

	if !b.isBlocked(routableIP) {
		t.Fatal("logger panic changed a completed firewall block")
	}
	if len(*events) != 1 || (*events)[0].Data["action"] != "blocked" {
		t.Fatalf("logger panic suppressed the response audit: %+v", *events)
	}
}

func TestCommandLoggerPanicDoesNotChangeOutcome(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, panicResponseLogger())
	ip := net.ParseIP(routableIP)

	if err := m.BlockIP(context.Background(), ip, time.Hour); err != nil {
		t.Fatalf("block result changed by logger panic: %v", err)
	}
	if !b.isBlocked(routableIP) {
		t.Fatal("command block did not reach the backend")
	}
	if err := m.UnblockIP(context.Background(), ip); err != nil {
		t.Fatalf("unblock result changed by logger panic: %v", err)
	}
	if b.isBlocked(routableIP) {
		t.Fatal("command unblock did not reach the backend")
	}
	m.mu.Lock()
	_, active := m.active[routableIP]
	_, ttl := m.ttls[routableIP]
	m.mu.Unlock()
	if active || ttl {
		t.Fatalf("completed unblock retained state: active=%v ttl=%v", active, ttl)
	}
}

func TestHandleRespectsWhitelist(t *testing.T) {
	b := newFakeBlocker()
	// Whitelist a routable CIDR and block a routable IP inside it, so this test
	// isolates whitelist-skip behavior specifically (a reserved IP would be skipped
	// by classifyReserved regardless — see TestHandleSkipsReservedIP).
	m := NewManager(Config{Enabled: true, Whitelist: []string{"45.9.148.0/24"}}, b, testLogger())
	emit, evs := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)

	if b.isBlocked(routableIP) {
		t.Fatal("whitelisted ip must not be blocked")
	}
	if len(*evs) != 1 || (*evs)[0].Data["action"] != "skipped" {
		t.Fatalf("expected a skipped audit event, got %+v", *evs)
	}
}

func TestHandleDisabledNoop(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: false}, b, testLogger())
	emit, evs := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)

	if b.blockCall != 0 || len(*evs) != 0 {
		t.Fatal("disabled manager must do nothing")
	}
}

func TestHandleIgnoresNonBlockAndInvalid(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, testLogger())
	emit, evs := collect()

	// event without a block recommendation
	m.Handle(context.Background(), model.Event{Entities: map[string]string{"ip": "1.2.3.4"}}, emit)
	// block recommendation but a garbage IP
	bad := bruteEvent("not-an-ip")
	m.Handle(context.Background(), bad, emit)

	if b.blockCall != 0 || len(*evs) != 0 {
		t.Fatalf("must ignore non-block and invalid-ip events, got %d calls / %d events", b.blockCall, len(*evs))
	}
}

func TestHandleDedupsSameIP(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, testLogger())
	emit, _ := collect()

	for i := 0; i < 5; i++ {
		m.Handle(context.Background(), bruteEvent(routableIP), emit)
	}
	if b.blockCall != 1 {
		t.Fatalf("expected a single block call, got %d", b.blockCall)
	}
}

func TestHandleBoundsActiveBlocks(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true, MaxActive: 2}, b, testLogger())
	emit, events := collect()
	for _, ip := range []string{"45.9.148.99", "45.9.148.100", "45.9.148.101"} {
		m.Handle(context.Background(), bruteEvent(ip), emit)
	}
	if b.blockCall != 2 {
		t.Fatalf("block calls = %d, want capacity-bounded 2", b.blockCall)
	}
	m.mu.Lock()
	active := len(m.active)
	m.mu.Unlock()
	if active != 2 {
		t.Fatalf("active blocks = %d, want 2", active)
	}
	if len(*events) != 3 || (*events)[2].Data["action"] != "skipped" || (*events)[2].Data["error"] != errResponseCapacityReached.Error() {
		t.Fatalf("capacity audit = %+v", *events)
	}
}

type gatedBlocker struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func newGatedBlocker() *gatedBlocker {
	return &gatedBlocker{started: make(chan struct{}), release: make(chan struct{})}
}

func (b *gatedBlocker) Name() string { return "gated" }

func (b *gatedBlocker) Block(ctx context.Context, _ net.IP) error {
	b.mu.Lock()
	b.calls++
	first := b.calls == 1
	b.mu.Unlock()
	if !first {
		return nil
	}
	close(b.started)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *gatedBlocker) Unblock(context.Context, net.IP) error  { return nil }
func (b *gatedBlocker) List(context.Context) ([]string, error) { return nil, nil }

func TestHandleCapacityCountsInflightReservation(t *testing.T) {
	b := newGatedBlocker()
	released := false
	defer func() {
		if !released {
			close(b.release)
		}
	}()
	m := NewManager(Config{Enabled: true, MaxActive: 1}, b, testLogger())
	done := make(chan struct{})
	go func() {
		m.Handle(context.Background(), bruteEvent("45.9.148.99"), nil)
		close(done)
	}()
	select {
	case <-b.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first block did not reach backend")
	}

	emit, events := collect()
	m.Handle(context.Background(), bruteEvent("45.9.148.100"), emit)
	b.mu.Lock()
	calls := b.calls
	b.mu.Unlock()
	if calls != 1 {
		t.Fatalf("concurrent backend calls = %d, want capacity-bounded 1", calls)
	}
	if len(*events) != 1 || (*events)[0].Data["error"] != errResponseCapacityReached.Error() {
		t.Fatalf("inflight capacity audit = %+v", *events)
	}
	close(b.release)
	released = true
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("first block did not complete")
	}
}

func TestCommandCapacityReleasesAfterUnblock(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true, MaxActive: 1}, b, testLogger())
	first := net.ParseIP("45.9.148.99")
	second := net.ParseIP("45.9.148.100")
	if err := m.BlockIP(context.Background(), first, 0); err != nil {
		t.Fatalf("first block: %v", err)
	}
	if err := m.BlockIP(context.Background(), second, 0); !errors.Is(err, errResponseCapacityReached) {
		t.Fatalf("capacity error = %v, want synthetic capacity error", err)
	}
	if err := m.UnblockIP(context.Background(), first); err != nil {
		t.Fatalf("unblock first: %v", err)
	}
	if err := m.BlockIP(context.Background(), second, 0); err != nil {
		t.Fatalf("block after capacity release: %v", err)
	}
}

func TestResponseDoesNotRepeatUntrustedReasons(t *testing.T) {
	const secret = "sensitive-response-reason-sentinel"
	b := newFakeBlocker()
	var logs bytes.Buffer
	m := NewManager(Config{Enabled: true}, b, slog.New(slog.NewTextHandler(&logs, nil)))
	event := bruteEvent("45.9.148.99")
	event.Title = secret
	emit, events := collect()
	m.Handle(context.Background(), event, emit)
	if err := m.BlockIP(context.Background(), net.ParseIP("45.9.148.100"), 0); err != nil {
		t.Fatalf("command block: %v", err)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("untrusted reason leaked to logs: %s", logs.String())
	}
	for _, event := range *events {
		if strings.Contains(event.Title, secret) || strings.Contains(event.Message, secret) {
			t.Fatalf("untrusted reason leaked to audit text: %+v", event)
		}
		for _, value := range event.Data {
			if text, ok := value.(string); ok && strings.Contains(text, secret) {
				t.Fatalf("untrusted reason leaked to audit data: %+v", event.Data)
			}
		}
	}
}

func TestHandleBlockFailureAuditsAndReleases(t *testing.T) {
	b := newFakeBlocker()
	b.blockErr = errors.New("iptables missing")
	m := NewManager(Config{Enabled: true}, b, testLogger())
	emit, evs := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)
	if len(*evs) != 1 || (*evs)[0].Data["action"] != "failed" {
		t.Fatalf("expected a failed audit event, got %+v", *evs)
	}
	// reservation released -> a later successful attempt can block
	b.blockErr = nil
	m.Handle(context.Background(), bruteEvent(routableIP), emit)
	if !b.isBlocked(routableIP) {
		t.Fatal("retry after failure should block")
	}
}

func TestResponseBackendFailuresAreSyntheticAndContained(t *testing.T) {
	const secret = "sensitive-response-backend-sentinel"
	for _, tc := range []struct {
		name  string
		setup func(*fakeBlocker)
	}{
		{name: "block error", setup: func(b *fakeBlocker) { b.blockErr = errors.New(secret) }},
		{name: "block panic", setup: func(b *fakeBlocker) { b.panicBlock = secret }},
		{name: "list error", setup: func(b *fakeBlocker) { b.listErr = errors.New(secret) }},
		{name: "list panic", setup: func(b *fakeBlocker) { b.panicList = secret }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBlocker()
			tc.setup(b)
			var logs bytes.Buffer
			m := NewManager(Config{Enabled: true}, b, slog.New(slog.NewTextHandler(&logs, nil)))
			emit, events := collect()
			m.Handle(context.Background(), bruteEvent(routableIP), emit)
			if strings.Contains(logs.String(), secret) {
				t.Fatalf("backend value leaked to logs: %s", logs.String())
			}
			for _, event := range *events {
				if strings.Contains(event.Message, secret) || strings.Contains(event.Title, secret) {
					t.Fatalf("backend value leaked to audit event: %+v", event)
				}
				if value, ok := event.Data["error"].(string); ok && strings.Contains(value, secret) {
					t.Fatalf("backend value leaked to audit data: %+v", event.Data)
				}
			}
		})
	}
}

func TestResponseBackendNameAndEmitPanicsAreContained(t *testing.T) {
	const secret = "sensitive-response-name-sentinel"
	b := newFakeBlocker()
	b.panicName = secret
	var logs bytes.Buffer
	m := NewManager(Config{Enabled: true}, b, slog.New(slog.NewTextHandler(&logs, nil)))
	m.Handle(context.Background(), bruteEvent(routableIP), func(model.Event) { panic(secret) })
	if !b.isBlocked(routableIP) {
		t.Fatal("emit panic changed successful block result")
	}
	if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "method=unknown") {
		t.Fatalf("backend name was not safely normalized: %s", logs.String())
	}
}

func TestSweepBackendFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "sensitive-response-unblock-sentinel"
	for _, tc := range []struct {
		name  string
		setup func(*fakeBlocker)
	}{
		{name: "error", setup: func(b *fakeBlocker) { b.unblockErr = errors.New(secret) }},
		{name: "panic", setup: func(b *fakeBlocker) { b.panicUnblock = secret }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBlocker()
			var logs bytes.Buffer
			m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, slog.New(slog.NewTextHandler(&logs, nil)))
			base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			m.now = func() time.Time { return base }
			m.Handle(context.Background(), bruteEvent(routableIP), nil)
			m.now = func() time.Time { return base.Add(2 * time.Hour) }
			tc.setup(b)
			m.Sweep(context.Background(), nil)

			m.mu.Lock()
			_, active := m.active[routableIP]
			m.mu.Unlock()
			if !active {
				t.Fatal("failed auto-unblock removed reservation instead of retaining retry")
			}
			if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "auto-unblock failed") {
				t.Fatalf("unblock failure log not synthetic: %s", logs.String())
			}
		})
	}
}

func TestCommandBackendFailuresReturnOnlySyntheticError(t *testing.T) {
	const secret = "sensitive-response-command-sentinel"
	for _, tc := range []struct {
		name  string
		setup func(*fakeBlocker)
		call  func(*Manager) error
	}{
		{
			name:  "block error",
			setup: func(b *fakeBlocker) { b.blockErr = errors.New(secret) },
			call:  func(m *Manager) error { return m.BlockIP(context.Background(), net.ParseIP(routableIP), 0) },
		},
		{
			name:  "block panic",
			setup: func(b *fakeBlocker) { b.panicBlock = secret },
			call:  func(m *Manager) error { return m.BlockIP(context.Background(), net.ParseIP(routableIP), 0) },
		},
		{
			name:  "unblock error",
			setup: func(b *fakeBlocker) { b.unblockErr = errors.New(secret) },
			call:  func(m *Manager) error { return m.UnblockIP(context.Background(), net.ParseIP(routableIP)) },
		},
		{
			name:  "unblock panic",
			setup: func(b *fakeBlocker) { b.panicUnblock = secret },
			call:  func(m *Manager) error { return m.UnblockIP(context.Background(), net.ParseIP(routableIP)) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBlocker()
			tc.setup(b)
			var logs bytes.Buffer
			m := NewManager(Config{Enabled: true}, b, slog.New(slog.NewTextHandler(&logs, nil)))
			err := tc.call(m)
			if !errors.Is(err, errFirewallOperationFailed) || strings.Contains(err.Error(), secret) {
				t.Fatalf("command failure = %v, want synthetic error", err)
			}
			if strings.Contains(logs.String(), secret) {
				t.Fatalf("command backend value leaked to logs: %s", logs.String())
			}
		})
	}
}

func TestUnblockFailurePreservesLeaseForRetry(t *testing.T) {
	for _, panicBackend := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "panic"}[panicBackend], func(t *testing.T) {
			b := newFakeBlocker()
			m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
			if err := m.BlockIP(context.Background(), net.ParseIP(routableIP), 2*time.Hour); err != nil {
				t.Fatalf("initial block: %v", err)
			}
			if panicBackend {
				b.panicUnblock = "secret"
			} else {
				b.unblockErr = errors.New("secret")
			}
			if err := m.UnblockIP(context.Background(), net.ParseIP(routableIP)); !errors.Is(err, errFirewallOperationFailed) {
				t.Fatalf("unblock failure = %v, want synthetic error", err)
			}

			m.mu.Lock()
			_, active := m.active[routableIP]
			ttl := m.ttls[routableIP]
			m.mu.Unlock()
			if !active || ttl != 2*time.Hour || !b.isBlocked(routableIP) {
				t.Fatalf("failed unblock lost lease: active=%v ttl=%s blocked=%v", active, ttl, b.isBlocked(routableIP))
			}
		})
	}
}

func TestSweepUnblocksExpired(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return base }
	emit, _ := collect()

	m.Handle(context.Background(), bruteEvent(routableIP), emit)
	if !b.isBlocked(routableIP) {
		t.Fatal("should be blocked")
	}

	// advance past TTL and sweep
	m.now = func() time.Time { return base.Add(2 * time.Hour) }
	m.Sweep(context.Background(), emit)
	if b.isBlocked(routableIP) {
		t.Fatal("expired ip should have been auto-unblocked")
	}
}

func TestSweepLoggerPanicDoesNotStopLaterLeases(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return base }
	addresses := []string{routableIP, "45.9.148.100"}
	for _, address := range addresses {
		if err := m.BlockIP(context.Background(), net.ParseIP(address), 0); err != nil {
			t.Fatalf("initial block %s: %v", address, err)
		}
	}

	// Install the failing dependency only after setup. Whichever map entry Sweep
	// visits first must not prevent the other expired lease from being processed.
	m.log = panicResponseLogger()
	m.now = func() time.Time { return base.Add(2 * time.Hour) }
	emit, events := collect()
	m.Sweep(context.Background(), emit)

	for _, address := range addresses {
		if b.isBlocked(address) {
			t.Fatalf("logger panic left expired rule %s installed", address)
		}
		m.mu.Lock()
		_, active := m.active[address]
		m.mu.Unlock()
		if active {
			t.Fatalf("logger panic left expired lease %s active", address)
		}
	}
	if b.unblockCall != len(addresses) || len(*events) != len(addresses) {
		t.Fatalf("sweep progress = %d unblocks / %d audits, want %d each", b.unblockCall, len(*events), len(addresses))
	}
}

// TestReconcileAdoptsPreexistingBlocksSoTTLResumes proves the restart-safety fix.
// Firewall blocks survive an agent-process restart in the kernel chain, but the
// in-memory lease table is rebuilt empty (NewManager). Without Reconcile, Sweep is
// a permanent no-op for those rules (nothing in m.active) and a temporary, possibly
// false-positive block would persist forever. Reconcile adopts each pre-existing
// block into a fresh lease so Sweep resumes expiring it under cfg.TTL.
//
// Falsification: emptying Reconcile's body (or removing the resp.Reconcile call at
// startup) leaves m.active at 0 after reconciliation and leaves both IPs blocked
// after the post-TTL Sweep — both assertions below then fail.
func TestReconcileAdoptsPreexistingBlocksSoTTLResumes(t *testing.T) {
	b := newFakeBlocker()
	// Two blocks installed before the restart: present on the backend, unknown to
	// the fresh Manager.
	b.blocked[routableIP] = true
	b.blocked["45.9.148.100"] = true

	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return base }

	m.mu.Lock()
	pre := len(m.active)
	m.mu.Unlock()
	if pre != 0 {
		t.Fatalf("fresh manager must track no leases, got %d", pre)
	}

	m.Reconcile(context.Background())

	m.mu.Lock()
	adopted := len(m.active)
	m.mu.Unlock()
	if adopted != 2 {
		t.Fatalf("Reconcile must adopt 2 pre-existing blocks, got %d", adopted)
	}

	// Advance past the TTL: the adopted leases must now sweep, lifting the blocks
	// that would otherwise have been permanent.
	m.now = func() time.Time { return base.Add(2 * time.Hour) }
	emit, _ := collect()
	m.Sweep(context.Background(), emit)

	if b.isBlocked(routableIP) || b.isBlocked("45.9.148.100") {
		t.Fatal("adopted blocks must be auto-unblocked after TTL")
	}
}

// TestReconcileListFailureIsFailSafe proves a backend List error during startup
// reconciliation is swallowed (best-effort): pre-existing rules are left in place
// (still blocked — fail-safe) and nothing is adopted, rather than panicking or
// clearing state.
func TestReconcileListFailureIsFailSafe(t *testing.T) {
	b := newFakeBlocker()
	b.blocked[routableIP] = true // survives on the backend
	b.listErr = errors.New("iptables unavailable")
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())

	m.Reconcile(context.Background())

	m.mu.Lock()
	adopted := len(m.active)
	m.mu.Unlock()
	if adopted != 0 {
		t.Fatalf("failed List must adopt nothing, got %d", adopted)
	}
	if !b.isBlocked(routableIP) {
		t.Fatal("fail-safe: pre-existing block must remain installed")
	}
}

// reentrantBlocker reproduces same-IP operations arriving inside Sweep's backend
// Unblock deterministically. The hook runs without the blocker mutex and gets a
// short chance to complete before the stale Unblock mutates its state. Old code
// completes the hook in that window; per-IP serialization intentionally holds it
// until the old lease commits.
type reentrantBlocker struct {
	mu        sync.Mutex
	blocked   map[string]bool
	blockCall int
	onUnblock func(ip net.IP)
	fired     bool
}

func newReentrantBlocker() *reentrantBlocker {
	return &reentrantBlocker{blocked: map[string]bool{}}
}

func (b *reentrantBlocker) Name() string { return "fake" }

func (b *reentrantBlocker) Block(_ context.Context, ip net.IP) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blockCall++
	b.blocked[ip.String()] = true
	return nil
}

func (b *reentrantBlocker) Unblock(_ context.Context, ip net.IP) error {
	b.mu.Lock()
	first := !b.fired && b.onUnblock != nil
	if first {
		b.fired = true
	}
	hook := b.onUnblock
	b.mu.Unlock()

	if first {
		started := make(chan struct{})
		done := make(chan struct{})
		go func() {
			close(started)
			hook(ip)
			close(done)
		}()
		<-started
		// Without per-IP serialization the hook completes immediately inside
		// the stale sweep window. With serialization it waits until this backend
		// call returns and the old lease commits.
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}

	b.mu.Lock()
	delete(b.blocked, ip.String())
	b.mu.Unlock()
	return nil
}

func (b *reentrantBlocker) List(_ context.Context) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for ip := range b.blocked {
		out = append(out, ip)
	}
	return out, nil
}

func (b *reentrantBlocker) isBlocked(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blocked[ip]
}

// TestSweepSerializesFreshHandle locks the M4.67a same-IP operation boundary. A
// finding arriving while an expired rule is being removed must run after the old
// sweep commits and install a fresh tracked rule; dropping it as an active dedup
// would leave the attacker unblocked immediately after a new signal.
func TestSweepSerializesFreshHandle(t *testing.T) {
	b := newReentrantBlocker()
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return base }
	emit, _ := collect()

	// Initial block establishes active[X] at t=base.
	m.Handle(context.Background(), bruteEvent(routableIP), emit)
	if !b.isBlocked(routableIP) {
		t.Fatal("should be blocked initially")
	}

	// During the sweep's unblock, a fresh finding for the SAME IP arrives.
	done := make(chan struct{})
	b.onUnblock = func(net.IP) {
		m.Handle(context.Background(), bruteEvent(routableIP), emit)
		close(done)
	}

	m.now = func() time.Time { return base.Add(2 * time.Hour) }
	m.Sweep(context.Background(), emit)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("fresh Handle did not complete after sweep")
	}

	if b.blockCall != 2 {
		t.Fatalf("fresh Handle after sweep blockCall = %d, want 2", b.blockCall)
	}
	m.mu.Lock()
	n := len(m.active)
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("fresh block active entries = %d, want 1", n)
	}
	if !b.isBlocked(routableIP) {
		t.Fatal("fresh finding was not backed by a firewall rule")
	}
}

func TestSweepDoesNotStripExplicitReblockWithSameTimestamp(t *testing.T) {
	b := newReentrantBlocker()
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var clock atomic.Int64
	clock.Store(base.UnixNano())
	m.now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	if err := m.BlockIP(context.Background(), net.ParseIP(routableIP), 0); err != nil {
		t.Fatalf("initial block: %v", err)
	}

	result := make(chan error, 1)
	b.onUnblock = func(ip net.IP) {
		if err := m.UnblockIP(context.Background(), ip); err != nil {
			result <- err
			return
		}
		// Reuse the original timestamp deliberately. Time equality cannot identify
		// lease generations and would let the stale sweep delete this fresh state.
		clock.Store(base.UnixNano())
		result <- m.BlockIP(context.Background(), ip, 0)
	}
	clock.Store(base.Add(2 * time.Hour).UnixNano())
	m.Sweep(context.Background(), nil)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("explicit unblock/reblock: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("explicit unblock/reblock did not complete")
	}

	m.mu.Lock()
	lease, active := m.active[routableIP]
	m.mu.Unlock()
	if !active || !lease.at.Equal(base) {
		t.Fatalf("fresh same-time lease missing: active=%v lease=%+v", active, lease)
	}
	if !b.isBlocked(routableIP) {
		t.Fatal("stale sweep stripped the fresh firewall rule")
	}
}

func TestSweepRevalidatesGenerationAfterOperationLockWait(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true, TTL: time.Hour}, b, testLogger())
	ip := net.ParseIP(routableIP)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return base }
	if err := m.BlockIP(context.Background(), ip, 0); err != nil {
		t.Fatalf("initial block: %v", err)
	}

	op := m.operationLock(ip)
	op.Lock()
	snapshotted := make(chan struct{})
	var once sync.Once
	m.now = func() time.Time {
		once.Do(func() { close(snapshotted) })
		return base.Add(2 * time.Hour)
	}
	done := make(chan struct{})
	go func() {
		m.Sweep(context.Background(), nil)
		close(done)
	}()
	select {
	case <-snapshotted:
	case <-time.After(2 * time.Second):
		op.Unlock()
		t.Fatal("sweep did not snapshot leases")
	}

	// Wait until Sweep releases m.mu after collecting the old due generation,
	// then model a fresh same-time generation that completed first on this stripe.
	m.mu.Lock()
	old := m.active[routableIP]
	m.nextLease++
	fresh := activeLease{at: old.at, id: m.nextLease}
	m.active[routableIP] = fresh
	m.mu.Unlock()
	op.Unlock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sweep did not finish")
	}

	m.mu.Lock()
	current, active := m.active[routableIP]
	m.mu.Unlock()
	if !active || current.id != fresh.id || !b.isBlocked(routableIP) {
		t.Fatalf("stale sweep touched fresh generation: active=%v current=%+v blocked=%v", active, current, b.isBlocked(routableIP))
	}
	if b.unblockCall != 0 {
		t.Fatalf("stale sweep called backend %d time(s), want 0", b.unblockCall)
	}
}
