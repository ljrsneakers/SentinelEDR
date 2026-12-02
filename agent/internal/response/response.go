// Package response turns detection findings into automated host actions. For
// P1 the only action is firewall IP blocking, driven by findings that carry a
// Data["recommend"] == "block_ip" hint (e.g. SSH brute-force). Every action is
// gated by policy (enable switch, whitelist, reserved/non-routable-IP guard,
// dedup) and produces a Before/After audit event so the operator can see exactly
// what changed and why.
//
// The reserved-IP guard (classifyReserved) is a safety invariant shared with the
// center: auto-response NEVER blocks a loopback/private/link-local/CGNAT/doc-range
// target, because under NAT/reverse-proxy/bastion topologies a recorded source IP
// can be the host's own internal gateway and DROPping it would self-DoS the box.
// It applies to BOTH trigger paths — a local finding (Handle) and a center
// command (BlockIP) — so the "never block reserved addresses" rule holds even when
// the agent is disconnected and acting autonomously.
package response

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// Blocker is the subset of a firewall backend the manager drives. IPs handed to
// it are always valid (non-nil) and routable (the manager rejects reserved /
// non-routable targets before ever calling Block).
type Blocker interface {
	Name() string
	Block(ctx context.Context, ip net.IP) error
	Unblock(ctx context.Context, ip net.IP) error
	List(ctx context.Context) ([]string, error)
}

// Config controls the response manager.
type Config struct {
	Enabled   bool
	Whitelist []string      // IPs/CIDRs that must never be blocked
	TTL       time.Duration // 0 = permanent; else Sweep auto-unblocks after TTL
	MaxActive int           // maximum in-flight + committed blocks
}

const (
	defaultMaxActive = 16_384
	hardMaxActive    = 65_536
)

// Manager applies response policy and executes blocks through a Blocker.
type Manager struct {
	cfg    Config
	b      Blocker
	log    *slog.Logger
	method string
	nets   []*net.IPNet
	ips    map[string]bool

	mu        sync.Mutex
	active    map[string]activeLease   // ip -> current reservation / committed block
	ttls      map[string]time.Duration // ip -> per-command TTL override (else cfg.TTL)
	nextLease uint64
	ops       [operationLockStripes]sync.Mutex

	now func() time.Time // injectable clock for tests
}

type activeLease struct {
	at time.Time
	id uint64
}

const operationLockStripes = 256

// NewManager builds a Manager, parsing the whitelist into IPs and CIDRs.
func NewManager(cfg Config, b Blocker, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	if cfg.MaxActive <= 0 || cfg.MaxActive > hardMaxActive {
		cfg.MaxActive = defaultMaxActive
	}
	m := &Manager{
		cfg:    cfg,
		b:      b,
		log:    log,
		method: safeBlockerName(b),
		ips:    map[string]bool{},
		active: map[string]activeLease{},
		ttls:   map[string]time.Duration{},
		now:    time.Now,
	}
	for _, w := range cfg.Whitelist {
		if _, n, err := net.ParseCIDR(w); err == nil {
			m.nets = append(m.nets, n)
		} else if ip := net.ParseIP(w); ip != nil {
			m.ips[ip.String()] = true
		}
	}
	return m
}

// operationLock serializes firewall mutations for one IP without making a slow
// operation block unrelated addresses. A fixed stripe table is itself bounded;
// hash collisions only reduce concurrency and cannot weaken correctness.
func (m *Manager) operationLock(ip net.IP) *sync.Mutex {
	h := uint32(2166136261)
	for _, b := range ip.To16() {
		h ^= uint32(b)
		h *= 16777619
	}
	return &m.ops[h%operationLockStripes]
}

// newLeaseLocked returns a generation-distinct lease. Callers hold m.mu.
// Generation, rather than time alone, distinguishes an unblock/re-block that
// occurs under an injected or coarse clock returning the same timestamp.
func (m *Manager) newLeaseLocked() activeLease {
	m.nextLease++
	if m.nextLease == 0 {
		m.nextLease++
	}
	return activeLease{at: m.now(), id: m.nextLease}
}

func (m *Manager) whitelisted(ip net.IP) bool {
	if m.ips[ip.String()] {
		return true
	}
	for _, n := range m.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Handle inspects one detection event and, if it recommends an IP block and
// policy permits, performs the block and emits an audit event via emit. It is
// safe to call concurrently; each IP is reserved under the lock before the
// (slow) firewall call so duplicate blocks never race.
func (m *Manager) Handle(ctx context.Context, ev model.Event, emit func(model.Event)) {
	if !m.cfg.Enabled {
		return
	}
	if rec, _ := ev.Data["recommend"].(string); rec != "block_ip" {
		return
	}
	ipStr := strings.TrimSpace(ev.Entities["ip"])
	ip := net.ParseIP(ipStr)
	if ip == nil {
		safeResponseLog(m.log, slog.LevelWarn, "block requested with invalid ip", "source_seq", ev.Seq)
		return
	}
	if m.whitelisted(ip) {
		safeResponseLog(m.log, slog.LevelInfo, "block skipped: whitelisted", "ip", ip.String())
		safeEmit(emit, m.audit(ev, ip, model.SevInfo, "IP block skipped (whitelisted)", "skipped", 0, 0, nil))
		return
	}
	// Never auto-block a reserved / non-routable target. On the local path this is
	// the last line of defense: when the agent is cut off from the center the
	// center's identical guard cannot run, so a chain whose source IP resolves to
	// the internal gateway (NAT/reverse-proxy/bastion) must not be DROPped here —
	// that would self-DoS the host. See classifyReserved (reserved.go).
	if cat, reserved := classifyReserved(ip); reserved {
		safeResponseLog(m.log, slog.LevelInfo, "block skipped: reserved/non-routable", "ip", ip.String(), "class", cat)
		safeEmit(emit, m.audit(ev, ip, model.SevInfo, "IP block skipped (reserved/non-routable)", "skipped", 0, 0, nil))
		return
	}
	op := m.operationLock(ip)
	op.Lock()

	// Reserve the IP so concurrent handlers don't double-block. Reservations
	// count toward the capacity before the slow backend call, preventing a burst
	// of distinct addresses from all passing the limit concurrently.
	m.mu.Lock()
	if _, ok := m.active[ip.String()]; ok {
		m.mu.Unlock()
		op.Unlock()
		return
	}
	if len(m.active) >= m.cfg.MaxActive {
		m.mu.Unlock()
		op.Unlock()
		safeResponseLog(m.log, slog.LevelWarn, "block skipped: response capacity reached", "max_active", m.cfg.MaxActive)
		safeEmit(emit, m.audit(ev, ip, model.SevMedium, "IP block skipped (capacity)", "skipped", 0, 0, errResponseCapacityReached))
		return
	}
	lease := m.newLeaseLocked()
	m.active[ip.String()] = lease
	m.mu.Unlock()

	before, _ := callList(m.b, ctx)
	if callBlock(m.b, ctx, ip) {
		m.mu.Lock()
		if current, ok := m.active[ip.String()]; ok && current.id == lease.id {
			delete(m.active, ip.String()) // release reservation so a retry can happen
		}
		m.mu.Unlock()
		op.Unlock()
		safeResponseLog(m.log, slog.LevelError, "firewall block failed", "ip", ip.String(), "method", m.method)
		safeEmit(emit, m.audit(ev, ip, model.SevMedium, "IP block FAILED", "failed", len(before), len(before), errFirewallOperationFailed))
		return
	}
	after, _ := callList(m.b, ctx)
	op.Unlock()
	safeResponseLog(m.log, slog.LevelInfo, "ip blocked",
		"ip", ip.String(), "method", m.method,
		"rules_before", len(before), "rules_after", len(after))
	safeEmit(emit, m.audit(ev, ip, model.SevHigh, "IP blocked", "blocked", len(before), len(after), nil))
}

// BlockIP is the command-channel entrypoint: it blocks ip on the firewall under
// the same policy as an autonomous Handle — whitelist skip, under-lock dedup,
// TTL bookkeeping — but is driven by a center heartbeat command (see
// internal/command) rather than a local finding. It satisfies command.Firewaller.
//
// ttl overrides the manager's default lease for this IP (0 => cfg.TTL applies
// via Sweep). Free-form command reason text is deliberately removed by the
// command executor before this privileged boundary. The call is idempotent:
// blocking a whitelisted or already-active IP is a no-op success, so re-delivery
// of a command never errors and never double-blocks. mTLS guarantees the command
// was minted by the center for this exact agent (client-cert CN), so trusting it
// here does not widen the trust boundary; net.ParseIP still guards the shell-out.
func (m *Manager) BlockIP(ctx context.Context, ip net.IP, ttl time.Duration) error {
	if ip == nil {
		return errors.New("response: nil ip")
	}
	if m.whitelisted(ip) {
		safeResponseLog(m.log, slog.LevelInfo, "command block skipped: whitelisted", "ip", ip.String())
		return nil // idempotent no-op success
	}
	// Defense-in-depth: the center already refuses to enqueue a block for a
	// reserved/non-routable IP, but re-check here so the invariant holds on the
	// agent regardless of what reaches the command channel. A reserved target is a
	// no-op success (never an error): it cannot be a legitimate block, and erroring
	// would only make a re-delivered command retry forever.
	if cat, reserved := classifyReserved(ip); reserved {
		safeResponseLog(m.log, slog.LevelInfo, "command block skipped: reserved/non-routable", "ip", ip.String(), "class", cat)
		return nil
	}
	op := m.operationLock(ip)
	op.Lock()

	// Reserve under the lock so concurrent commands/handlers never double-block.
	m.mu.Lock()
	if _, ok := m.active[ip.String()]; ok {
		m.mu.Unlock()
		op.Unlock()
		return nil // already blocked; idempotent
	}
	if len(m.active) >= m.cfg.MaxActive {
		m.mu.Unlock()
		op.Unlock()
		safeResponseLog(m.log, slog.LevelWarn, "command block rejected: response capacity reached", "max_active", m.cfg.MaxActive)
		return errResponseCapacityReached
	}
	lease := m.newLeaseLocked()
	m.active[ip.String()] = lease
	if ttl > 0 {
		m.ttls[ip.String()] = ttl
	}
	m.mu.Unlock()

	before, _ := callList(m.b, ctx)
	if callBlock(m.b, ctx, ip) {
		m.mu.Lock()
		if current, ok := m.active[ip.String()]; ok && current.id == lease.id {
			delete(m.active, ip.String()) // release reservation so a retry can happen
			delete(m.ttls, ip.String())
		}
		m.mu.Unlock()
		op.Unlock()
		safeResponseLog(m.log, slog.LevelError, "command firewall block failed", "ip", ip.String(), "method", m.method)
		return errFirewallOperationFailed
	}
	after, _ := callList(m.b, ctx)
	op.Unlock()
	safeResponseLog(m.log, slog.LevelInfo, "command ip blocked",
		"ip", ip.String(), "method", m.method,
		"rules_before", len(before), "rules_after", len(after))
	return nil
}

// UnblockIP is the command-channel entrypoint for lifting a block. It satisfies
// command.Firewaller. Idempotent: unblocking an IP that is not currently active
// still calls the backend (which no-ops on a missing rule) and returns nil, so a
// duplicate unblock command cannot error.
func (m *Manager) UnblockIP(ctx context.Context, ip net.IP) error {
	if ip == nil {
		return errors.New("response: nil ip")
	}
	op := m.operationLock(ip)
	op.Lock()
	m.mu.Lock()
	lease, was := m.active[ip.String()]
	m.mu.Unlock()

	if callUnblock(m.b, ctx, ip) {
		op.Unlock()
		safeResponseLog(m.log, slog.LevelError, "command firewall unblock failed", "ip", ip.String(), "method", m.method)
		return errFirewallOperationFailed
	}
	m.mu.Lock()
	if current, ok := m.active[ip.String()]; was && ok && current.id == lease.id {
		delete(m.active, ip.String())
		delete(m.ttls, ip.String())
	}
	m.mu.Unlock()
	op.Unlock()
	safeResponseLog(m.log, slog.LevelInfo, "command ip unblocked", "ip", ip.String(), "method", m.method, "was_active", was)
	return nil
}

// Sweep auto-unblocks IPs whose lease has elapsed. Wire it to a ticker. Each IP's
// lease is its per-command TTL override when set (BlockIP with ttl>0), else the
// manager's configured cfg.TTL. It is a no-op when there is nothing that can
// expire — cfg.TTL <= 0 (permanent default) and no per-IP override recorded.
func (m *Manager) Sweep(ctx context.Context, emit func(model.Event)) {
	m.mu.Lock()
	if m.cfg.TTL <= 0 && len(m.ttls) == 0 {
		m.mu.Unlock()
		return
	}
	now := m.now()
	// Collect the leases that have elapsed, remembering the exact generation we
	// observed for each. Crucially we do NOT drop the reservations here — the
	// entries stay in m.active until their backend Unblock actually completes.
	//
	// The per-IP operation lock serializes the eventual backend mutation with
	// explicit Unblock and fresh Block calls. Revalidating the generation after
	// acquiring that lock prevents this old sweep candidate from stripping a
	// newer rule installed while it waited.
	type dueLease struct {
		ip    net.IP
		lease activeLease
	}
	var due []dueLease
	for s, lease := range m.active {
		ttl := m.cfg.TTL
		if d, ok := m.ttls[s]; ok && d > 0 {
			ttl = d // per-command override wins
		}
		if ttl <= 0 {
			continue // permanent for this IP
		}
		if now.Sub(lease.at) >= ttl {
			if ip := net.ParseIP(s); ip != nil {
				due = append(due, dueLease{ip: ip, lease: lease})
			}
		}
	}
	m.mu.Unlock()

	for _, l := range due {
		s := l.ip.String()
		op := m.operationLock(l.ip)
		op.Lock()
		// Another explicit Unblock followed by a fresh Block may have completed
		// while this old sweep candidate waited for the IP operation lock. Never
		// let an old generation touch the new generation's firewall rule.
		m.mu.Lock()
		current, currentOK := m.active[s]
		m.mu.Unlock()
		if !currentOK || current.id != l.lease.id {
			op.Unlock()
			continue
		}
		if callUnblock(m.b, ctx, l.ip) {
			op.Unlock()
			// Keep the reservation so the next sweep retries the unblock rather
			// than silently leaking the firewall rule.
			safeResponseLog(m.log, slog.LevelWarn, "auto-unblock failed", "ip", s, "method", m.method)
			continue
		}
		// Finalize under the state lock while still holding the IP operation lock.
		// No same-IP mutation can interleave between backend success and commit.
		m.mu.Lock()
		if current, ok := m.active[s]; ok && current.id == l.lease.id {
			delete(m.active, s)
			delete(m.ttls, s)
		}
		m.mu.Unlock()
		op.Unlock()
		safeResponseLog(m.log, slog.LevelInfo, "auto-unblocked (ttl)", "ip", s)
		if emit != nil {
			safeEmit(emit, model.Event{
				Type: model.EventResponse, Severity: model.SevInfo, Score: 5,
				Title:    "IP auto-unblocked (TTL)",
				Message:  fmt.Sprintf("unblocked %s via %s after TTL", s, m.method),
				TraceKey: s,
				Entities: map[string]string{"ip": s},
				Data:     map[string]any{"action": "unblocked", "method": m.method},
			})
		}
	}
}

// Reconcile re-attaches TTL bookkeeping to blocks that already exist on the
// firewall backend at startup. The kernel iptables/nftables chain survives an
// agent-process restart (ensure never flushes it), but the in-memory lease table
// does not: a fresh Manager tracks nothing. Without this, a TTL'd auto-block
// installed before the restart is never swept and persists forever — silently
// converting a temporary, possibly false-positive block into a permanent one and
// defeating the auto-block TTL safety valve. Reconcile lists the backend's current
// blocks and records a fresh lease for each routable IP not already tracked, so
// Sweep resumes expiring them under cfg.TTL (or a per-IP override, once one is set
// again by a future command).
//
// Blocks are re-leased at now(): the original per-command deadline is not persisted
// (the enqueued command is consumed and acked at the center once, never re-sent),
// so the TTL clock restarts from reconciliation. That bounds a surviving block to
// cfg.TTL after startup instead of forever — a clock reset is acceptable and far
// preferable to a permanent block; a crashloop can only re-extend by cfg.TTL each
// cycle. When cfg.TTL <= 0 the manager is configured for permanent blocks; callers
// gate Reconcile on a positive TTL, so it only runs where expiry is intended.
//
// Concurrency: adoption is under m.mu and idempotent (already-tracked IPs are
// skipped), so it is safe even if the command executor is already consuming — a
// concurrent BlockIP for the same IP and this adoption cannot double-track, and a
// concurrent Unblock only removes state this never relied on. A backend List
// failure is best-effort: the pre-existing rules stay in place (fail-safe: still
// blocked) and the miss is logged, never fatal.
func (m *Manager) Reconcile(ctx context.Context) {
	if !m.cfg.Enabled {
		return
	}
	blocked, failed := callList(m.b, ctx)
	if failed {
		safeResponseLog(m.log, slog.LevelWarn, "response reconcile: backend list failed", "method", m.method)
		return
	}
	adopted := 0
	m.mu.Lock()
	for _, s := range blocked {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue // not an address rule we can own
		}
		key := ip.String()
		if _, ok := m.active[key]; ok {
			continue // already tracked (live lease, or adopted earlier this loop)
		}
		if len(m.active) >= m.cfg.MaxActive {
			safeResponseLog(m.log, slog.LevelWarn,
				"response reconcile: capacity reached; remaining pre-existing blocks not adopted",
				"max_active", m.cfg.MaxActive, "method", m.method)
			break
		}
		m.active[key] = m.newLeaseLocked()
		adopted++
	}
	m.mu.Unlock()
	if adopted > 0 {
		safeResponseLog(m.log, slog.LevelInfo,
			"response reconcile: adopted pre-existing firewall blocks for TTL expiry",
			"count", adopted, "method", m.method)
	}
}

// audit builds a response audit event describing an action taken (or skipped).
func (m *Manager) audit(src model.Event, ip net.IP, sev model.Severity, title, action string, before, after int, cause error) model.Event {
	data := map[string]any{
		"action":       action,
		"method":       m.method,
		"rules_before": before,
		"rules_after":  after,
		"source_seq":   src.Seq,
	}
	if cause != nil {
		data["error"] = cause.Error()
	}
	score := 60
	switch action {
	case "blocked":
		score = 70
	case "failed":
		score = 40
	case "skipped":
		score = 10
	}
	return model.Event{
		Type:     model.EventResponse,
		Severity: sev,
		Score:    score,
		Title:    title,
		Message:  fmt.Sprintf("%s %s via %s", action, ip.String(), m.method),
		TraceKey: ip.String(),
		SiteID:   src.SiteID,
		Entities: map[string]string{"ip": ip.String()},
		Data:     data,
	}
}

var errFirewallOperationFailed = errors.New("firewall operation failed")
var errResponseCapacityReached = errors.New("response capacity reached")

// Backend methods are an untrusted process boundary: the response paths run in
// goroutines outside the collector supervisor. Collapse both errors and panic
// values without exposing dependency-controlled text to logs or audit events.
func safeBlockerName(b Blocker) (name string) {
	name = "unknown"
	defer func() {
		if recover() != nil {
			name = "unknown"
		}
	}()
	candidate := b.Name()
	if len(candidate) == 0 || len(candidate) > 64 {
		return name
	}
	for _, c := range []byte(candidate) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return name
		}
	}
	return candidate
}

func callList(b Blocker, ctx context.Context) (rules []string, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			rules = nil
			failed = true
		}
	}()
	var err error
	rules, err = b.List(ctx)
	return rules, err != nil
}

func callBlock(b Blocker, ctx context.Context, ip net.IP) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return b.Block(ctx, ip) != nil
}

func callUnblock(b Blocker, ctx context.Context, ip net.IP) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return b.Unblock(ctx, ip) != nil
}

// Diagnostics are best-effort: a broken logging Handler must not turn a
// completed firewall mutation into a failed command, suppress its audit event,
// or terminate the TTL maintenance loop. Recovered values are deliberately
// discarded because third-party handlers may panic with sensitive material.
func safeResponseLog(log *slog.Logger, level slog.Level, message string, args ...any) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message, args...)
}

func safeEmit(emit func(model.Event), event model.Event) {
	if emit == nil {
		return
	}
	defer func() { _ = recover() }()
	emit(event)
}
