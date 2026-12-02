// Package correlate stitches independent primary events into higher-confidence
// multi-signal chains. Its first (M1.4) detector is the post-login high-risk
// command chain: an SSH *accepted* login from an IP, followed shortly by a
// high-risk process attributable to the same user, is a strong host-compromise
// tell that neither signal proves on its own.
//
// The correlator is deliberately event-driven, not a collector: it owns no I/O
// loop and produces no telemetry of its own. It observes the unified event
// stream at the single point where every collector's output converges (the
// pipeline consumer in cmd/agent) and, on a match, emits one synthetic
// EventCorrelation back through the same emit callback. Because that convergence
// point is single-threaded the state here is only ever touched by one goroutine;
// it is still mutex-guarded so the type stays safe if the wiring ever changes.
//
// Join precision. The SSH event carries a username; the process event carries a
// numeric UID (the process collector has no login/session context). The chain is
// keyed on UID: the login's username is resolved to a UID (via an injectable
// resolver, /etc/passwd by default) and only a high-risk process running as that
// exact UID within the window chains. This is what keeps an unrelated www-data
// web-RCE from being blamed on a root SSH login.
//
// Recall is bounded by what the process collector emits. It reports only on a
// fired rule, so a bare post-login `wget payload` that trips nothing is invisible
// here — a deliberate, documented limitation, not a bug. When the username cannot
// be resolved to a UID (unreadable /etc/passwd, or a user absent from it) the
// login is simply not tracked and no chain fires, favouring precision over recall.
//
// Redaction. The correlation event is SYNTHESISED from non-secret identifiers
// only — ip, username, uid, pid, the constant attack_type / rule marker names and
// the SSH auth method. The process cmdline/evidence is never copied in, so no
// secret that rode along a command line can leak through the chain (enforced by a
// sentinel test).
package correlate

import (
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// acceptedLoginTitle is the exact Title the SSH collector stamps on an accepted
// login. Type==EventSSH alone cannot distinguish an accepted login from a
// brute-force alert, so the discriminator is the Title. Keep in lockstep with
// internal/collector/ssh/detector.go.
const acceptedLoginTitle = "SSH login accepted"

const (
	defaultWindow    = 5 * time.Minute
	defaultMinScore  = 65   // includes every current process rule (lowest weight 68)
	defaultMaxLogins = 1024 // bound on tracked logins so a flood cannot grow state unbounded
)

// Config controls the correlator.
type Config struct {
	// Window is how long after an accepted login a high-risk command still chains.
	Window time.Duration
	// MinScore is the minimum process Score treated as "high risk". Defaults to
	// 65, which admits all current process rules; the knob future-proofs against
	// lower-weight informational process detections.
	MinScore int
	// Block, when true, adds recommend=block_ip to a *critical* chain so the
	// responder firewalls the login source IP. Default false: auto-blocking the
	// source of a freshly authenticated session risks locking out a legitimate
	// admin, so this is strictly opt-in.
	Block bool
	// MaxLogins caps tracked login entries. 0 => default.
	MaxLogins int
}

// loginRec is a tracked accepted login awaiting a possible follow-on command.
type loginRec struct {
	ip     string
	user   string
	method string
	port   string
	at     time.Time
	seq    uint64
}

// Manager holds the correlator state.
type Manager struct {
	cfg Config
	log *slog.Logger

	now        func() time.Time         // injectable clock (tests)
	uidForUser func(string) (int, bool) // injectable username->uid resolver (tests)

	mu      sync.Mutex
	logins  map[int]loginRec     // uid -> most-recent accepted login
	emitted map[string]time.Time // dedup key -> when emitted (pruned by 2*Window)
}

// New builds a Manager, filling in defaults and the production /etc/passwd
// resolver. Tests override the now and uidForUser fields directly.
func New(cfg Config, log *slog.Logger) *Manager {
	if cfg.Window <= 0 {
		cfg.Window = defaultWindow
	}
	if cfg.MinScore <= 0 {
		cfg.MinScore = defaultMinScore
	}
	if cfg.MaxLogins <= 0 {
		cfg.MaxLogins = defaultMaxLogins
	}
	pr := newPasswdResolver()
	return &Manager{
		cfg:        cfg,
		log:        log,
		now:        time.Now,
		uidForUser: pr.lookup,
		logins:     make(map[int]loginRec),
		emitted:    make(map[string]time.Time),
	}
}

// Observe inspects one event from the unified stream and, on a completed chain,
// emits a synthetic correlation event via emit. It is cheap (a few map ops under
// a mutex plus at most one emit, which the pipeline handles inline without
// re-queueing) and must stay so — it runs on the pipeline's single consumer
// goroutine, and emit is always called with m.mu released.
func (m *Manager) Observe(ev model.Event, emit collector.Emit) {
	switch {
	case ev.Type == model.EventSSH && ev.Title == acceptedLoginTitle:
		m.observeLogin(ev)
	case ev.Type == model.EventProcess && ev.Score >= m.cfg.MinScore:
		m.observeCommand(ev, emit)
	}
	// Everything else (including our own EventCorrelation output) is ignored, so
	// the emit above can never feed back into a correlation loop.
}

// observeLogin records/refreshes the login window for the resolved UID. A login
// whose username does not resolve to a UID is dropped (no chain can key on it).
func (m *Manager) observeLogin(ev model.Event) {
	user := ev.Entities["user"]
	ip := ev.Entities["ip"]
	if user == "" || ip == "" {
		return
	}
	uid, ok := m.uidForUser(user)
	if !ok {
		m.log.Debug("correlate: login user did not resolve to a uid; not tracking",
			"user", user, "ip", ip)
		return
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	// Bound state: if still at capacity after pruning, evict the oldest login.
	if _, exists := m.logins[uid]; !exists && len(m.logins) >= m.cfg.MaxLogins {
		m.evictOldestLocked()
	}
	m.logins[uid] = loginRec{
		ip:     ip,
		user:   user,
		method: str(ev.Data["method"]),
		port:   str(ev.Data["port"]),
		at:     now,
		seq:    ev.Seq,
	}
}

// observeCommand checks a high-risk process event against the login window and,
// on a match, emits the chained correlation event.
func (m *Manager) observeCommand(ev model.Event, emit collector.Emit) {
	uid, ok := eventUID(ev)
	if !ok {
		return
	}
	now := m.now()
	m.mu.Lock()
	// Reclaim expired dedup keys on the command path too. observeCommand is the
	// sole writer of m.emitted, yet pruning previously ran only via observeLogin's
	// pruneLocked — so on a host with sparse logins a long run of post-login
	// high-risk commands (each a distinct pid, hence a distinct key) would let
	// m.emitted (which, unlike m.logins, has no size cap) grow past its documented
	// 2*Window TTL and never be reclaimed. Pruning here enforces that TTL whenever
	// commands flow, bounding the table to the last 2*Window of activity.
	m.pruneEmittedLocked(now)
	rec, tracked := m.logins[uid]
	if !tracked || now.Sub(rec.at) > m.cfg.Window {
		m.mu.Unlock()
		return
	}
	pid := ev.Entities["pid"]
	rule := str(ev.Data["rule"])
	dedup := rec.ip + "|" + pid + "|" + rule
	if _, seen := m.emitted[dedup]; seen {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	// Emit without holding m.mu (the pipeline handles the chain event inline on
	// this goroutine) and commit the dedup key only once it is accepted, so a
	// rejected chain is raised again by the next matching command.
	if emit(m.chainEvent(rec, ev, uid, now)) != nil {
		return
	}
	m.mu.Lock()
	m.emitted[dedup] = now
	m.mu.Unlock()
}

// chainEvent builds the synthetic correlation event from non-secret identifiers.
func (m *Manager) chainEvent(rec loginRec, proc model.Event, uid int, now time.Time) model.Event {
	attackType := str(proc.Data["attack_type"])
	rule := str(proc.Data["rule"])
	secondsAfter := int(now.Sub(rec.at) / time.Second)
	sev := atLeastHigh(proc.Severity)

	score := proc.Score + 5 // the chain is graver than either signal alone
	if score > 100 {
		score = 100
	}

	data := map[string]any{
		"chain":               "ssh_login->high_risk_command",
		"login_ip":            rec.ip,
		"login_user":          rec.user,
		"login_method":        rec.method,
		"login_port":          rec.port,
		"uid":                 uid,
		"attack_type":         attackType,
		"rule":                rule,
		"process_score":       proc.Score,
		"seconds_after_login": secondsAfter,
		"source_login_seq":    rec.seq,
		"source_process_seq":  proc.Seq,
	}
	// Opt-in, critical-only auto-block of the login source. The responder still
	// re-checks the whitelist and validates the IP before shelling out.
	if m.cfg.Block && sev == model.SevCritical {
		data["recommend"] = "block_ip"
	}

	entities := map[string]string{
		"ip":      rec.ip,
		"user":    rec.user,
		"uid":     strconv.Itoa(uid),
		"pid":     proc.Entities["pid"],
		"process": proc.Entities["process"],
	}

	return model.Event{
		Type:     model.EventCorrelation,
		Severity: sev,
		Score:    score,
		Title:    "Post-login high-risk command",
		Message: fmt.Sprintf("user %s from %s ran a high-risk command (%s) %ds after SSH login",
			rec.user, rec.ip, nonEmpty(attackType, "unknown"), secondsAfter),
		TraceKey: rec.ip, // share the IP so the attack-chain view stitches login+command
		SiteID:   proc.SiteID,
		Entities: entities,
		Data:     data,
	}
}

// pruneLocked drops login and dedup entries older than their retention window.
// Caller holds m.mu.
func (m *Manager) pruneLocked(now time.Time) {
	for uid, rec := range m.logins {
		if now.Sub(rec.at) > m.cfg.Window {
			delete(m.logins, uid)
		}
	}
	m.pruneEmittedLocked(now)
}

// pruneEmittedLocked drops dedup keys past their TTL. Dedup keys live a little
// longer than the login window (2*Window) so a command re-observed right at the
// boundary still de-dups. Caller holds m.mu. It is invoked both from pruneLocked
// (login path) and directly from observeCommand (the path that populates the
// table) so the TTL holds even when logins are sparse.
func (m *Manager) pruneEmittedLocked(now time.Time) {
	ttl := emittedTTL(m.cfg.Window)
	for k, at := range m.emitted {
		if now.Sub(at) > ttl {
			delete(m.emitted, k)
		}
	}
}

// emittedTTL returns the dedup-key lifetime — a little longer than the login
// window (2×Window) so a command re-observed right at the boundary still
// de-dups — while saturating instead of overflowing. validateDurationSeconds
// (core/config) accepts detect.correlate.window_seconds up to
// floor(MaxInt64/time.Second)=9223372036; the resulting Window (~9.22e18 ns) is
// itself valid, but the naive 2×Window wraps int64 negative (≈-1.71s). A negative
// TTL makes pruneEmittedLocked's `now.Sub(at) > ttl` fire for every key on every
// call — and since observeCommand prunes before its dedup check, the table is
// purged each time, collapsing de-dup so each repeated post-login command
// re-emits (and, under Block, re-recommends block_ip). Saturating to MaxInt64
// keeps de-dup working (the safe direction) for any accepted window. Config
// validation guards the upstream Window=seconds×time.Second multiply; this guards
// the ×2 downstream, which that invariant does not cover.
func emittedTTL(window time.Duration) time.Duration {
	if window > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return 2 * window
}

// evictOldestLocked removes the least-recent login. Caller holds m.mu.
func (m *Manager) evictOldestLocked() {
	var oldestUID int
	var oldestAt time.Time
	first := true
	for uid, rec := range m.logins {
		if first || rec.at.Before(oldestAt) {
			oldestUID, oldestAt, first = uid, rec.at, false
		}
	}
	if !first {
		delete(m.logins, oldestUID)
	}
}

// atLeastHigh raises a severity to at least High (a two-signal chain is never
// merely informational), preserving Critical.
func atLeastHigh(s model.Severity) model.Severity {
	if s == model.SevCritical {
		return model.SevCritical
	}
	return model.SevHigh
}

// eventUID extracts the numeric UID a process event ran as, tolerating the
// several concrete types a map[string]any / entity string can hold.
func eventUID(ev model.Event) (int, bool) {
	if v, ok := asInt(ev.Data["uid"]); ok {
		return v, true
	}
	if s := ev.Entities["user"]; s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			return n, true
		}
	}
	return 0, false
}

// asInt coerces the numeric kinds a decoded any may carry into an int.
func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		if x, err := strconv.Atoi(n); err == nil {
			return x, true
		}
	}
	return 0, false
}

// str renders an any as a string for evidence fields, empty for nil.
func str(v any) string {
	switch s := v.(type) {
	case nil:
		return ""
	case string:
		return s
	default:
		return fmt.Sprintf("%v", s)
	}
}

// nonEmpty returns a when non-empty, else fallback.
func nonEmpty(a, fallback string) string {
	if a == "" {
		return fallback
	}
	return a
}
