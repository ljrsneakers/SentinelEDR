package ssh

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
	"github.com/sentineledr/agent/internal/util/tailer"
)

// Config controls the SSH collector.
type Config struct {
	AuthLog     string
	Window      time.Duration
	MaxFailures int
	Whitelist   []string // plain IPs or CIDRs
	// MaxTrackedIPs caps how many distinct source IPs are held in the
	// sliding-window state at once. Beyond this the least-recently-active IP is
	// evicted, so a distributed brute-force cycling through fresh source
	// addresses cannot exhaust agent memory. Defaults to 16384.
	MaxTrackedIPs int
}

// Detector tails the auth log, emits per-login events, and raises a
// brute-force finding when an IP exceeds MaxFailures within Window.
type Detector struct {
	cfg  Config
	log  *slog.Logger
	nets []*net.IPNet
	ips  map[string]bool

	mu        sync.Mutex
	fails     map[string][]time.Time
	lastAlert map[string]time.Time
	lastPrune time.Time // last stale-sweep time; see boundStateLocked

	now func() time.Time // injectable clock for tests
}

// New builds a Detector, parsing the whitelist into IPs and CIDRs.
func New(cfg Config, log *slog.Logger) *Detector {
	if cfg.Window <= 0 {
		cfg.Window = 5 * time.Minute
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = 10
	}
	if cfg.MaxFailures > maxRepeatedAttempts {
		cfg.MaxFailures = maxRepeatedAttempts
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = 16384
	}
	d := &Detector{
		cfg:       cfg,
		log:       log,
		ips:       map[string]bool{},
		fails:     map[string][]time.Time{},
		lastAlert: map[string]time.Time{},
		now:       time.Now,
	}
	for _, w := range cfg.Whitelist {
		if _, ipnet, err := net.ParseCIDR(w); err == nil {
			d.nets = append(d.nets, ipnet)
		} else if ip := net.ParseIP(w); ip != nil {
			d.ips[ip.String()] = true
		}
	}
	return d
}

func (d *Detector) Name() string { return "ssh" }

// Run implements collector.Collector.
func (d *Detector) Run(ctx context.Context, emit collector.Emit) error {
	t := &tailer.Tailer{Path: d.cfg.AuthLog, FromEnd: true}
	return t.Run(ctx, func(line string) {
		if rec, ok := Parse(line); ok {
			d.handle(rec, emit)
		}
	})
}

func (d *Detector) whitelisted(ipStr string) bool {
	if d.ips[ipStr] {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range d.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// handle updates sliding-window state and emits events. Exported-ish behaviour
// is unit-testable via the injected clock.
func (d *Detector) handle(rec Record, emit collector.Emit) {
	now := d.now()
	ip := net.ParseIP(rec.IP)
	if ip == nil {
		return
	}
	rec.IP = ip.String()

	if rec.Outcome == OutcomeAccepted {
		if !emitSSHEvent(emit, d.acceptedEvent(rec, now)) {
			d.safeLogEmitFailure()
		}
		return
	}

	if !rec.IsFailure() || d.whitelisted(rec.IP) {
		return
	}
	if rec.Times <= 0 {
		rec.Times = 1
	}
	if rec.Times > maxRepeatedAttempts {
		rec.Times = maxRepeatedAttempts
	}

	d.mu.Lock()
	cutoff := now.Add(-d.cfg.Window)
	win := d.fails[rec.IP]
	kept := win[:0]
	for _, ts := range win {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	// Append this record's new failures at their real arrival time. A syslog
	// "message repeated N times" record collapses N near-simultaneous failures
	// that we can only place at now.
	for i := 0; i < rec.Times; i++ {
		kept = append(kept, now)
	}
	// Retain the REAL failure timestamps rather than rewriting every kept entry
	// to now. Collapsing to now ratcheted the whole window forward on each event,
	// so a slow trickle at just under the Window cadence (whose oldest failures
	// SHOULD age past the cutoff) instead accumulated monotonically to the
	// threshold — a false brute-force, and with auto-response a false block_ip
	// against a benign slow source. Bound the slice to the newest MaxFailures
	// entries: more than that cannot change a ">= MaxFailures" decision, so
	// dropping the oldest excess is lossless, and the newest entry stays now so
	// the stale-sweep/eviction bookkeeping in boundStateLocked is unaffected.
	if excess := len(kept) - d.cfg.MaxFailures; excess > 0 {
		kept = kept[:copy(kept, kept[excess:])]
	}
	d.fails[rec.IP] = kept
	count := len(kept)
	trigger := count >= d.cfg.MaxFailures && now.Sub(d.lastAlert[rec.IP]) >= d.cfg.Window
	// Keep tracking state bounded no matter how many distinct source IPs appear.
	d.boundStateLocked(now)
	d.mu.Unlock()

	if !trigger {
		return
	}
	if !emitSSHEvent(emit, d.bruteEvent(rec, count, now)) {
		d.safeLogEmitFailure()
		return
	}
	d.mu.Lock()
	// A concurrent handler may already have committed a newer alert.
	if now.After(d.lastAlert[rec.IP]) {
		d.lastAlert[rec.IP] = now
	}
	d.mu.Unlock()
}

func (d *Detector) acceptedEvent(rec Record, now time.Time) model.Event {
	return model.Event{
		Type:      model.EventSSH,
		Severity:  model.SevInfo,
		Score:     10,
		Title:     "SSH login accepted",
		Message:   fmt.Sprintf("SSH login accepted from %s via %s", rec.IP, rec.Method),
		TraceKey:  rec.IP,
		Entities:  map[string]string{"ip": rec.IP},
		Data:      map[string]any{"method": rec.Method, "port": rec.Port},
		Timestamp: now,
	}
}

func (d *Detector) bruteEvent(rec Record, count int, now time.Time) model.Event {
	return model.Event{
		Type:     model.EventSSH,
		Severity: model.SevHigh,
		Score:    85,
		Title:    "SSH brute-force detected",
		Message: fmt.Sprintf("%d failed logins from %s within %s",
			count, rec.IP, d.cfg.Window),
		TraceKey: rec.IP,
		Entities: map[string]string{"ip": rec.IP},
		Data: map[string]any{
			"fail_count":     count,
			"window_seconds": int(d.cfg.Window.Seconds()),
			"recommend":      "block_ip",
			"invalid_user":   rec.Invalid,
		},
		Timestamp: now,
	}
}

// emitSSHEvent reports whether the pipeline accepted event. The SSH source is
// non-blocking (its sliding window uses processing time, so waiting would
// compress backlogged failures into false brute-force bursts); a rejected
// brute-force alert leaves lastAlert uncommitted so the next failure retries.
func emitSSHEvent(emit collector.Emit, event model.Event) (ok bool) {
	if emit == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return emit(event) == nil
}

func (d *Detector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	if d.log != nil {
		d.log.Error("ssh event delivery failed; will retry")
	}
}

// boundStateLocked keeps the per-IP tracking maps from growing without limit.
// It combines two guards, both required:
//
//   - A time-gated stale sweep (at most once per Window) reclaims IPs whose most
//     recent failure — and whose last alert — have aged out of the window. This
//     keeps steady-state memory proportional to the *active* attacker set rather
//     than the all-time set, without paying an O(n) sweep on every failure.
//   - A hard cap evicts the least-recently-active IP whenever the map would
//     exceed MaxTrackedIPs. This is the real DoS backstop: a distributed
//     brute-force cycling through fresh source IPs adds one key per attempt and
//     would otherwise grow fails/lastAlert unbounded between sweeps.
//
// The IP just processed is never a victim: its slice was refreshed with `now`
// (the map maximum), so neither the sweep nor the cap can drop it. Under an
// extreme flood the cap may evict an IP a few failures shy of the threshold —
// trading a little recall for guaranteed bounded memory, the safe direction for
// an availability-critical agent. Caller must hold d.mu.
//
// lastAlert stays bounded implicitly: an alert timestamp never exceeds its IP's
// newest failure timestamp, so any IP kept in lastAlert is also kept in fails,
// and eviction drops both together — hence |lastAlert| <= |fails| <= cap.
func (d *Detector) boundStateLocked(now time.Time) {
	cutoff := now.Add(-d.cfg.Window)

	// Time-gated stale sweep. The hard cap below guarantees the bound between
	// sweeps, so running this only once per Window is sufficient and cheap.
	if now.Sub(d.lastPrune) >= d.cfg.Window {
		d.lastPrune = now
		for ip, win := range d.fails {
			// Slices are append-ordered, so the last element is the newest.
			if len(win) == 0 || !win[len(win)-1].After(cutoff) {
				delete(d.fails, ip)
			}
		}
		for ip, t := range d.lastAlert {
			// t <= cutoff means the re-alert cooldown has fully elapsed, so a
			// missing entry behaves identically — safe to reclaim.
			if !t.After(cutoff) {
				delete(d.lastAlert, ip)
			}
		}
	}

	// Hard cap: at most one key was added this call, so evicting a single
	// least-recently-active IP is enough to restore the bound.
	if len(d.fails) > d.cfg.MaxTrackedIPs {
		d.evictOldestLocked()
	}
}

// evictOldestLocked removes the IP whose most recent failure is the oldest,
// along with its alert bookkeeping. Caller must hold d.mu.
func (d *Detector) evictOldestLocked() {
	var victim string
	var oldest time.Time
	found := false
	for ip, win := range d.fails {
		// An empty slice (should not normally occur) sorts as oldest.
		var newest time.Time
		if len(win) > 0 {
			newest = win[len(win)-1]
		}
		if !found || newest.Before(oldest) {
			victim, oldest, found = ip, newest, true
		}
	}
	if found {
		delete(d.fails, victim)
		delete(d.lastAlert, victim)
	}
}
