// Package vulnscan is a security-baseline / misconfiguration scanner. On a
// periodic tick it inspects a host's service configuration and sensitive-file
// permissions and emits one vuln event per newly-found weakness — a
// world-readable /etc/shadow, a passwordless Redis reachable on 0.0.0.0, an SSH
// daemon permitting root password login, and so on. Findings are de-duplicated
// so a standing misconfiguration alerts once, not on every tick, and a key is
// pruned once the weakness is fixed so a regression re-alerts.
//
// Scope & non-goals. This collector is deliberately a *configuration* baseline
// checker, not a CVE/version scanner: every check is a pure, deterministic read
// of an on-disk config file or a stat of a sensitive path, so it needs no
// external vulnerability feed, no network calls, and no privileged syscalls.
// CVE / package-version comparison is a separate, feed-backed milestone.
//
// Portability & safety. Every checker reads under Config.Root and treats a
// missing/unreadable file as "nothing to report" (skip, never error), so the
// collector degrades to an empty result on a non-Linux dev box and unit tests
// drive it against a fixture tree rooted at a temp dir. It never writes, never
// executes, and reads each file with a bounded reader — inspecting a host's
// security posture must not itself weaken or destabilise the host.
//
// Center integration. Events carry Type=="vuln", an event type the center
// storage layer already accepts, so no center change is needed. A high/critical
// finding crosses the center's actionability bar and becomes a finding row;
// lower-severity hardening nits are retained as raw events only. The offending
// file/endpoint is the "file" entity and the TraceKey, so repeat findings on the
// same target group together.
//
// File split (mirrors the process / network collectors so the checks and the
// orchestration stay independently testable):
//   - vulnscan.go  this file: public types, the Run loop, dedup and event shaping.
//   - sshd.go      checkSSHD(root)       []Finding — /etc/ssh/sshd_config baseline (prefix sshd*).
//   - datastore.go checkDatastores(root) []Finding — Redis/MySQL config baseline  (prefix ds*).
//   - perms.go     checkPerms(root)      []Finding — sensitive-file permissions   (prefix perm*).
package vulnscan

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// Severity-band fallback scores. When a checker leaves Finding.Score zero, the
// score is derived from its Severity via scoreForSeverity using these bands, so
// every emitted event carries a non-zero 0-100 pre-score.
const (
	scoreLow      = 20
	scoreMedium   = 50
	scoreHigh     = 75
	scoreCritical = 92
)

// Collector defaults.
const (
	// defaultScanInterval is long: a security baseline is slow-moving, so
	// re-reading config every 15 minutes is ample and keeps the collector cheap.
	defaultScanInterval = 15 * time.Minute
	// defaultRoot is the filesystem root the checkers resolve their absolute
	// config/paths under; "" defaults here. Injectable so tests point at a fixture.
	defaultRoot = "/"
	// maxEvidenceLen caps a finding's evidence snippet (runes).
	maxEvidenceLen = 200
	// maxSeenKeys bounds the de-dup table across scans that cannot authorize
	// absence pruning. An incomplete scan retains every committed key, and a
	// host can be incomplete on every tick (e.g. /home or sshd_config reached
	// through a symlink, which the rooted no-follow reader refuses), so keys of
	// drop-ins and home directories that have since disappeared would otherwise
	// accumulate forever. Four rules enumerate a directory (sudoers.d, cron.d,
	// /etc/ssh host keys, /home) and each listing is capped at vsMaxDirEntries,
	// so this bound equals the most enumeration-driven keys one scan can observe;
	// the remaining rules use a few dozen fixed targets. A realistic host holds a
	// handful of findings. Keys are "category|rule|path" with a single <=255-byte
	// name component, so the table stays within a few MiB even at the bound, and
	// the per-scan alive map preallocated from it stays bounded too.
	maxSeenKeys = 4 * vsMaxDirEntries
)

// Finding is one baseline weakness produced by a checker. Unlike the process /
// network rule catalogs (a uniform weight mapped to severity), a baseline check
// knows its own severity — an exposed passwordless datastore is inherently
// critical, an enabled X11 forward merely informational — so Severity is set by
// the checker and carried through verbatim. Score may be left 0 to accept the
// severity-band default.
type Finding struct {
	ID       string         // stable rule id, e.g. "redis_no_auth"
	Category string         // grouping: "ssh" | "datastore" | "perms"
	Title    string         // human-readable one-line title
	Severity model.Severity // checker-assigned severity (info..critical)
	Score    int            // 0-100 local pre-score; 0 => derived from Severity
	Target   string         // the file/endpoint the finding is about (TraceKey + entity)
	Detail   string         // one-line human description of the weakness / remediation
	Evidence string         // short snippet of the offending directive/mode
	Data     map[string]any // extra structured detail merged into Event.Data
}

// Config controls the vulnscan collector.
type Config struct {
	// ScanInterval is the re-scan cadence; <= 0 defaults to 15m.
	ScanInterval time.Duration
	// Root is the filesystem root the checkers resolve paths under; "" defaults
	// to "/". Injectable so tests can point the collector at a fixture tree.
	Root string
}

// Collector runs the baseline checkers on a ticker and emits vuln events for
// newly-found weaknesses. It is single-goroutine (Run drives the only loop), so
// its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the weakness clears; bounded by maxSeenKeys)
}

// New builds a vulnscan collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.Root == "" {
		cfg.Root = defaultRoot
	}
	return &Collector{cfg: cfg, log: log, seen: make(map[string]bool)}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "vulnscan" }

// Run scans immediately (so standing misconfigurations surface at startup) then
// on every tick until ctx is cancelled.
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	c.scan(emit)
	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			c.scan(emit)
		}
	}
}

// scan runs every checker and emits newly-found weaknesses. Partial scans may
// report positive facts, but never authorize absence pruning.
func (c *Collector) scan(emit collector.Emit) {
	findings, complete := c.gatherComplete()
	if !complete {
		c.safeLogScanIncomplete()
	}
	c.emitFindingsMode(findings, emit, complete)
}

// emitFindings emits an event for each finding not already reported, then prunes
// dedup keys for weaknesses absent from this run so a later regression re-alerts.
// Split from scan so the dedup/prune logic is unit-testable independently of the
// checkers' filesystem inputs.
func (c *Collector) emitFindings(findings []Finding, emit collector.Emit) bool {
	return c.emitFindingsMode(findings, emit, true)
}

// emitFindingsMode commits a dedup key only after the pipeline accepts its
// event. After the first rejection the pass stops emitting but still walks
// every finding, so the pruning and bound below run exactly as on a fully
// delivered pass and unsent keys are retried next scan. prune must be false
// when any configured input was unreadable or truncated. Across incomplete
// scans the table is bounded by maxSeenKeys: past it, keys not observed in this
// scan are dropped, exactly as a complete scan would.
func (c *Collector) emitFindingsMode(findings []Finding, emit collector.Emit, prune bool) bool {
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, f := range findings {
		key := dedupKey(f)
		alive[key] = true
		if !delivered || c.seen[key] {
			continue
		}
		if !emitVulnscanEvent(emit, c.event(f)) {
			c.safeLogEmitFailure()
			delivered = false
			continue
		}
		c.seen[key] = true
	}
	if prune {
		c.dropUnobserved(alive)
	} else if len(c.seen) > maxSeenKeys {
		// An incomplete scan cannot prove absence, so stale keys normally survive
		// it. Past the bound, fall back to the complete-scan rule: keep every key
		// observed in this scan and drop the rest. Dropping a key can only re-alert
		// it later (a duplicate), never suppress a finding, and a still-observed
		// key is never re-emitted, so a live set above the bound cannot turn into a
		// per-tick alert storm that floods the shared event buffer.
		if c.dropUnobserved(alive) > 0 {
			c.safeLogSeenBounded()
		}
	}
	return delivered
}

// dropUnobserved deletes every de-dup key not observed in the current scan and
// reports how many were removed.
func (c *Collector) dropUnobserved(alive map[string]bool) int {
	dropped := 0
	for k := range c.seen {
		if !alive[k] {
			delete(c.seen, k)
			dropped++
		}
	}
	return dropped
}

func emitVulnscanEvent(emit collector.Emit, event model.Event) (ok bool) {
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

func (c *Collector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	c.log.Error("vulnscan event delivery failed; will retry")
}

func (c *Collector) safeLogScanIncomplete() {
	defer func() { _ = recover() }()
	c.log.Error("vulnscan scan incomplete; state retained")
}

func (c *Collector) safeLogSeenBounded() {
	defer func() { _ = recover() }()
	c.log.Warn("vulnscan dedup state reached bound on incomplete scan; unobserved keys dropped")
}

// gather collects findings from every baseline checker under the configured
// root. Each checker is portable and best-effort: on a host missing the relevant
// config/paths it returns nil, so gather returns nil and scan emits nothing.
func (c *Collector) gatherComplete() ([]Finding, bool) {
	var findings []Finding
	sshFindings, sshComplete := checkSSHDComplete(c.cfg.Root)
	dsFindings, dsComplete := checkDatastoresComplete(c.cfg.Root)
	permFindings, permComplete := checkPermsComplete(c.cfg.Root)
	findings = append(findings, sshFindings...)
	findings = append(findings, dsFindings...)
	findings = append(findings, permFindings...)
	return findings, sshComplete && dsComplete && permComplete
}

// dedupKey identifies "the same weakness on the same target" so a standing
// misconfiguration alerts once across scans.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The offending file/endpoint is the
// "file" entity and the TraceKey, so repeat findings on one target group and (on
// the center) tie to any attack-chain signal touching the same artifact.
func (c *Collector) event(f Finding) model.Event {
	score := f.Score
	if score == 0 {
		score = scoreForSeverity(f.Severity)
	}

	data := map[string]any{
		"attack_type": "misconfig",
		"category":    f.Category,
		"rule":        f.ID,
		"target":      f.Target,
	}
	if f.Detail != "" {
		data["detail"] = f.Detail
	}
	if f.Evidence != "" {
		data["evidence"] = truncate(f.Evidence, maxEvidenceLen)
	}
	for k, v := range f.Data {
		if _, taken := data[k]; !taken {
			data[k] = v
		}
	}

	entities := map[string]string{}
	if f.Target != "" {
		entities["file"] = f.Target
	}

	msg := f.Title
	if f.Detail != "" {
		msg = f.Title + ": " + f.Detail
	}

	return model.Event{
		Type:     model.EventVuln,
		Severity: normalizeSeverity(f.Severity),
		Score:    score,
		Title:    f.Title,
		Message:  msg,
		TraceKey: traceKey(f),
		Entities: entities,
		Data:     data,
	}
}

// scoreForSeverity gives a mid-band 0-100 score for a severity, used when a
// checker leaves Finding.Score zero.
func scoreForSeverity(sev model.Severity) int {
	switch sev {
	case model.SevCritical:
		return scoreCritical
	case model.SevHigh:
		return scoreHigh
	case model.SevMedium:
		return scoreMedium
	case model.SevLow:
		return scoreLow
	default:
		return scoreLow
	}
}

// normalizeSeverity defaults an unset/unknown checker severity to medium so an
// event never ships an empty severity (which the center would coerce anyway).
func normalizeSeverity(sev model.Severity) model.Severity {
	switch sev {
	case model.SevInfo, model.SevLow, model.SevMedium, model.SevHigh, model.SevCritical:
		return sev
	default:
		return model.SevMedium
	}
}

// traceKey ties findings on the same artifact together; the target path/endpoint
// is stable and unique enough to serve directly.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "vuln:" + f.Target
	}
	return "vuln:" + f.Category + ":" + f.ID
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
