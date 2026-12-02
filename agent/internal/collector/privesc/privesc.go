// Package privesc is the privilege-surface baseline collector. The set of
// programs and policy on a host that can raise privilege — setuid/setgid binaries,
// files carrying Linux capabilities (the security.capability xattr), and explicit
// high-risk passwordless sudo grants — form the attack surface an intruder both
// abuses and expands: a legitimate setuid-root binary
// with a known escalation trick (GTFOBins), an attacker-dropped setuid copy of a
// shell in /tmp, a stray `cap_setuid`/`cap_dac_override` grafted onto a helper.
// On a periodic tick this collector enumerates that surface under a set of roots
// and emits one `vuln` event per weakness — an unexpected setuid-root binary, a
// setuid/setgid file in a writable/temp/web/home path, a dangerous file
// capability — so a hardened host stays quiet and drift surfaces immediately.
//
// Scope & non-goals. This is a *posture* baseline, not a runtime EDR probe: every
// check is a pure, deterministic read of on-disk state (an lstat for the mode
// bits, a getxattr for the capability blob, or a bounded sudoers read). It needs no external feed, no
// network, and no privileged syscalls — reading the mode/xattr of a world-visible
// binary requires none. It does not detect in-memory privilege escalation, kernel
// exploits, or process-time capability changes; those are separate milestones.
//
// Portability & safety. Discovery walks each configured root strictly read-only
// and bounded twice (a depth cap and a global visited-entry cap), never following
// symlinks. Capability reading is build-tagged: on Linux it issues one getxattr;
// elsewhere it returns nothing, so a non-Linux build degrades to the setuid/setgid
// bits alone (portably available from fs.FileMode) and unit tests drive the pure
// audits against synthesised privFile slices. The collector never writes, never
// executes, and never modifies — auditing a host's privilege surface must not
// itself alter it.
//
// Center integration. Events carry Type=="vuln", already accepted by the center
// storage layer, so no schema/migration change is needed. Each finding stamps a
// privilege-escalation attack_type (suid_unexpected / sgid_unexpected /
// suid_suspicious_path / capability_escalation) that the center's tacticLookup
// maps to the ATT&CK privilege_escalation tactic, so a genuine escalation-surface
// hit advances the kill chain. The offending binary is the "file" entity and the
// TraceKey, so repeat findings on one path group together.
//
// File split (mirrors vulnscan/siteguard so checks and orchestration stay
// independently testable; sibling files use disjoint identifier prefixes):
//   - privesc.go  this file: public types, the Run loop, dedup and event shaping.
//   - discover.go (dis*) -> discover(cfg) []privFile — the bounded, read-only walk.
//   - suid.go     (su*)  -> suidAudit(files) []Finding — setuid/setgid audit + allowlists.
//   - caps.go     (cap*) -> capAudit(files) []Finding + decodeCaps — capability audit + blob decode.
//   - sudoers.go  -> bounded sudoers/include/alias lexical audit; no sudo execution.
//   - sudo_open_* -> site-root-style FD-anchored safe policy opening.
//   - xattr_linux.go / xattr_other.go -> readCaps(path) — build-tagged getxattr.
package privesc

import (
	"context"
	"io/fs"
	"log/slog"
	"sort"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// Collector defaults.
const (
	// defaultScanInterval is long: the privilege surface is slow-moving, so a
	// 15-minute re-scan is ample and keeps the walk cheap, matching vulnscan/siteguard.
	defaultScanInterval = 15 * time.Minute
	// defaultMaxEntries caps how many filesystem entries a single scan visits across
	// ALL roots combined, bounding work on a host with a huge /usr or /home tree.
	defaultMaxEntries = 200000
	// peMaxWalkDepth bounds descent below each root (levels relative to the root).
	// Deep enough to catch a setuid binary hidden in a nested dot-directory, shallow
	// enough to stay cheap on a large tree.
	peMaxWalkDepth = 12
	// maxEvidenceLen rune-caps evidence strings carried in events.
	maxEvidenceLen = 200
	// maxSeenKeys bounds the de-dup table across scans that cannot authorize
	// absence pruning. An incomplete pass retains every committed key, and a pass
	// stays incomplete for as long as the entry budget truncates a large tree or
	// any directory, mode probe or capability read is denied (routine for an
	// unprivileged agent under /root or on 0700 binaries), so keys of privileged
	// files that have since been removed or renamed would otherwise pile up
	// forever. A hardened host holds no findings and a drifted one a few dozen, so
	// 4,096 leaves >10x headroom even for a host with hundreds of unexpected
	// setuid/setgid/capability files. The key embeds the target path, which the
	// depth cap still lets reach ~3.4 KiB (13 NAME_MAX components), so this bound
	// keeps the worst case near 14 MiB (a typical ~100-byte key: ~0.5 MiB) where
	// 16,384 would allow ~56 MiB of paths an unprivileged user can plant as
	// self-owned setuid files under /tmp.
	maxSeenKeys = 1 << 12

	// Severity-band fallback scores, used when a checker leaves Finding.Score zero.
	scoreLow      = 25
	scoreMedium   = 55
	scoreHigh     = 80
	scoreCritical = 94
)

// Finding categories (grouping dimension; part of the de-dup key and trace key).
const (
	catSUID = "suid"       // setuid/setgid binary findings
	catCap  = "capability" // file-capability (security.capability xattr) findings
	catSudo = "sudo"       // passwordless root sudo policy findings
)

// Attack-type slugs stamped into Event.Data["attack_type"]. Every privilege-surface
// weakness is a genuine escalation vector, so all precise types map (center-side tacticLookup)
// to the ATT&CK privilege_escalation tactic and advance the kill chain. attackDefault
// is a safety-net fallback and is intentionally left unmapped.
const (
	attackSUIDUnexpected = "suid_unexpected"           // setuid-root binary not on the allowlist (standard location)
	attackSGIDUnexpected = "sgid_unexpected"           // setgid binary not on the allowlist
	attackSUIDSuspicious = "suid_suspicious_path"      // setuid/setgid in a writable/temp/web/home/hidden path or a setuid shell => near-certain backdoor
	attackCapEscalation  = "capability_escalation"     // file carries a privilege-granting capability
	attackSudoEscalation = "sudo_privilege_escalation" // non-root subject has high-risk passwordless root sudo
	attackDefault        = "priv_baseline"             // generic fallback (unmapped)
)

// Default roots to enumerate, ordered high-value first: the writable directories an
// attacker favours for a dropped setuid backdoor (/tmp, /var/tmp, /dev/shm, web and
// home roots) lead, and the large stock system trees (/usr last) trail. Order matters
// because discovery shares a bounded entry budget across roots — see discover's
// per-root floor (disRootLimit) — so the roots where the critical suid_suspicious_path
// finding fires are visited before a packed /usr can draw down the shared pool.
var defaultRoots = []string{
	"/tmp", "/var/tmp", "/dev/shm",
	"/www/wwwroot", "/var/www",
	"/home", "/root",
	"/etc", "/opt",
	"/bin", "/sbin",
	"/usr",
}

// Config controls the privesc collector.
type Config struct {
	// Roots are the directories enumerated for privileged binaries; empty =>
	// defaultRoots. Injectable so tests point the collector at a fixture tree.
	Roots []string
	// ScanInterval is the re-scan cadence; <= 0 defaults to defaultScanInterval.
	ScanInterval time.Duration
	// MaxEntries caps filesystem entries visited per scan across all roots; <= 0
	// defaults to defaultMaxEntries.
	MaxEntries int
	// SystemRoot anchors fixed system configuration paths. It is intentionally not
	// exposed through YAML; production uses "/" and tests inject a fixture root.
	SystemRoot string
}

// privFile is one enumerated privilege-bearing file: its path, its file mode
// (carrying the setuid/setgid bits portably) and the decoded capability names, if
// any. It is a pure snapshot (no open handles) so the audits are pure functions of
// a []privFile and are unit-testable without touching a filesystem.
type privFile struct {
	Path string      // absolute path to the binary
	Mode fs.FileMode // full mode incl. ModeSetuid/ModeSetgid
	Caps []string    // decoded capability names (e.g. "cap_setuid"); nil if none
}

// setuid reports whether the setuid bit is set.
func (p privFile) setuid() bool { return p.Mode&fs.ModeSetuid != 0 }

// setgid reports whether the setgid bit is set.
func (p privFile) setgid() bool { return p.Mode&fs.ModeSetgid != 0 }

// Finding is one privilege-surface weakness produced by a checker, before it is
// shaped into an Event. Category groups it; Severity is checker-assigned; Score may
// be left 0 to accept the severity-band fallback; Target is the offending binary
// path (the trace key + "file" entity).
type Finding struct {
	ID         string
	Category   string
	Title      string
	Detail     string
	Evidence   string
	Severity   model.Severity
	Score      int
	Target     string
	AttackType string         // "" => attackDefault
	Data       map[string]any // extra structured detail merged into Event.Data
}

// attackType returns the finding's attack-type slug, defaulting to the generic
// (unmapped) priv_baseline tag so Event.Data always carries a value.
func (f Finding) attackType() string {
	if f.AttackType != "" {
		return f.AttackType
	}
	return attackDefault
}

// Collector runs discovery + the privilege-surface audits on a ticker and emits
// vuln events for newly-found weaknesses. Single-goroutine (Run drives the only
// loop), so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the weakness clears; bounded by maxSeenKeys)
}

// New builds a privesc collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultMaxEntries
	}
	if len(cfg.Roots) == 0 {
		cfg.Roots = append([]string(nil), defaultRoots...)
	}
	if cfg.SystemRoot == "" {
		cfg.SystemRoot = "/"
	}
	return &Collector{cfg: cfg, log: log, seen: make(map[string]bool)}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "privesc" }

// Run scans immediately (so a standing weakness surfaces at startup) then on every
// tick until ctx is cancelled.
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

// scan enumerates the privilege surface, audits it, and emits newly-found weaknesses.
func (c *Collector) scan(emit collector.Emit) {
	findings, complete := c.gather()
	if !complete {
		c.safeLogScanIncomplete()
	}
	c.emitFindingsMode(findings, emit, complete)
}

// gather runs the sudo policy audit plus setuid/setgid and capability discovery.
// A host with no matching policy grant or privileged file yields nil, so scan
// emits nothing.
func (c *Collector) gather() ([]Finding, bool) {
	files, discoveryComplete := discoverComplete(c.cfg)
	findings, sudoComplete := sudoAuditComplete(c.cfg.SystemRoot)
	if len(files) > 0 {
		findings = append(findings, suidAudit(files)...)
		findings = append(findings, capAudit(files)...)
	}
	if len(findings) == 0 {
		return nil, discoveryComplete && sudoComplete
	}
	peSortFindings(findings)
	return findings, discoveryComplete && sudoComplete
}

// emitFindings emits an event for each finding not already reported, then prunes
// dedup keys for weaknesses absent from this run so a later regression re-alerts.
// Split from scan so the dedup/prune logic is unit-testable independently of the
// filesystem inputs.
func (c *Collector) emitFindings(findings []Finding, emit collector.Emit) bool {
	return c.emitFindingsMode(findings, emit, true)
}

// emitFindingsMode reports new facts from partial scans but only authorizes
// absence pruning when every configured input was scanned completely. A dedup
// key is committed only after the pipeline accepts its event; after the first
// rejection the pass stops emitting but still walks every finding, so the
// pruning and bound below run exactly as on a fully delivered pass and unsent
// keys are retried next scan. Across incomplete scans the table is bounded by
// maxSeenKeys: past it, keys not observed in this scan are dropped, exactly as
// a complete scan would.
func (c *Collector) emitFindingsMode(findings []Finding, emit collector.Emit, prune bool) bool {
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, f := range findings {
		key := dedupKey(f)
		alive[key] = true
		if !delivered || c.seen[key] {
			continue
		}
		if !emitPrivescEvent(emit, c.event(f)) {
			c.safeLogEmitFailure()
			delivered = false
			continue
		}
		c.seen[key] = true
	}
	if prune {
		c.dropUnobserved(alive)
	} else if len(c.seen) > maxSeenKeys {
		// An incomplete pass cannot prove absence, so stale keys normally survive
		// it. Past the bound, fall back to the complete-scan rule: keep every key
		// observed in this pass and drop the rest. Dropping a key can only re-alert
		// it later (a duplicate), never suppress a finding, and a still-observed
		// key is never re-emitted, so a live set above the bound cannot turn into
		// a per-tick alert storm that floods the shared buffer.
		if c.dropUnobserved(alive) > 0 {
			c.safeLogSeenBounded()
		}
	}
	return delivered
}

// dropUnobserved deletes every de-dup key not observed in the current pass and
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

func emitPrivescEvent(emit collector.Emit, event model.Event) (ok bool) {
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
	c.log.Error("privesc event delivery failed; will retry")
}

func (c *Collector) safeLogScanIncomplete() {
	defer func() { _ = recover() }()
	c.log.Error("privesc scan incomplete; state retained")
}

func (c *Collector) safeLogSeenBounded() {
	defer func() { _ = recover() }()
	c.log.Warn("privesc dedup state reached bound on incomplete scan; unobserved keys dropped")
}

// dedupKey identifies "the same weakness on the same target" so a standing
// privileged binary alerts once across scans.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The affected binary or policy file
// is the "file" entity and the TraceKey, so repeat findings on one path group and
// (on the center) tie to any attack-chain signal touching the same artifact.
func (c *Collector) event(f Finding) model.Event {
	score := f.Score
	if score == 0 {
		score = scoreForSeverity(f.Severity)
	}

	// The evidence path (see peDisplayPath) replaces the raw target in every
	// field the Center indexes, lists or validates; the three must stay equal.
	display := peDisplayPath(f.Target)
	data := map[string]any{
		"attack_type": f.attackType(),
		"category":    f.Category,
		"rule":        f.ID,
		"target":      display,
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
	if display != "" {
		entities["file"] = display
	}

	msg := f.Title
	if f.Detail != "" {
		msg = f.Title + ": " + f.Detail
	}

	shown := f
	shown.Target = display

	return model.Event{
		Type:     model.EventVuln,
		Severity: normalizeSeverity(f.Severity),
		Score:    score,
		Title:    f.Title,
		Message:  msg,
		TraceKey: traceKey(shown),
		Entities: entities,
		Data:     data,
	}
}

// scoreForSeverity gives a mid-band 0-100 score for a severity, used when a checker
// leaves Finding.Score zero.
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

// normalizeSeverity defaults an unset/unknown checker severity to medium so an event
// never ships an empty severity (which the center would coerce anyway).
func normalizeSeverity(sev model.Severity) model.Severity {
	switch sev {
	case model.SevInfo, model.SevLow, model.SevMedium, model.SevHigh, model.SevCritical:
		return sev
	default:
		return model.SevMedium
	}
}

// traceKey ties findings about the same artifact together; the target path is
// stable and unique enough to serve directly. It shares vulnscan's "vuln:" prefix
// so the center groups a privileged-binary finding with any other vuln signal on
// the same file.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "vuln:" + f.Target
	}
	return "vuln:" + f.Category + ":" + f.ID
}

// peSortFindings orders findings deterministically by (Target, Category, ID) so the
// emitted event stream is stable regardless of check/map iteration order.
func peSortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Target != findings[j].Target {
			return findings[i].Target < findings[j].Target
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].ID < findings[j].ID
	})
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}
