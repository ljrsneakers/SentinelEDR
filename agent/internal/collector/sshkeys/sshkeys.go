// Package sshkeys is a read-only SSH authorized_keys + PAM residency baseline
// checker. On a periodic tick it inspects the two places an attacker turns SSH
// and PAM into durable, credential-less persistence — a public key planted in a
// user's authorized_keys (especially on a no-login service account, or a forced
// command= that is really just a shell), and a rogue module wired into
// /etc/pam.d (a pam_exec.so shelling out to a script, an unknown .so, or a
// module loaded from a world-writable/tmp path). It emits one integrity event
// per newly-found mechanism. Findings are de-duplicated so a standing implant
// alerts once, not on every tick, and a key is pruned once the mechanism is gone
// so a re-plant re-alerts.
//
// Scope & non-goals. This collector owns authorized_keys files and PAM modules
// only. The sshd_config hardening baseline (PermitRootLogin, password auth, …)
// is owned by the vulnscan collector's sshd checker and is deliberately not
// duplicated here; this collector reads sshd_config solely to honour an
// AuthorizedKeysFile override when locating a user's key files. Every check is a
// pure, deterministic read of an on-disk file, so it needs no external feed, no
// process/kernel inspection, and no privileged syscalls.
//
// Secrets. authorized_keys entries are redacted before they ever reach an event:
// only the key type and an OpenSSH-style SHA256 fingerprint are surfaced. The
// raw base64 blob, free-text comment and forced-command value are NEVER emitted
// or logged. PAM option arguments are likewise classified but never echoed.
//
// Portability & safety. Every checker reads under Config.Root and treats a
// missing/unreadable file as "nothing to report" (skip, never error), so the
// collector degrades to an empty result on a minimal/container host or a
// non-Linux dev box, and unit tests drive it against a fixture tree rooted at a
// temp dir. It never writes, never executes, and reads each file with a bounded
// reader — hunting for SSH/PAM backdoors must not itself weaken the host.
//
// Center integration. Events carry Type=="integrity", an event type the center
// storage layer already accepts (it is in the event_type_t enum and the ingest
// whitelist), so no schema change or migration is needed. Each finding also sets
// Data["attack_type"] to a precise persistence class (ssh_authorized_keys,
// ssh_forced_command, pam_module_backdoor, …) and Data["technique"] to the
// matching ATT&CK sub-technique (T1098.004, T1556.003); a checker that omits the
// attack_type falls back to "backdoor", itself a Persistence-tactic key.
//
// File split (mirrors the persist / vulnscan collectors so the checks and the
// orchestration stay independently testable):
//   - sshkeys.go  this file: public types, the Run loop, dedup and event shaping.
//   - authkeys.go checkAuthorizedKeys(root) []Finding — passwd-driven authorized_keys review (prefix ak*).
//   - pam.go       checkPAM(root)            []Finding — /etc/pam.d module residency baseline (prefix pam*).
package sshkeys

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
	// defaultScanInterval is coarse: authorized_keys and PAM configuration are
	// slow-moving residency artifacts, so a 10-minute cadence is a fine safety net
	// beside FIM's near-real-time watching of these same files.
	defaultScanInterval = 10 * time.Minute
	// defaultRoot is the filesystem root the checkers resolve their paths under;
	// "" defaults here. Injectable so tests point at a fixture tree.
	defaultRoot = "/"
	// maxEvidenceLen caps a finding's evidence snippet (runes).
	maxEvidenceLen = 200
	// defaultAttackType is the persistence-tactic class used when a checker leaves
	// Finding.AttackType empty. "backdoor" is already a Persistence key in the
	// center's tacticLookup, so a forgetful checker still maps to the right stage.
	defaultAttackType = "backdoor"
)

// Finding is one SSH/PAM persistence mechanism produced by a checker. A checker
// knows its own severity — a key on a no-login system account is inherently
// high, an unrestricted root key merely medium — so Severity is carried through
// verbatim; Score may be left 0 to accept the severity-band default.
type Finding struct {
	ID         string            // stable rule id, e.g. "ssh_authkeys_system_account"
	Category   string            // grouping: "sshkey" | "pam"
	Title      string            // human-readable one-line title
	Severity   model.Severity    // checker-assigned severity (info..critical)
	Score      int               // 0-100 local pre-score; 0 => derived from Severity
	AttackType string            // persistence class -> center tactic; "" => defaultAttackType
	Target     string            // UNIQUE artifact id for this finding: dedup key + trace key.
	Detail     string            // one-line human description / remediation
	Evidence   string            // short REDACTED snippet (never a raw key blob)
	Entities   map[string]string // typed identifiers for the event (e.g. {"file":..., "user":...})
	Data       map[string]any    // extra structured detail merged into Event.Data (reserved keys not overridable)
}

// Config controls the sshkeys collector.
type Config struct {
	// ScanInterval is the re-scan cadence; <= 0 defaults to 10m.
	ScanInterval time.Duration
	// Root is the filesystem root the checkers resolve paths under; "" defaults
	// to "/". Injectable so tests can point the collector at a fixture tree.
	Root string
}

// Collector runs the authorized_keys and PAM checkers on a ticker and emits
// integrity events for newly-found mechanisms. It is single-goroutine (Run
// drives the only loop), so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the mechanism clears)
}

// New builds an sshkeys collector, applying defaults.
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
func (c *Collector) Name() string { return "sshkeys" }

// Run scans immediately (so standing implants surface at startup) then on every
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

// scan runs every checker and emits newly-found mechanisms. A checker that
// cannot read its inputs simply returns nil, so a clean host emits nothing.
func (c *Collector) scan(emit collector.Emit) {
	c.emitFindings(c.gather(), emit)
}

// emitFindings emits an event for each finding not already reported, then prunes
// dedup keys for mechanisms absent from this run so a later re-plant re-alerts.
// A key is committed only after the pipeline accepts its event. After the first
// rejection (or contained panic) the pass stops emitting but still walks every
// finding, so the observed set is complete and absence pruning stays exact; the
// unsent findings remain eligible for retry.
// Split from scan so the dedup/prune logic is unit-testable independently of the
// checkers' filesystem inputs.
func (c *Collector) emitFindings(findings []Finding, emit collector.Emit) bool {
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, f := range findings {
		key := dedupKey(f)
		alive[key] = true
		if !delivered || c.seen[key] {
			continue
		}
		if !emitSSHKeysEvent(emit, c.event(f)) {
			c.safeLogEmitFailure()
			delivered = false
			continue
		}
		c.seen[key] = true
	}
	for k := range c.seen {
		if !alive[k] {
			delete(c.seen, k)
		}
	}
	return delivered
}

// emitSSHKeysEvent reports whether the pipeline accepted event and contains a
// downstream panic at the delivery boundary.
func emitSSHKeysEvent(emit collector.Emit, event model.Event) (ok bool) {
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

// safeLogEmitFailure emits only a fixed category and contains logger panics.
func (c *Collector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	c.log.Error("sshkeys event delivery failed; will retry")
}

// gather collects findings from every checker under the configured root. Each
// checker is portable and best-effort: on a host missing the relevant files it
// returns nil, so gather returns nil and scan emits nothing.
func (c *Collector) gather() []Finding {
	var findings []Finding
	findings = append(findings, checkAuthorizedKeys(c.cfg.Root)...)
	findings = append(findings, checkPAM(c.cfg.Root)...)
	return findings
}

// dedupKey identifies "the same mechanism on the same target" so a standing
// implant alerts once across scans.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The offending artifact is the
// TraceKey, so repeat findings on one target group and (on the center) tie to any
// attack-chain signal touching the same artifact.
func (c *Collector) event(f Finding) model.Event {
	score := f.Score
	if score == 0 {
		score = scoreForSeverity(f.Severity)
	}
	attackType := f.AttackType
	if attackType == "" {
		attackType = defaultAttackType
	}

	entities := map[string]string{}
	for k, v := range f.Entities {
		if v != "" {
			entities[k] = v
		}
	}
	// Fallback: a file-based checker may set only Target; treat it as the file.
	if len(entities) == 0 && f.Target != "" {
		entities["file"] = f.Target
	}
	// The evidence path (see akDisplayPath) replaces the raw path in the file
	// entity, the path part of the target and the trace key; the Center checks
	// that target is exactly the file path or the file path plus its suffix.
	shown := f
	if file := entities["file"]; file != "" {
		display := akDisplayPath(file)
		shown.Target = akShownTarget(f.Target, file, display)
		entities["file"] = display
	}

	data := map[string]any{
		"attack_type": attackType,
		"category":    f.Category,
		"rule":        f.ID,
		"target":      shown.Target,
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

	msg := f.Title
	if f.Detail != "" {
		msg = f.Title + ": " + f.Detail
	}

	return model.Event{
		Type:     model.EventIntegrity,
		Severity: normalizeSeverity(f.Severity),
		Score:    score,
		Title:    f.Title,
		Message:  msg,
		TraceKey: traceKey(shown),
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

// traceKey ties findings on the same artifact together; Target is stable and
// unique enough to serve directly.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "sshkeys:" + f.Target
	}
	return "sshkeys:" + f.Category + ":" + f.ID
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
