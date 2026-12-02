// Package persist is a host persistence / backdoor baseline checker. On a
// periodic tick it inspects the classic places an attacker plants persistence on
// a Linux server — rogue root accounts, an /etc/ld.so.preload rootkit hook, a
// cron/systemd job that curls a payload into a shell, an rc.local / profile.d
// backdoor — and emits one event per newly-found mechanism. Findings are
// de-duplicated so a standing backdoor alerts once, not on every tick, and a key
// is pruned once the mechanism is gone so a re-plant re-alerts.
//
// Scope & non-goals. This collector detects *persistence configuration* — an
// account, a loader hook, a scheduled/boot command that already looks like a
// download-and-execute or reverse shell. It is deliberately signature-light and
// deterministic: every check is a pure read of an on-disk file, so it needs no
// external feed, no process/kernel inspection, and no privileged syscalls.
// Behavioural detection (a live reverse-shell socket, an exec'ing miner) is the
// network/process collectors' job; near-real-time file watching is FIM's.
//
// Portability & safety. Every checker reads under Config.Root and treats a
// missing/unreadable file as "nothing to report" (skip, never error), so the
// collector degrades to an empty result on a non-Linux dev box and unit tests
// drive it against a fixture tree rooted at a temp dir. It never writes, never
// executes, and reads each file with a bounded reader — hunting for backdoors
// must not itself weaken or destabilise the host.
//
// Center integration. Events carry Type=="integrity", an event type the center
// storage layer already accepts (it is in the event_type_t enum and the ingest
// whitelist), so no schema change or migration is needed. Each finding also sets
// Data["attack_type"] to a precise persistence class (rogue_account, ld_preload,
// cron_persistence, ...) which the center's chain correlator maps to the ATT&CK
// Persistence tactic; a checker that omits it falls back to "backdoor", itself a
// persistence-tactic key. A high/critical finding crosses the center's
// actionability bar and becomes a finding row.
//
// File split (mirrors the vulnscan / process / network collectors so the checks
// and the orchestration stay independently testable):
//   - persist.go   this file: public types, the Run loop, dedup, event shaping,
//     and the shared suspiciousCommand command-line heuristic.
//   - accounts.go  checkAccounts(root) []Finding — /etc/passwd + /etc/shadow rogue/empty-password accounts (prefix acct*).
//   - preload.go   checkPreload(root)  []Finding — /etc/ld.so.preload + LD_PRELOAD loader hooks (prefix pre*).
//   - jobs.go       checkJobs(root)     []Finding — cron + systemd unit download-exec / reverse-shell jobs (prefix job*).
//   - startup.go   checkStartup(root)  []Finding — rc.local + profile.d + shell-init boot persistence (prefix start*).
package persist

import (
	"context"
	"log/slog"
	"strings"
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
	// defaultScanInterval is moderate: persistence is high-signal and an implant
	// should surface promptly, but the scan is a cheap handful of file reads, so a
	// 5-minute cadence is a fine safety net beside FIM's near-real-time watching.
	defaultScanInterval = 5 * time.Minute
	// defaultRoot is the filesystem root the checkers resolve their absolute
	// config/paths under; "" defaults here. Injectable so tests point at a fixture.
	defaultRoot = "/"
	// maxEvidenceLen caps a finding's evidence snippet (runes).
	maxEvidenceLen = 200
	// defaultAttackType is the persistence-tactic class used when a checker leaves
	// Finding.AttackType empty. "backdoor" is already a Persistence key in the
	// center's tacticLookup, so a forgetful checker still maps to the right stage.
	defaultAttackType = "backdoor"
)

// Finding is one persistence mechanism produced by a checker. A checker knows
// its own severity — a passwordless root account is inherently critical, a
// profile.d nudge merely high — so Severity is carried through verbatim; Score
// may be left 0 to accept the severity-band default.
type Finding struct {
	ID         string            // stable rule id, e.g. "rogue_uid0"
	Category   string            // grouping: "account" | "preload" | "schedule" | "startup"
	Title      string            // human-readable one-line title
	Severity   model.Severity    // checker-assigned severity (info..critical)
	Score      int               // 0-100 local pre-score; 0 => derived from Severity
	AttackType string            // persistence class -> center tactic; "" => defaultAttackType
	Target     string            // UNIQUE artifact id for this finding: dedup key + trace key.
	Detail     string            // one-line human description / remediation
	Evidence   string            // short snippet of the offending line/mode
	Entities   map[string]string // typed identifiers for the event (e.g. {"file":"/etc/passwd","user":"hax"})
	Data       map[string]any    // extra structured detail merged into Event.Data (reserved keys not overridable)
}

// Config controls the persist collector.
type Config struct {
	// ScanInterval is the re-scan cadence; <= 0 defaults to 5m.
	ScanInterval time.Duration
	// Root is the filesystem root the checkers resolve paths under; "" defaults
	// to "/". Injectable so tests can point the collector at a fixture tree.
	Root string
}

// Collector runs the persistence checkers on a ticker and emits integrity events
// for newly-found mechanisms. It is single-goroutine (Run drives the only loop),
// so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the mechanism clears)
}

// New builds a persist collector, applying defaults.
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
func (c *Collector) Name() string { return "persist" }

// Run scans immediately (so standing backdoors surface at startup) then on every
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
// unsent findings remain eligible for the next scan.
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
		if !emitPersistEvent(emit, c.event(f)) {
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

// emitPersistEvent reports whether the pipeline accepted event and contains a
// downstream panic at the delivery boundary.
func emitPersistEvent(emit collector.Emit, event model.Event) (ok bool) {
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

// safeLogEmitFailure keeps diagnostics synthetic and prevents a hostile logger
// from turning a contained delivery failure back into a collector crash.
func (c *Collector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	c.log.Error("persist event delivery failed; will retry")
}

// gather collects findings from every persistence checker under the configured
// root. Each checker is portable and best-effort: on a host missing the relevant
// files it returns nil, so gather returns nil and scan emits nothing.
func (c *Collector) gather() []Finding {
	var findings []Finding
	findings = append(findings, checkAccounts(c.cfg.Root)...)
	findings = append(findings, checkPreload(c.cfg.Root)...)
	findings = append(findings, checkJobs(c.cfg.Root)...)
	findings = append(findings, checkStartup(c.cfg.Root)...)
	return findings
}

// dedupKey identifies "the same mechanism on the same target" so a standing
// backdoor alerts once across scans.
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
	// The evidence path (see persistDisplayPath) replaces the raw path in the
	// file entity, the path part of the target and the trace key; the Center
	// checks that target is the file path, optionally followed by "#L<n>".
	shown := f
	if file := entities["file"]; file != "" {
		display := persistDisplayPath(file)
		shown.Target = persistShownTarget(f.Target, file, display)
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
		return "persist:" + f.Target
	}
	return "persist:" + f.Category + ":" + f.ID
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// suspiciousCommand is the shared command-line heuristic used by the cron/systemd
// (jobs.go) and boot/shell-init (startup.go) checkers to decide whether a
// scheduled or auto-run command is itself an implant. It matches the small,
// high-signal set of shapes a persistence payload almost always takes — a
// download piped straight into a shell, a /dev/tcp or netcat reverse shell, a
// base64-decoded body executed inline — and is deliberately conservative so a
// benign "curl ... | tee", "wget -O /tmp/pkg.tgz" or "python3 /opt/app.py" does
// not trip it. Returns (true, reason) on the first match, else (false, "").
//
// The check is purely lexical over a lower-cased copy; callers pass one logical
// command line (a crontab command field, a unit ExecStart, an rc.local line).
func suspiciousCommand(s string) (bool, string) {
	l := strings.ToLower(s)

	// Reverse shells: a socket redirect or netcat -e is unambiguous.
	if strings.Contains(l, "/dev/tcp/") || strings.Contains(l, "/dev/udp/") {
		return true, "reverse shell via /dev/tcp"
	}
	if strings.Contains(l, "nc -e") || strings.Contains(l, "ncat -e") ||
		strings.Contains(l, "nc.traditional -e") {
		return true, "netcat reverse shell (-e)"
	}
	if strings.Contains(l, "mkfifo") && (strings.Contains(l, "nc ") || strings.Contains(l, "|nc")) {
		return true, "mkfifo/netcat reverse shell"
	}
	if (strings.Contains(l, "bash -i") || strings.Contains(l, "sh -i")) &&
		(strings.Contains(l, ">& ") || strings.Contains(l, ">&/") || strings.Contains(l, "0<&")) {
		return true, "interactive shell redirected to a socket"
	}

	// Download-and-execute: a fetch whose body is piped/substituted into a shell.
	if fetches(l) {
		if pipedToShell(l) {
			return true, "download piped into a shell"
		}
		if strings.Contains(l, "$(curl") || strings.Contains(l, "$(wget") ||
			strings.Contains(l, "`curl") || strings.Contains(l, "`wget") ||
			strings.Contains(l, "eval ") && strings.Contains(l, "curl") ||
			strings.Contains(l, "eval ") && strings.Contains(l, "wget") {
			return true, "download executed via command substitution/eval"
		}
	}

	// Obfuscated inline execution: a base64/hex body decoded straight into a shell.
	if (strings.Contains(l, "base64 -d") || strings.Contains(l, "base64 --decode") ||
		strings.Contains(l, "base64 -di") || strings.Contains(l, "openssl enc -d")) &&
		pipedToShell(l) {
		return true, "base64-decoded body piped into a shell"
	}

	// Scripting-language reverse shells (precise: language + socket + connect).
	if (strings.Contains(l, "python -c") || strings.Contains(l, "python3 -c") ||
		strings.Contains(l, "perl -e") || strings.Contains(l, "php -r")) &&
		strings.Contains(l, "socket") &&
		(strings.Contains(l, "connect") || strings.Contains(l, "/dev/tcp")) {
		return true, "inline scripting-language reverse shell"
	}

	return false, ""
}

// fetches reports whether s invokes a network fetch tool.
func fetches(l string) bool {
	return strings.Contains(l, "curl") || strings.Contains(l, "wget") ||
		strings.Contains(l, "fetch ") || strings.Contains(l, "lynx ")
}

// pipedToShell reports whether l pipes its output into a shell interpreter — the
// "... | bash" / "...|sh" tail of a download-and-execute payload. For each pipe
// stage after the first (the first is the source, never a target), any leading
// NAME=value environment-assignment prefixes are skipped and the stage's first
// real command word is extracted and matched as a whole token against the
// interpreter set, so a fetch piped into a *non-shell* consumer such as
// "curl ... | sha256sum -c" or "... | tee log" is not mistaken for execution. A
// bare substring test would match the "sh" inside "sha256sum"/"shasum"/"shuf" and
// raise a false download-into-shell alert on the ubiquitous download-and-verify
// idiom; whole-token matching avoids that, and the path handling also catches
// "curl ... | /bin/sh", which the old "| sh" substring missed. Skipping the env
// prefix closes the "curl ... | LC_ALL=C bash" / "... | IFS= sh" evasion, where a
// harmless-looking assignment token would otherwise stop the scan before the
// interpreter it precedes.
func pipedToShell(l string) bool {
	segs := strings.Split(l, "|")
	for _, seg := range segs[1:] { // segs[0] is the source, never a pipe target
		fields := strings.Fields(seg)
		k := 0
		for k < len(fields) && isEnvAssignment(fields[k]) {
			k++ // step past `VAR=val` env prefixes to reach the real command
		}
		if k >= len(fields) {
			continue
		}
		if isShellWord(commandWord(fields[k])) {
			return true
		}
	}
	return false
}

// isEnvAssignment reports whether tok is a shell environment-assignment prefix of
// the form NAME=value — the `LC_ALL=C` / `IFS=` that may legitimately precede a
// command word in a pipe stage. NAME must be a valid shell identifier (a letter or
// underscore, then letters/digits/underscores); such a token is not itself a
// command, so pipedToShell steps over it to reach the interpreter behind it rather
// than mistaking the assignment for the stage's command. A token with no "=", an
// empty name, or a non-identifier name (e.g. "-x=1", a real command word, a URL)
// is not an assignment.
func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false // no '=', or '=' with an empty name
	}
	for i := 0; i < eq; i++ {
		b := tok[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '_':
		case b >= '0' && b <= '9' && i > 0: // a digit is allowed only after the first byte
		default:
			return false
		}
	}
	return true
}

// commandWord extracts the executable name from a raw pipe-stage token: it skips
// any leading shell quoting/grouping punctuation, then returns the leading run of
// path/identifier bytes. So `"bash"`, `(bash`, `sh>log`, `bash;` and `bash"` (a
// command closing an outer `-c "..."` quote) all reduce to the bare command; the
// remaining path, if any, is basenamed by isShellWord.
func commandWord(tok string) string {
	i := 0
	for i < len(tok) && !isCmdByte(tok[i]) {
		i++
	}
	j := i
	for j < len(tok) && isCmdByte(tok[j]) {
		j++
	}
	return tok[i:j]
}

// isCmdByte reports whether b is a byte that can appear in an unquoted command
// path or name (letters, digits, and the path/name punctuation . _ - /).
func isCmdByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
		b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-' || b == '/'
}

// isShellWord reports whether word (a command word, possibly path-qualified) names
// a shell / scripting interpreter that would execute piped-in input. The basename
// is matched whole against sh/bash/dash/zsh/perl; any "python", "python3",
// "python3.11" form is accepted (prefix "python" followed only by version
// digits/dots) while an unrelated word like "python-config" is not.
func isShellWord(word string) bool {
	base := word
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "sh", "bash", "dash", "zsh", "perl":
		return true
	}
	if rest, ok := strings.CutPrefix(base, "python"); ok {
		for _, r := range rest {
			if (r < '0' || r > '9') && r != '.' {
				return false
			}
		}
		return true
	}
	return false
}
