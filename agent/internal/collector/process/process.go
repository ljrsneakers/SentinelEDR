// Package process implements host process-security monitoring. On a periodic
// tick it snapshots every process under procfs, runs a rule catalog over each
// one (cryptominers, reverse shells, a web server spawning a shell, binaries
// running from a temp dir or unlinked on disk, kernel-thread masquerades) and
// emits a process event per newly-detected threat. Detections are de-duplicated
// so a long-lived miner alerts once, not on every tick.
//
// The package is split so the detection and the procfs I/O stay independently
// testable, mirroring the FIM/webshell layout:
//   - process.go  public types, the Run loop, de-duplication and event shaping
//   - rules.go    the rule catalog: classify(proc, byPID) []Detection
//   - procfs.go   the reader: snapshot(procRoot) (map[int]ProcInfo, error)
//
// snapshot degrades to an empty result on a host without procfs (e.g. a Windows
// developer box), so the whole agent compiles and runs everywhere while doing
// real work only on the Linux target.
package process

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// Severity band thresholds on a Detection.Weight (0-100). They are the single
// source of truth mapping a rule's weight onto model.Severity.
const (
	scoreMedium   = 40
	scoreHigh     = 70
	scoreCritical = 90
)

// Collector defaults.
const (
	defaultScanInterval = 15 * time.Second
	defaultProcRoot     = "/proc"
	// maxEvidenceLen caps a rule's evidence snippet (runes).
	maxEvidenceLen = 160
	// maxSeenKeys bounds the de-dup table across scans that cannot authorize
	// absence pruning. An incomplete census retains every committed key, and a
	// census stays incomplete for as long as any PID is unreadable (an agent
	// without ptrace-read access cannot resolve other users' exe links; hidepid=1
	// denies other users' PID dirs), so keys of long-exited processes would pile up
	// forever as fresh PIDs keep tripping rules. Detections are rare (a clean host
	// holds none; a compromised or tmp-exec-heavy build host, at most a few
	// thousand live PID/rule keys), so 16,384 leaves >10x headroom over a
	// realistic live set. A key is a PID, a <=15-byte kernel comm and a rule id
	// (~50 bytes), so with map overhead the table stays near 1-2 MiB, and the
	// per-scan alive map preallocated from it stays bounded too.
	maxSeenKeys = 1 << 14
)

// ProcInfo is a point-in-time snapshot of one process, assembled from
// /proc/<pid>/{stat,status,cmdline,exe}. Fields that could not be read are left
// zero/empty rather than failing the whole snapshot.
type ProcInfo struct {
	PID        int    // process id
	PPID       int    // parent process id
	UID        int    // real uid (from /proc/<pid>/status Uid)
	Comm       string // short name (stat field 2 / comm), no surrounding parens
	Cmdline    string // full argv joined by space; empty for kernel threads
	Exe        string // resolved /proc/<pid>/exe target; "" if unreadable
	ExeDeleted bool   // the exe symlink target ended with " (deleted)"
	State      string // single-letter state: R,S,D,Z,T,...
	RSSKB      int64  // resident set size in KiB (0 if unknown)

	// Response identity is metadata-only and never authorizes an action by
	// itself. A future executor must re-read all values through procfs+pidfd.
	StartTicks uint64 // stat field 22; unique with PID only within one boot
	ExeDevice  uint64 // fstat device of the opened /proc/<pid>/exe target
	ExeInode   uint64 // fstat inode of the opened /proc/<pid>/exe target
}

// Detection is one triggered process-security rule.
type Detection struct {
	ID         string // stable rule id, e.g. "miner"
	AttackType string // model attack_type, e.g. "cryptominer"
	Desc       string // short human description
	Weight     int    // 0-100, drives the event Score and severity band
	Evidence   string // short single-line snippet (comm/cmdline fragment)
}

// Config controls the process collector.
type Config struct {
	// ScanInterval is the re-snapshot cadence; <= 0 defaults to 15s.
	ScanInterval time.Duration
	// ProcRoot is the procfs mount to read; "" defaults to "/proc". It is
	// injectable so tests can point the collector at a fixture tree.
	ProcRoot string
	// RecordingEnabled adds a bounded metadata-only recording frame to each
	// suspicious process event. Raw argv, environment, PTY bytes, memory and
	// file contents are deliberately outside the contract.
	RecordingEnabled bool
}

// Collector snapshots procfs on a ticker and emits process events on detection.
// It is single-goroutine (Run drives the only loop), so its de-dup state needs
// no locking.
type Collector struct {
	cfg    Config
	log    *slog.Logger
	seen   map[string]bool // de-dup key -> already alerted (pruned as processes exit; bounded by maxSeenKeys)
	bootID string          // current procfs boot identity; empty => actions ineligible
}

// New builds a process collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = defaultProcRoot
	}
	return &Collector{cfg: cfg, log: log, seen: make(map[string]bool), bootID: procReadBootID(cfg.ProcRoot)}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "process" }

// Run scans immediately (so an already-running miner is caught at startup) then
// on every tick until ctx is cancelled. A snapshot error is logged and the loop
// continues — a transient procfs read hiccup must not take the collector down.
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

// scan takes one procfs snapshot, classifies every process, and emits an event
// for each detection not already reported. De-dup keys for processes that have
// since exited are pruned so a later pid reuse re-alerts.
func (c *Collector) scan(emit collector.Emit) {
	procs, complete, err := snapshotComplete(c.cfg.ProcRoot)
	if err != nil {
		c.safeLogSnapshotFailure()
		return
	}
	if !complete {
		c.safeLogSnapshotIncomplete()
	}
	c.emitProcesses(procs, emit, complete)
}

// emitProcesses reports reliable positive facts from partial snapshots while
// reserving absence pruning for a complete procfs census. The pipeline must
// accept an event before the corresponding dedup key is committed. After the
// first rejection the pass stops emitting but still classifies every process,
// so the observed set stays complete and the pruning and bound below run
// exactly as on a fully delivered pass; unsent keys stay uncommitted and are
// retried next scan. Across incomplete scans the table is bounded by
// maxSeenKeys: past it, keys not observed in this scan are dropped, exactly as
// a complete scan would.
func (c *Collector) emitProcesses(procs map[int]ProcInfo, emit collector.Emit, prune bool) bool {
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, p := range procs {
		for _, d := range classify(p, procs) {
			key := dedupKey(p, d)
			alive[key] = true
			if !delivered || c.seen[key] {
				continue
			}
			if !emitProcessEvent(emit, c.event(p, d, procs)) {
				c.safeLogEmitFailure()
				delivered = false
				continue
			}
			c.seen[key] = true
		}
	}
	if prune {
		c.dropUnobserved(alive)
	} else if len(c.seen) > maxSeenKeys {
		// An incomplete census cannot prove absence, so stale keys normally
		// survive it. Past the bound, fall back to the complete-scan rule: keep
		// every key observed in this scan and drop the rest. Dropping a key can
		// only re-alert it later (a duplicate), never suppress a detection, and a
		// still-observed key is never re-emitted, so a live set above the bound
		// cannot turn into a per-tick alert storm that floods the shared buffer.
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

func emitProcessEvent(emit collector.Emit, event model.Event) (ok bool) {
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

func (c *Collector) safeLogSnapshotFailure() {
	defer func() { _ = recover() }()
	c.log.Warn("process snapshot failed; state retained")
}

func (c *Collector) safeLogSnapshotIncomplete() {
	defer func() { _ = recover() }()
	c.log.Warn("process snapshot incomplete; state retained")
}

func (c *Collector) safeLogSeenBounded() {
	defer func() { _ = recover() }()
	c.log.Warn("process dedup state reached bound on incomplete snapshot; unobserved keys dropped")
}

func (c *Collector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	c.log.Error("process event delivery failed; will retry")
}

// dedupKey identifies "the same detection on the same process". It folds in Comm
// so a reused pid running a different program is treated as a fresh detection.
func dedupKey(p ProcInfo, d Detection) string {
	return strconv.Itoa(p.PID) + "|" + processCleanMetadata(p.Comm, 64) + "|" + d.ID
}

// event shapes a Detection on a process into a model.Event. The parent's comm is
// resolved from the snapshot for context. The exe (when known) is carried as the
// "file" entity so the center-side attack-chain correlator can stitch process
// events to file/webshell signals that share the same path.
func (c *Collector) event(p ProcInfo, d Detection, byPID map[int]ProcInfo) model.Event {
	parent := byPID[p.PPID]
	comm := processCleanMetadata(p.Comm, 64)
	parentComm := processCleanMetadata(parent.Comm, 64)
	exe := processEvidencePath(p.Exe)
	data := map[string]any{
		"attack_type": d.AttackType,
		"rule":        d.ID,
		"pid":         p.PID,
		"ppid":        p.PPID,
		"ppid_comm":   parentComm,
		"uid":         p.UID,
		"exe":         exe,
		"state":       p.State,
		"has_cmdline": p.Cmdline != "",
	}
	if p.ExeDeleted {
		data["exe_deleted"] = true
	}
	if p.RSSKB > 0 {
		data["rss_kb"] = p.RSSKB
	}
	if c.bootID != "" && p.StartTicks > 0 && p.ExeDevice > 0 && p.ExeInode > 0 {
		// Decimal strings avoid JSON/JavaScript precision loss for uint64 kernel
		// identities. This projection contains no path, argv or file bytes.
		data["response_identity_v1"] = map[string]any{
			"boot_id":     c.bootID,
			"start_ticks": strconv.FormatUint(p.StartTicks, 10),
			"exe_device":  strconv.FormatUint(p.ExeDevice, 10),
			"exe_inode":   strconv.FormatUint(p.ExeInode, 10),
			"uid":         strconv.Itoa(p.UID),
		}
	}
	if evidence := processEvidence(d.ID); evidence != "" {
		data["evidence"] = truncate(evidence, maxEvidenceLen)
	}

	entities := map[string]string{
		"process": comm,
		"pid":     strconv.Itoa(p.PID),
		"ppid":    strconv.Itoa(p.PPID),
		"user":    strconv.Itoa(p.UID),
	}
	if exe != "" {
		entities["file"] = exe
	}

	now := time.Now().UTC()
	event := model.Event{
		Type:     model.EventProcess,
		Severity: severityFor(d.Weight),
		Score:    d.Weight,
		Title:    titleFor(d.AttackType),
		Message: fmt.Sprintf("%s (pid %d, ppid %d/%s, uid %d): %s",
			nonEmpty(comm, "process"), p.PID, p.PPID, nonEmpty(parentComm, "?"), p.UID, d.Desc),
		TraceKey:  traceKey(p),
		Entities:  entities,
		Data:      data,
		Timestamp: now,
	}
	if c.cfg.RecordingEnabled {
		data["recording_v1"] = recordingFrame(now, p, parent, d)
	}
	return event
}

// recordingFrame returns a JSON-safe, bounded projection suitable for Center's
// recording ingestion boundary. Every detail field is synthesized from already
// bounded metadata; Detection.Evidence, ProcInfo.Cmdline and executable paths
// are intentionally never consulted.
func recordingFrame(ts time.Time, p, parent ProcInfo, d Detection) map[string]any {
	sessionKind := "other"
	switch {
	case d.AttackType == "reverse_shell":
		sessionKind = "reverse_shell"
	case d.AttackType == "web_rce":
		sessionKind = "webshell"
	case strings.EqualFold(processCleanMetadata(parent.Comm, 64), "sshd"):
		sessionKind = "ssh_pty"
	}
	comm := recordingSafeMetadata(p.Comm, 64)
	ruleID := recordingSafeMetadata(d.ID, 64)
	detail := fmt.Sprintf("rule=%s process=%s pid=%d ppid=%d", nonEmpty(ruleID, "unknown"), nonEmpty(comm, "unknown"), p.PID, p.PPID)
	return map[string]any{
		"session_kind": sessionKind,
		"actor_user":   "uid:" + strconv.Itoa(p.UID),
		"trace_key":    "proc:" + strconv.Itoa(p.PID),
		"started_at":   ts.Format(time.RFC3339Nano),
		"ended_at":     ts.Format(time.RFC3339Nano),
		"timeline": []any{map[string]any{
			"ts":     ts.Format(time.RFC3339Nano),
			"kind":   "exec",
			"detail": detail,
		}},
	}
}

func recordingSafeMetadata(value string, maxBytes int) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// processEvidence is the event-layer allowlist for evidence. It deliberately
// ignores Detection.Evidence so a future rule cannot accidentally export raw
// cmdline, environment, process names or executable paths.
func processEvidence(ruleID string) string {
	switch ruleID {
	case "reverse_shell":
		return "reverse-shell command pattern matched"
	case "miner":
		return "cryptominer signature matched"
	case "webserver_spawns_shell":
		return "web-server parent and shell-like child matched"
	case "masquerade":
		return "kernel-thread masquerade pattern matched"
	case "suspicious_download":
		return "download-and-execute command pattern matched"
	case "tmp_exec":
		return "executable path is under a temporary directory"
	case "deleted_binary":
		return "executable image is deleted"
	default:
		return ""
	}
}

// severityFor maps a rule weight onto the shared severity enum.
func severityFor(weight int) model.Severity {
	switch {
	case weight >= scoreCritical:
		return model.SevCritical
	case weight >= scoreHigh:
		return model.SevHigh
	case weight >= scoreMedium:
		return model.SevMedium
	default:
		return model.SevLow
	}
}

// titleFor gives a stable, human title per attack type, with a generic fallback.
func titleFor(attackType string) string {
	switch attackType {
	case "cryptominer":
		return "Cryptominer process detected"
	case "reverse_shell":
		return "Reverse shell detected"
	case "web_rce":
		return "Web server spawned a shell"
	case "fileless":
		return "Process running from a deleted binary"
	case "tmp_exec":
		return "Process running from a temporary directory"
	case "suspicious_download":
		return "Suspicious download-and-execute"
	case "masquerade":
		return "Process masquerading as a kernel thread"
	default:
		return "Suspicious process"
	}
}

// traceKey ties events on the same process/binary together. A stable exe path is
// preferred (correlates re-executions of the same malware); otherwise the pid.
func traceKey(p ProcInfo) string {
	if exe := processEvidencePath(p.Exe); exe != "" && !p.ExeDeleted {
		return exe
	}
	return "proc:" + strconv.Itoa(p.PID)
}

// processCleanMetadata keeps a process name single-line and bounded. Every
// Unicode control character is dropped (C1 controls such as U+0085 included,
// which a process can put in its comm via prctl), and surrounding whitespace is
// trimmed after the drop so a control byte cannot shield an edge space. The
// Center's evidence contract rejects both.
func processCleanMetadata(value string, maxRunes int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	return truncate(strings.TrimSpace(value), maxRunes)
}

// nonEmpty returns s, or def when s is empty.
func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
