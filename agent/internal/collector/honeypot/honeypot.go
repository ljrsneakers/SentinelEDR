// Package honeypot implements a decoy tripwire collector.
//
// The collector maintains a small set of "decoy" files that live under one or
// more dedicated honeypot directories. Decoys look like the juicy things an
// attacker hunts for after a foothold — a .env with database credentials, a
// wp-config backup, a SQL dump — but they are never referenced by any real
// service, so any access to them is, by construction, suspicious. On a periodic
// tick the collector re-stats every decoy and diffs the fresh metadata against a
// persisted baseline, emitting one honeypot event per tripwire:
//
//   - read    — the decoy's atime advanced with nothing else changed: someone
//     opened and read it. Off by default (WatchReads) because relatime
//     mounts, backups and AV scanners advance atime too.
//   - write   — size / mtime / ctime / mode / inode changed: the decoy was
//     tampered with. ctime cannot be forged with utimes(), so an
//     in-place edit that resets mtime is still caught.
//   - delete  — a baselined decoy vanished: the attacker cleaned up.
//   - new     — a file appeared inside a honeypot directory that is not a known
//     decoy: the attacker dropped something (a shell, an exfil stage).
//
// Read-only discipline is stricter here than in any other collector: the decoy
// content is NEVER opened or read — the collector only stat(2)s the paths. That
// keeps the (possibly credential-shaped) decoy body out of process memory and,
// crucially, avoids the collector advancing its own decoys' atime and reporting
// phantom reads. The one sanctioned write path is the opt-in Deploy step, which
// idempotently plants the built-in decoy templates into the configured honeypot
// directories (O_EXCL — never overwrites, never touches anything outside Dirs).
//
// Platform metadata (atime/ctime/inode) is isolated behind a build-tagged
// helper (stat_linux.go / stat_other.go) so the package compiles on Windows for
// local development and runs with real metadata on the Linux target.
package honeypot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

var (
	errHPBaselineUnavailable = errors.New("honeypot baseline unavailable")
	errHPEventDeliveryFailed = errors.New("honeypot event delivery failed")
	errHPScanIncomplete      = errors.New("honeypot scan incomplete")
)

const (
	// defaultScanInterval is used when Config.ScanInterval is unset (<= 0). A
	// decoy set is tiny, so a 60s cadence catches a tripwire promptly at
	// negligible cost.
	defaultScanInterval = 60 * time.Second
	// defaultMaxDecoys bounds how many decoy files are tracked per scan so a
	// mistakenly-pointed honeypot directory cannot blow up memory.
	defaultMaxDecoys = 256
	// hpMaxEntries counts every visited directory and non-regular object, not
	// just tracked decoy files, so a broad or hostile tree cannot consume
	// unbounded traversal work below the depth limit.
	hpMaxEntries   = 4096
	hpMaxPathBytes = 4096
	// defaultDecoyDir is the agent-owned directory used when no Dirs are
	// configured. It is inside the agent's own tree so the opt-in Deploy writer
	// only ever plants decoys in a location fully under our control.
	defaultDecoyDir = "/opt/security-agent/honeypot"
	// hpMaxWalkDepth bounds recursion into a honeypot directory.
	hpMaxWalkDepth = 4
	// maxEvidenceLen caps synthesised evidence strings (never decoy content).
	maxEvidenceLen = 200

	scoreLow      = 20
	scoreMedium   = 50
	scoreHigh     = 78
	scoreCritical = 94
)

// Decoy kinds mirror the center-side honeypot_files.kind column so a decoy
// classified here lines up with what the center stores.
const (
	KindCredentials = "credentials"
	KindBackup      = "backup"
	KindConfig      = "config"
	KindDBDump      = "db_dump"
)

// Access kinds mirror the center-side honeypot_hits.access_kind column. "new" is
// an agent-only extension for an intruder-dropped file (no center column, but it
// rides the same honeypot event and is stored in Data).
const (
	accessRead   = "read"
	accessWrite  = "write"
	accessDelete = "delete"
	accessNew    = "new"
)

// attack_type values written into Event.Data["attack_type"]. The center's
// tacticLookup may map these to an ATT&CK tactic; unmapped values are tolerated
// as an empty tactic (the event still stores, alerts and correlates by file).
const (
	attackRead        = "honeypot_read"
	attackWrite       = "honeypot_write"
	attackDelete      = "honeypot_delete"
	attackNew         = "honeypot_new"
	defaultAttackType = "honeypot_tripwire"
)

// Config is translated from the agent's YAML configuration by the main program.
type Config struct {
	// Dirs are the honeypot directories whose files are treated as decoys and
	// watched for tripwires. Empty => the collector is inert (degrade-to-empty).
	Dirs []string
	// ScanInterval is the periodic re-stat cadence; <= 0 defaults to 60s.
	ScanInterval time.Duration
	// BaselinePath is the JSON baseline file; empty => in-memory only (a restart
	// re-establishes the baseline silently, so no stale-decoy false positives).
	BaselinePath string
	// Deploy, when true, idempotently plants the built-in decoy templates into
	// Dirs on startup (the single sanctioned write path). Default false keeps the
	// collector strictly read-only; operators can also hand-place their own decoys.
	Deploy bool
	// WatchReads enables the atime-based read tripwire. Off by default because
	// relatime/backup/AV activity advances atime and would produce noise.
	WatchReads bool
	// MaxDecoys caps decoys tracked per scan; <= 0 defaults to 256.
	MaxDecoys int
}

// Finding is the collector-internal representation of one tripwire, converted to
// a model.Event by event(). Evidence never contains decoy content — only
// synthesised metadata (which timestamp advanced, old/new size, etc.).
type Finding struct {
	ID         string
	Category   string // access signal: read|write|delete|new
	Severity   model.Severity
	Title      string
	Detail     string
	Evidence   string
	Target     string // absolute path of the decoy / intruder file
	Kind       string // decoy kind (credentials|backup|config|db_dump); empty for an intruder file
	AccessKind string // read|write|delete (mirrors honeypot_hits.access_kind)
	AttackType string // honeypot_read|honeypot_write|honeypot_delete|honeypot_new
	Entities   map[string]string
	Data       map[string]any
}

func (f Finding) severity() model.Severity {
	if f.Severity != "" {
		return f.Severity
	}
	return model.SevHigh
}

func (f Finding) attackType() string {
	if f.AttackType != "" {
		return f.AttackType
	}
	return defaultAttackType
}

// Decoy is the persisted metadata fingerprint of a single decoy file. Only
// stat(2) fields are recorded — the file body is never read. All fields are
// plain values so Decoy is JSON-serialisable for the baseline store.
type Decoy struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Managed   bool   `json:"managed"` // planted by Deploy vs hand-placed (informational)
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode"`
	Inode     uint64 `json:"inode"`
	MTimeUnix int64  `json:"mtime"`
	CTimeUnix int64  `json:"ctime"`
	ATimeUnix int64  `json:"atime"`
}

// hpBaselineStore persists the decoy baseline. The decoy set is small, so the
// store round-trips the whole map rather than mutating per-key. jsonStore
// (baseline.go) is the durable implementation; hpMemStore is the in-memory
// fallback used when no BaselinePath is configured and by unit tests.
type hpBaselineStore interface {
	Load() (map[string]Decoy, error)
	SaveAll(m map[string]Decoy) error
	Close() error
}

// hpMemStore is an in-memory hpBaselineStore. Safe for concurrent use.
type hpMemStore struct {
	mu sync.Mutex
	m  map[string]Decoy
}

func newHPMemStore() *hpMemStore { return &hpMemStore{m: make(map[string]Decoy)} }

func (s *hpMemStore) Load() (map[string]Decoy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Decoy, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out, nil
}

func (s *hpMemStore) SaveAll(m map[string]Decoy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]Decoy, len(m))
	for k, v := range m {
		cp[k] = v
	}
	s.m = cp
	return nil
}

func (s *hpMemStore) Close() error { return nil }

// Collector watches the configured honeypot directories and emits a honeypot
// event per tripwire. Safe for concurrent use: baseline is guarded by mu.
type Collector struct {
	cfg        Config
	log        *slog.Logger
	store      hpBaselineStore
	openStore  func(string) (hpBaselineStore, error)
	maxEntries int

	mu       sync.Mutex
	baseline map[string]Decoy // absolute path -> last known Decoy

	// summaryPending records a cold-start baseline summary the pipeline has not
	// accepted yet; summaryDecoys is its decoy count. Both are touched only by
	// the Run goroutine (scans are sequential).
	summaryPending bool
	summaryDecoys  int
}

// New builds a honeypot collector, applying defaults. Persistent stores are
// opened in Run so transient failures are retried by Supervisor and never
// degrade into a fresh in-memory trust baseline.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxDecoys <= 0 || cfg.MaxDecoys > defaultMaxDecoys {
		cfg.MaxDecoys = defaultMaxDecoys
	}
	// Normalise Dirs: trim, drop empties, dedupe while preserving order.
	seen := make(map[string]bool, len(cfg.Dirs))
	dirs := make([]string, 0, len(cfg.Dirs))
	for _, d := range cfg.Dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		d = filepath.Clean(d)
		if seen[d] {
			continue
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	cfg.Dirs = dirs

	// When Deploy is enabled but no Dirs are configured, mirror deployDecoys'
	// defaultDecoyDir fallback into the watched set. Otherwise the Deploy step
	// plants the built-in decoys into defaultDecoyDir while discoverDecoys walks
	// the still-empty cfg.Dirs, leaving the freshly planted bait watched by
	// nothing — an attacker touching it produces no tripwire. Scoped to Deploy so
	// the documented "empty Dirs => inert" contract holds for the read-only case.
	if cfg.Deploy && len(cfg.Dirs) == 0 {
		cfg.Dirs = []string{defaultDecoyDir}
	}

	var store hpBaselineStore = newHPMemStore()
	if cfg.BaselinePath != "" {
		store = nil
	}

	return &Collector{
		cfg:   cfg,
		log:   log,
		store: store,
		openStore: func(path string) (hpBaselineStore, error) {
			return openHoneypotStore(path)
		},
		maxEntries: hpMaxEntries,
		baseline:   make(map[string]Decoy),
	}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "honeypot" }

// Run optionally plants decoys (Deploy), loads any persisted baseline, performs
// an initial scan, then re-scans on a ticker until ctx is cancelled. A cold
// start (empty baseline) establishes the baseline silently and emits a single
// summary event instead of one event per pre-existing decoy.
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	if !c.validConfig() {
		hpLog(c.log, slog.LevelWarn, "honeypot: invalid path configuration")
		return errHPBaselineUnavailable
	}
	if c.cfg.BaselinePath != "" {
		store, failed := hpCallOpenStore(c.openStore, c.cfg.BaselinePath)
		if failed {
			hpLog(c.log, slog.LevelWarn, "honeypot: persistent baseline unavailable")
			return errHPBaselineUnavailable
		}
		c.store = store
		defer func() {
			if hpCallClose(store) {
				hpLog(c.log, slog.LevelWarn, "honeypot: baseline close failed")
			}
			c.store = nil
		}()
	}
	if c.store == nil {
		return errHPBaselineUnavailable
	}

	loaded, failed := hpCallLoad(c.store)
	if failed || !c.validBaseline(loaded) {
		hpLog(c.log, slog.LevelWarn, "honeypot: baseline load failed")
		return errHPBaselineUnavailable
	}

	// Validate durable trust state before exercising the explicit write path. A
	// damaged baseline must not cause startup to mutate even an authorised decoy
	// directory before Supervisor retries or an operator repairs the state.
	if c.cfg.Deploy {
		if n := deployDecoys(c.cfg.Dirs, c.log); n > 0 {
			hpLog(c.log, slog.LevelInfo, "honeypot: planted decoy templates")
		}
	}

	c.mu.Lock()
	c.baseline = loaded
	cold := len(c.baseline) == 0
	c.mu.Unlock()

	if err := c.scan(ctx, emit, cold); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !errors.Is(err, errHPEventDeliveryFailed) {
			return err
		}
		// Undelivered tripwires kept their previous baseline entries, so the next
		// tick re-reports them. Returning to Supervisor would only add a restart
		// backoff on every startup burst.
		hpLog(c.log, slog.LevelWarn, "honeypot: event delivery deferred; will retry")
	}

	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := c.scan(ctx, emit, false); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				hpLog(c.log, slog.LevelWarn, "honeypot: rescan failed")
			}
		}
	}
}

// scan re-stats the honeypot directories, diffs against the working-set baseline
// and emits one event per tripwire. On a cold start it establishes the baseline
// silently and emits a single summary event. Returns ctx.Err() if cancelled.
func (c *Collector) scan(ctx context.Context, emit collector.Emit, cold bool) error {
	c.mu.Lock()
	old := make(map[string]Decoy, len(c.baseline))
	for k, v := range c.baseline {
		old[k] = v
	}
	c.mu.Unlock()

	current, failed, incomplete := c.discoverDecoys(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Offer a still-pending cold-start summary before anything else this scan
	// reports; if it is rejected again, nothing below is committed.
	if !cold {
		if err := c.flushBaselineSummary(emit); err != nil {
			return err
		}
	}
	if incomplete {
		// Discovery hit its traversal budget: a honeypot root holds more entries
		// than maxEntries/MaxDecoys allow. The benign cause is an operator pointing
		// a root at a large tree; the hostile cause is an attacker FLOODING the
		// decoy directory (decoys are meant to be found) to blind the tripwire.
		// Either way a warm scan must not go dark silently — surface one Medium
		// operational event so the degraded visibility reaches the console, exactly
		// as an unreadable root does. A cold start instead fails up to Supervisor,
		// which already makes that condition visible through repeated startup
		// errors. The scan still bails without diffing: a budget-truncated snapshot
		// is empty/partial and diffing it would fabricate mass-deletion tripwires.
		if !cold {
			if hpCallEmit(emit, c.capacityExceededEvent()) {
				return errHPEventDeliveryFailed
			}
		}
		return errHPScanIncomplete
	}

	if cold {
		if len(failed) > 0 {
			hpLog(c.log, slog.LevelWarn, "honeypot: initial scan incomplete")
			return errHPScanIncomplete
		}
		if hpCallSaveAll(c.store, current) {
			hpLog(c.log, slog.LevelWarn, "honeypot: baseline persist failed")
			return errHPBaselineUnavailable
		}
		c.mu.Lock()
		c.baseline = current
		c.mu.Unlock()
		// The cold baseline records pre-existing decoys, not a tripwire, so it is
		// established before its summary is offered: deferring it until the
		// summary is accepted would silently absorb any access made before the
		// retry. A rejected summary stays pending for the next scan.
		c.summaryPending, c.summaryDecoys = true, len(current)
		return c.flushBaselineSummary(emit)
	}

	// Carry forward decoys whose containing root was unreadable this cycle so a
	// transiently missing/unmounted/EACCES/EIO honeypot root is not mistaken for a
	// mass deletion. Re-inserting the OLD fingerprint makes checkWatch see the
	// decoy as unchanged: no phantom hp_decoy_deleted now, no hp_dir_intruder for
	// our own decoys when the root returns, and the persisted baseline is not
	// wiped. Purely subtractive on the delete path — a decoy is carried forward
	// only when a root that CONTAINS it demonstrably failed, so a genuine delete
	// under a healthy root is still reported.
	carried := 0
	if len(failed) > 0 {
		for path, dec := range old {
			if _, present := current[path]; present {
				continue
			}
			if hpUnderFailedRoot(failed, path) {
				current[path] = dec
				carried++
			}
		}
	}

	findings := checkWatch(old, current, c.cfg.WatchReads)

	// One low-noise operational event replaces what would have been a storm of
	// Critical hp_decoy_deleted events for decoys that were never deleted.
	deliver := true
	if carried > 0 {
		if hpCallEmit(emit, c.unreadableRootEvent(failed, carried)) {
			deliver = false
		}
	}
	undelivered := c.emitFindings(ctx, emit, findings, deliver)

	// Commit per path: a path whose tripwire was accepted, or that raised none,
	// advances to this scan's value; a path whose tripwire was not accepted keeps
	// its previous entry (or stays absent if it is new), so the next scan reports
	// it again instead of the baseline silently moving past it.
	next := current
	if len(undelivered) > 0 {
		next = make(map[string]Decoy, len(current))
		for path, decoy := range current {
			if !undelivered[path] {
				next[path] = decoy
			}
		}
		for path := range undelivered {
			if prev, ok := old[path]; ok {
				next[path] = prev
			}
		}
		if len(next) > c.cfg.MaxDecoys {
			// Restoring rejected deletions beside newly delivered intruders would
			// exceed the bound the next load enforces and fail it closed. Keep the
			// previous baseline whole instead: delivered tripwires repeat next scan
			// (duplicates), but none is lost.
			return errHPEventDeliveryFailed
		}
	}
	if hpCallSaveAll(c.store, next) {
		hpLog(c.log, slog.LevelWarn, "honeypot: baseline persist failed")
		return errHPBaselineUnavailable
	}
	c.mu.Lock()
	c.baseline = next
	c.mu.Unlock()
	if !deliver || len(undelivered) > 0 {
		return errHPEventDeliveryFailed
	}
	return ctx.Err()
}

// flushBaselineSummary offers the pending cold-start summary, clearing it only
// once the pipeline accepts it.
func (c *Collector) flushBaselineSummary(emit collector.Emit) error {
	if !c.summaryPending {
		return nil
	}
	if hpCallEmit(emit, c.baselineEvent(c.summaryDecoys)) {
		return errHPEventDeliveryFailed
	}
	c.summaryPending = false
	return nil
}

// discoverDecoys inspects every configured honeypot directory (bounded depth)
// and returns a fresh metadata snapshot keyed by absolute path. On Linux it
// walks pinned directory descriptors in bounded Readdirnames batches and uses
// O_PATH|O_NOFOLLOW plus fstat, so decoy content is never opened or read and
// path replacement cannot escape a root. Non-regular files are skipped.
//
// The second return value is the set of roots that failed to walk cleanly this
// cycle — a root that is missing/renamed, unmounted-then-Lstat-fails, or denies
// read (EACCES/EIO) so its ENTIRE subtree contributed zero entries. Such a root
// is detected by a walk error whose path is the root itself. The caller uses this
// to tell an unreadable root (empty snapshot that must NOT be read as mass
// deletion) from a root that genuinely emptied. A deeper error (path != root)
// still only drops that one entry and is swallowed, so a genuine delete under a
// healthy root is never masked.
func (c *Collector) discoverDecoys(ctx context.Context) (map[string]Decoy, map[string]bool, bool) {
	out := make(map[string]Decoy)
	failed := make(map[string]bool)
	remainingEntries := c.maxEntries
	for _, dir := range c.cfg.Dirs {
		root := filepath.Clean(dir)
		entries, visited, state := hpDiscoverRoot(ctx, root, c.cfg.MaxDecoys-len(out), remainingEntries)
		remainingEntries -= visited
		switch state {
		case hpDiscoverBudget:
			return out, failed, true
		case hpDiscoverFailed:
			failed[root] = true
			continue
		case hpDiscoverOK:
			for path, decoy := range entries {
				out[path] = decoy
			}
		}
	}
	return out, failed, false
}

// emitFindings converts findings to events, de-duplicating by category|id|target
// while preserving the deterministic order checkWatch produced. It returns the
// targets whose tripwire was not accepted (nil when every one was). Once a
// delivery is rejected or ctx is cancelled, nothing more is offered and every
// remaining target is reported as undelivered; deliver=false starts the pass
// in that state.
func (c *Collector) emitFindings(ctx context.Context, emit collector.Emit, findings []Finding, deliver bool) map[string]bool {
	seen := make(map[string]bool, len(findings))
	var undelivered map[string]bool
	for _, f := range findings {
		if deliver && ctx.Err() != nil {
			deliver = false
		}
		key := f.Category + "|" + f.ID + "|" + f.Target
		if seen[key] {
			continue
		}
		seen[key] = true
		if deliver && !hpCallEmit(emit, c.event(f)) {
			continue
		}
		deliver = false
		if undelivered == nil {
			undelivered = make(map[string]bool)
		}
		undelivered[f.Target] = true
	}
	return undelivered
}

// event builds the model.Event for a tripwire. Type is honeypot; the file entity
// and TraceKey stitch it to FIM/webshell events on the same path.
func (c *Collector) event(f Finding) model.Event {
	// Event text uses the bounded evidence form of the path; f.Target stays raw
	// for the caller's de-duplication and ordering.
	display := hpDisplayPath(f.Target)
	ent := map[string]string{"file": display}
	for k, v := range f.Entities {
		if k != "" && v != "" {
			ent[k] = v
		}
	}

	data := map[string]any{
		"rule":        f.ID,
		"category":    f.Category,
		"attack_type": f.attackType(),
	}
	if f.Kind != "" {
		data["decoy_kind"] = f.Kind
	}
	if f.AccessKind != "" {
		data["access_kind"] = f.AccessKind
	}
	if f.Evidence != "" {
		data["evidence"] = truncate(f.Evidence, maxEvidenceLen)
	}
	for k, v := range f.Data {
		if k != "" {
			data[k] = v
		}
	}

	return model.Event{
		Type:      model.EventHoneypot,
		Severity:  f.severity(),
		Score:     scoreForSeverity(f.severity()),
		Title:     f.Title,
		Message:   f.Detail,
		TraceKey:  traceKey(display),
		Entities:  ent,
		Data:      data,
		Timestamp: time.Now(),
	}
}

// baselineEvent is the single informational summary emitted on a cold start.
func (c *Collector) baselineEvent(count int) model.Event {
	return model.Event{
		Type:     model.EventHoneypot,
		Severity: model.SevInfo,
		Score:    0,
		Title:    "Honeypot baseline established",
		Message:  fmt.Sprintf("honeypot baseline established over %d decoy files", count),
		Data: map[string]any{
			"decoy_count": count,
			"dirs":        c.cfg.Dirs,
		},
		Timestamp: time.Now(),
	}
}

// unreadableRootEvent is the single low-noise operational event emitted when one
// or more honeypot roots were unreadable this cycle and their baselined decoys
// were carried forward. It replaces the storm of Critical hp_decoy_deleted events
// that a naive empty snapshot would otherwise produce for decoys that were never
// deleted. Severity is Medium: this is a degraded-visibility operational signal
// (mount blip, maintenance rename, EACCES/EIO), not an attack. It leaks no decoy
// content — only the configured directory paths and a carried-forward count.
func (c *Collector) unreadableRootEvent(failed map[string]bool, carried int) model.Event {
	roots := make([]string, 0, len(failed))
	for r := range failed {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	noun := "directory"
	if len(roots) != 1 {
		noun = "directories"
	}
	return model.Event{
		Type:     model.EventHoneypot,
		Severity: model.SevMedium,
		Score:    scoreForSeverity(model.SevMedium),
		Title:    "Honeypot directory unreadable",
		Message: fmt.Sprintf("%d honeypot %s unreadable this scan; %d baselined decoy(s) carried forward (not reported deleted)",
			len(roots), noun, carried),
		Data: map[string]any{
			"rule":            "hp_root_unreadable",
			"category":        "operational",
			"attack_type":     defaultAttackType,
			"unreadable_dirs": roots,
			"carried_forward": carried,
		},
		Timestamp: time.Now(),
	}
}

// capacityExceededEvent is the single low-noise operational event emitted when a
// warm scan's discovery hits its traversal budget (maxEntries objects visited, or
// MaxDecoys files tracked) before finishing a honeypot root. That budget sits far
// above any legitimate decoy set, so hitting it means either a misconfigured root
// pointed at a large tree or — the modeled threat — an attacker FLOODING the decoy
// directory to blind the tripwire (decoys are meant to be found, so an intruder is
// expected to have write access there). Without this event the warm scan would
// return errHPScanIncomplete every cycle and go silently dark, and checkWatch would
// be skipped so even tampering with existing decoys goes unreported. Severity is
// Medium: a degraded-visibility operational signal, not a confirmed attack. It
// leaks no decoy content — only the configured directory paths and the caps hit.
func (c *Collector) capacityExceededEvent() model.Event {
	dirs := append([]string(nil), c.cfg.Dirs...)
	sort.Strings(dirs)
	return model.Event{
		Type:     model.EventHoneypot,
		Severity: model.SevMedium,
		Score:    scoreForSeverity(model.SevMedium),
		Title:    "Honeypot discovery capacity exceeded",
		Message: fmt.Sprintf("honeypot discovery exceeded its traversal budget (max %d entries / %d decoys) before completing; a decoy directory may be flooded — tripwire visibility is degraded this scan",
			c.maxEntries, c.cfg.MaxDecoys),
		Data: map[string]any{
			"rule":        "hp_capacity_exceeded",
			"category":    "operational",
			"attack_type": defaultAttackType,
			"dirs":        dirs,
			"max_entries": c.maxEntries,
			"max_decoys":  c.cfg.MaxDecoys,
		},
		Timestamp: time.Now(),
	}
}

func (c *Collector) validBaseline(entries map[string]Decoy) bool {
	if entries == nil || len(entries) > c.cfg.MaxDecoys {
		return false
	}
	for path, decoy := range entries {
		if path == "" || len(path) > hpMaxPathBytes || !filepath.IsAbs(path) || filepath.Clean(path) != path || decoy.Path != path || decoy.Size < 0 ||
			!hpValidKind(decoy.Kind) || !hpUnderDirs(c.cfg.Dirs, path) {
			return false
		}
	}
	return true
}

func (c *Collector) validConfig() bool {
	for _, dir := range c.cfg.Dirs {
		if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Dir(dir) == dir {
			return false
		}
	}
	if c.cfg.BaselinePath == "" {
		return true
	}
	if !filepath.IsAbs(c.cfg.BaselinePath) || filepath.Clean(c.cfg.BaselinePath) != c.cfg.BaselinePath ||
		filepath.Dir(c.cfg.BaselinePath) == c.cfg.BaselinePath {
		return false
	}
	for _, dir := range c.cfg.Dirs {
		if hpWithin(dir, c.cfg.BaselinePath) {
			return false
		}
	}
	return true
}

func hpValidKind(kind string) bool {
	switch kind {
	case KindCredentials, KindBackup, KindConfig, KindDBDump:
		return true
	default:
		return false
	}
}

func hpUnderDirs(dirs []string, path string) bool {
	for _, dir := range dirs {
		if hpWithin(dir, path) && filepath.Clean(dir) != path {
			return true
		}
	}
	return false
}

func hpCallOpenStore(open func(string) (hpBaselineStore, error), path string) (store hpBaselineStore, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			store = nil
			failed = true
		}
	}()
	if open == nil {
		return nil, true
	}
	store, err := open(path)
	if err != nil || store == nil {
		if store != nil {
			_ = hpCallClose(store)
		}
		return nil, true
	}
	return store, false
}

func hpCallLoad(store hpBaselineStore) (entries map[string]Decoy, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			entries = nil
			failed = true
		}
	}()
	if store == nil {
		return nil, true
	}
	entries, err := store.Load()
	return entries, err != nil
}

func hpCallSaveAll(store hpBaselineStore, entries map[string]Decoy) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.SaveAll(entries) != nil
}

func hpCallClose(store hpBaselineStore) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.Close() != nil
}

// hpCallEmit reports whether the pipeline rejected event (or the emitter
// panicked); only a nil Emit result counts as accepted.
func hpCallEmit(emit collector.Emit, event model.Event) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	if emit == nil {
		return true
	}
	return emit(event) != nil
}

func hpLog(log *slog.Logger, level slog.Level, message string) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message)
}

// hpStat builds a Decoy fingerprint from an already-stat'd file. It never opens
// the file. Returns ok=false only if the info is unusable.
func hpStat(path string, info os.FileInfo) (Decoy, bool) {
	if info == nil {
		return Decoy{}, false
	}
	atime, ctime, inode := statTimes(info)
	return Decoy{
		Path:      path,
		Size:      info.Size(),
		Mode:      uint32(info.Mode()),
		Inode:     inode,
		MTimeUnix: info.ModTime().Unix(),
		CTimeUnix: ctime,
		ATimeUnix: atime,
	}, true
}

// hpInferKind guesses a decoy kind from the file name so a finding lines up with
// the center's honeypot_files.kind vocabulary. The kind is informational only —
// it never changes which tripwire fires.
func hpInferKind(path string) string {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	switch {
	case ext == ".sql" || ext == ".dump" || strings.Contains(base, "dump") ||
		(ext == ".gz" && strings.Contains(base, "sql")):
		return KindDBDump
	case ext == ".bak" || ext == ".old" || ext == ".backup" || ext == ".swp" ||
		strings.HasSuffix(base, "~") || strings.Contains(base, ".bak"):
		return KindBackup
	case base == ".env" || base == "id_rsa" || base == "id_ed25519" ||
		strings.Contains(base, "credential") || strings.Contains(base, "passw") ||
		strings.Contains(base, "secret") || strings.Contains(base, "token"):
		return KindCredentials
	default:
		return KindConfig
	}
}

// hpWithin reports whether path resolves to a location inside dir (no ".."
// escape). Used to keep the Deploy writer strictly bounded to a honeypot dir.
func hpWithin(dir, path string) bool {
	d := filepath.Clean(dir)
	p := filepath.Clean(path)
	if d == p {
		return true
	}
	rel, err := filepath.Rel(d, p)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// hpUnderFailedRoot reports whether path lives inside any root that failed to
// walk this cycle. A decoy is matched to a failed root exactly when hpWithin
// places it under that root, so carry-forward is scoped to the roots that were
// actually unreadable.
func hpUnderFailedRoot(failed map[string]bool, path string) bool {
	for root := range failed {
		if hpWithin(root, path) {
			return true
		}
	}
	return false
}

// scoreForSeverity maps a severity to the local pre-score.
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
		return 0
	}
}

// traceKey is the correlation key for a decoy path.
func traceKey(target string) string { return "honeypot:" + target }

// truncate shortens s to at most n bytes, appending an ellipsis when clipped.
func truncate(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}
