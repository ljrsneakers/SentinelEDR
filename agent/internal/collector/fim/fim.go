// Package fim implements File Integrity Monitoring (FIM) over the web roots.
//
// The collector keeps a baseline of every regular file under the configured
// paths: size, permission mode, owner (uid/gid), inode, modification time and a
// streaming SHA-256 content hash. On a periodic tick it re-walks the tree and
// diffs the fresh state against the baseline, emitting one event per detected
// creation, modification or deletion. Files whose extension matches the
// configured sensitive set (.php, .phtml, .htaccess, ...) are scored as high
// severity so the center-side AI gate can prioritise them.
//
// The implementation is deliberately portable: owner/inode extraction is
// isolated behind a build-tagged helper (stat_unix.go / stat_other.go) so the
// package compiles on Windows for local development and runs with real metadata
// on the Linux/alpine target. The baseline is held in memory as the working set
// and, when a path is configured, mirrored into a bbolt database so it survives
// agent restarts.
package fim

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/detect/webshell"
)

var (
	errBaselineUnavailable = errors.New("fim baseline unavailable")
	errEventDeliveryFailed = errors.New("fim event delivery failed")
)

const (
	// defaultScanInterval is used when Config.ScanInterval is unset (<= 0).
	defaultScanInterval = 30 * time.Second
	// defaultMaxFileSize (16 MiB) bounds how large a file may be before its
	// content hash is skipped; only its metadata is tracked past this point.
	defaultMaxFileSize = 16 << 20
	// defaultWebshellMaxBytes (2 MiB) bounds how many leading bytes of a sensitive
	// file are read for content webshell scanning when Config.WebshellMaxBytes is
	// unset (<= 0). Webshells are small, so a tight cap keeps the scan cheap.
	defaultWebshellMaxBytes = 2 << 20
	// defaultMaxFiles bounds both a persisted baseline and one complete scan.
	// defaultMaxEntries also counts directories and skipped objects so an
	// attacker cannot hide traversal work behind empty directories or sockets.
	defaultMaxFiles   = 200_000
	defaultMaxEntries = 400_000
)

// Config is translated from the agent's YAML configuration by the main program.
type Config struct {
	Paths        []string      // web roots to monitor (e.g. /www/wwwroot)
	Extensions   []string      // sensitive suffixes (.php .phtml .htaccess); matches score high. Empty = no special treatment
	ScanInterval time.Duration // periodic rescan interval; <= 0 defaults to 30s
	BaselinePath string        // bbolt baseline file path; empty = memory only (not persisted across restarts)
	MaxFileSize  int64         // files larger than this (bytes) skip hashing; <= 0 defaults to 16 MiB
	MaxFiles     int           // complete baseline file cap; <= 0 defaults to 200,000
	MaxEntries   int           // traversal entry cap; <= 0 defaults to 400,000
	Realtime     bool          // Linux inotify wakeups; periodic scans remain authoritative
	MaxWatches   int           // watched directories; <= 0 defaults to 16,384, hard max 65,536

	// Webshell, when non-nil, enables content webshell scanning of sensitive
	// files (see isSensitive) as they are created or modified. A nil scanner
	// leaves the feature off and the integrity path behaves exactly as before.
	Webshell *webshell.Scanner
	// WebshellMaxBytes caps how many leading bytes of a sensitive file are read
	// and handed to the scanner; <= 0 defaults to 2 MiB (applied in New). It
	// bounds per-scan work on an attacker-controlled tree.
	WebshellMaxBytes int64
}

// Collector walks the configured web roots, maintains an integrity baseline and
// emits FIM events on change. It is safe for concurrent use: the working-set
// baseline map is guarded by mu.
type Collector struct {
	cfg   Config
	log   *slog.Logger
	exts  map[string]bool // normalised sensitive extensions/dotfile names, lower-cased with a leading dot
	store baselineStore
	// openStore is only used for a configured persistent baseline. Keeping the
	// open in Run lets Supervisor retries recover after a transient filesystem
	// or lock failure instead of pinning this Collector to an in-memory fallback.
	openStore func(string) (baselineStore, error)

	// Content webshell scanning (optional). webshell is nil when disabled; when
	// set, sensitive added/modified files are scanned and a correlated webshell
	// event is emitted on a malicious verdict. webshellMaxBytes caps bytes read.
	webshell         *webshell.Scanner
	webshellMaxBytes int64
	scanWebshell     func(string, []byte) webshell.Verdict

	mu       sync.Mutex
	baseline map[string]Entry // working set: absolute path -> last known Entry

	// summaryPending records a cold-start baseline summary the pipeline has not
	// accepted yet; summaryFiles is its file count. Both are touched only by the
	// Run goroutine (scans are sequential).
	summaryPending bool
	summaryFiles   int

	openRealtime     realtimeOpenFunc
	realtimeBad      bool
	realtimeDebounce time.Duration
	realtimeMinScan  time.Duration
}

// New builds a FIM collector. Defaults are applied for ScanInterval and
// MaxFileSize. When BaselinePath is set the baseline is persisted via bbolt;
// persistent-store failures are handled in Run so Supervisor can retry without
// silently accepting the current filesystem as a new baseline.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = defaultMaxFileSize
	}
	if cfg.MaxFiles <= 0 || cfg.MaxFiles > defaultMaxFiles {
		cfg.MaxFiles = defaultMaxFiles
	}
	if cfg.MaxEntries <= 0 || cfg.MaxEntries > defaultMaxEntries {
		cfg.MaxEntries = defaultMaxEntries
	}
	if cfg.MaxEntries < cfg.MaxFiles {
		cfg.MaxEntries = cfg.MaxFiles
	}
	if cfg.WebshellMaxBytes <= 0 {
		cfg.WebshellMaxBytes = defaultWebshellMaxBytes
	}
	realtimeBad := cfg.MaxWatches > hardRealtimeMaxWatches
	if cfg.MaxWatches <= 0 {
		cfg.MaxWatches = defaultRealtimeMaxWatches
	}

	exts := make(map[string]bool, len(cfg.Extensions))
	for _, e := range cfg.Extensions {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		exts[e] = true
	}

	var store baselineStore = newMemStore()
	if cfg.BaselinePath != "" {
		store = nil
	}

	c := &Collector{
		cfg:   cfg,
		log:   log,
		exts:  exts,
		store: store,
		openStore: func(path string) (baselineStore, error) {
			return openBoltStore(path)
		},
		webshell:         cfg.Webshell,
		webshellMaxBytes: cfg.WebshellMaxBytes,
		baseline:         make(map[string]Entry),
		openRealtime:     openRealtimeMonitor,
		realtimeBad:      realtimeBad,
		realtimeDebounce: defaultRealtimeDebounce,
		realtimeMinScan:  defaultRealtimeMinScan,
	}
	if cfg.Webshell != nil {
		c.scanWebshell = cfg.Webshell.Scan
	}
	return c
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "fim" }

// Run loads any persisted baseline, performs an initial scan, then rescans on a
// ticker until ctx is cancelled. On a cold start (empty baseline) the first scan
// establishes the baseline silently and emits a single summary event instead of
// one event per pre-existing file. Run returns ctx.Err() on clean shutdown.
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	if c.cfg.BaselinePath != "" {
		store, failed := callOpenStore(c.openStore, c.cfg.BaselinePath)
		if failed {
			logFIM(c.log, slog.LevelWarn, "fim: persistent baseline unavailable")
			return errBaselineUnavailable
		}
		c.store = store
		defer func() {
			if callStoreClose(store) {
				logFIM(c.log, slog.LevelWarn, "fim: baseline close failed")
			}
			c.store = nil
		}()
	}
	if c.store == nil {
		return errBaselineUnavailable
	}

	loaded, failed := callStoreLoadBounded(c.store, c.cfg.MaxFiles)
	if failed {
		logFIM(c.log, slog.LevelWarn, "fim: baseline load failed")
		return errBaselineUnavailable
	}

	c.mu.Lock()
	c.baseline = loaded
	cold := len(c.baseline) == 0
	c.mu.Unlock()

	if err := c.scan(ctx, emit, cold); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !errors.Is(err, errEventDeliveryFailed) {
			return err
		}
		// A rejected delivery left the unsent changes uncommitted; the next tick
		// retries them. Returning to Supervisor would instead reload the whole
		// baseline under backoff on every startup burst.
		logFIM(c.log, slog.LevelWarn, "fim: event delivery deferred; will retry")
	}

	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()

	var (
		realtime        realtimeSession
		notices         <-chan realtimeNotice
		failures        <-chan struct{}
		debounceTimer   *time.Timer
		debounce        <-chan time.Time
		rebuildRealtime bool
		lastScan        = time.Now()
	)
	defer func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
	}()
	stopRealtime := func() {
		if realtime.close != nil && callCloseRealtime(realtime.close) {
			logFIM(c.log, slog.LevelWarn, "fim: realtime monitor close failed")
		}
		realtime = realtimeSession{}
		notices = nil
		failures = nil
	}
	defer stopRealtime()
	startRealtime := func() bool {
		if !c.cfg.Realtime || c.realtimeBad {
			return false
		}
		session, failed := callOpenRealtime(c.openRealtime, c.cfg.Paths, c.cfg.MaxWatches)
		if failed {
			logFIM(c.log, slog.LevelWarn, "fim: realtime monitor unavailable")
			return false
		}
		realtime = session
		notices = session.notices
		failures = session.failures
		return true
	}
	scheduleRealtimeScan := func(rebuild bool) {
		rebuildRealtime = rebuildRealtime || rebuild
		delay := c.realtimeDebounce
		if remaining := c.realtimeMinScan - time.Since(lastScan); remaining > delay {
			delay = remaining
		}
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(delay)
			debounce = debounceTimer.C
			return
		}
		if !debounceTimer.Stop() {
			select {
			case <-debounceTimer.C:
			default:
			}
		}
		debounceTimer.Reset(delay)
		debounce = debounceTimer.C
	}
	if c.cfg.Realtime {
		if c.realtimeBad {
			logFIM(c.log, slog.LevelWarn, "fim: realtime configuration rejected")
		} else if startRealtime() {
			// Close the establishment gap: once every directory is watched, run a
			// second authoritative scan. Events arriving during it are coalesced.
			if err := c.scan(ctx, emit, false); err != nil && ctx.Err() == nil {
				logFIM(c.log, slog.LevelWarn, "fim: realtime establishment scan failed")
			}
			lastScan = time.Now()
		} else {
			scheduleRealtimeScan(true)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := c.scan(ctx, emit, false); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A scan error that is not cancellation is transient (e.g. a
				// baseline write hiccup); log and keep monitoring.
				logFIM(c.log, slog.LevelWarn, "fim: rescan failed")
			}
			lastScan = time.Now()
			if c.cfg.Realtime && realtime.close == nil && !c.realtimeBad {
				if startRealtime() {
					if err := c.scan(ctx, emit, false); err != nil && ctx.Err() == nil {
						logFIM(c.log, slog.LevelWarn, "fim: realtime establishment scan failed")
					}
					lastScan = time.Now()
				}
			}
		case notice, ok := <-notices:
			if !ok {
				stopRealtime()
				scheduleRealtimeScan(true)
				continue
			}
			scheduleRealtimeScan(notice.rebuild)
		case _, ok := <-failures:
			if !ok {
				failures = nil
				continue
			}
			logFIM(c.log, slog.LevelWarn, "fim: realtime monitor failed")
			stopRealtime()
			scheduleRealtimeScan(true)
		case <-debounce:
			debounce = nil
			if err := c.scan(ctx, emit, false); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				logFIM(c.log, slog.LevelWarn, "fim: realtime rescan failed")
			}
			lastScan = time.Now()
			if rebuildRealtime || realtime.close == nil {
				stopRealtime()
				if startRealtime() {
					if err := c.scan(ctx, emit, false); err != nil && ctx.Err() == nil {
						logFIM(c.log, slog.LevelWarn, "fim: realtime establishment scan failed")
					}
					lastScan = time.Now()
				}
			}
			rebuildRealtime = false
		}
	}
}

func callOpenStore(open func(string) (baselineStore, error), path string) (store baselineStore, failed bool) {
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
	return store, err != nil || store == nil
}

func callStoreLoadBounded(store baselineStore, limit int) (entries map[string]Entry, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			entries = nil
			failed = true
		}
	}()
	entries, err := store.Load()
	if err != nil || entries == nil || !validBaseline(entries, limit) {
		return nil, true
	}
	return entries, false
}

func callStoreClose(store baselineStore) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store == nil || store.Close() != nil
}

func validBaseline(entries map[string]Entry, limit int) bool {
	if limit <= 0 || len(entries) > limit {
		return false
	}
	for path, entry := range entries {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || entry.Path != path || entry.Size < 0 {
			return false
		}
		if entry.Hash != "" && (len(entry.Hash) != 64 || !lowerHex(entry.Hash)) {
			return false
		}
	}
	return true
}

func lowerHex(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func logFIM(log *slog.Logger, level slog.Level, message string) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message)
}

// isSensitive reports whether path matches a configured sensitive suffix. The
// comparison is case-insensitive and also matches leading-dot filenames such as
// ".htaccess" via the base name.
func (c *Collector) isSensitive(path string) bool {
	if len(c.exts) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	if c.exts[base] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	return ext != "" && c.exts[ext]
}
