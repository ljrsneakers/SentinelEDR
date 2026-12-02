// Package wordpress is a WordPress-aware security baseline collector. On a
// periodic tick it discovers WordPress installations under the configured web
// roots and inspects the places an attacker plants a WordPress compromise — a
// PHP shell dropped into wp-content/uploads, injected code in a core loader,
// a stealth mu-plugin / drop-in backdoor, a hidden-admin injection in a theme's
// functions.php, a leaked wp-config.php backup, and exact per-version core
// SHA-256 mismatches from a trusted local manifest — emitting one event per newly
// found problem. Findings are de-duplicated so a standing implant alerts once,
// and a key is pruned once the problem clears so a re-plant re-alerts.
//
// Scope & non-goals. This collector adds *WordPress-structure awareness* on top
// of the generic FIM + webshell content scanning that already runs over the same
// web roots. Its edge is location and layout: PHP under uploads/ is always wrong;
// core loaders have stable, known-clean content so any obfuscated eval there is
// injection; mu-plugins and drop-ins auto-load without appearing in the admin
// plugin list, a classic stealth-persistence spot. Every check is a pure,
// bounded read of an on-disk file — no database access, no network, no external
// feed, no privileged syscall. Two capabilities the plan lists but that inherently
// need more than local file reads are deliberately bounded: true `wp_users`
// hidden-admin inspection (needs the site DB) remains approximated by detecting
// admin-creation *code*. Exact core verification uses operator-built local
// manifests and never calls the WordPress API; structural checks continue to catch
// obfuscated/injected PHP when a version manifest is unavailable.
//
// Portability & safety. Discovery and every checker treat a missing or unreadable
// path as "nothing to report" (skip, never error), so the collector degrades to an
// empty result on a non-WordPress or non-Linux host, and unit tests drive it
// against a fixture WordPress tree rooted at a temp dir. It never writes, never
// executes, and reads each file through a bounded reader — hunting for backdoors
// must not itself weaken or destabilise the host. Discovery is depth- and
// count-bounded so a hostile deep tree cannot stall the scan.
//
// Center integration. Events carry Type=="integrity", an event type the center
// storage layer already accepts (it is in the event_type_t enum and the ingest
// whitelist), so no schema change or migration is needed. Each finding sets
// Data["attack_type"] to a precise class: the genuine attack steps reuse keys the
// center's chain correlator already maps to ATT&CK (webshell/backdoor →
// persistence, rogue_account → persistence, php_webshell → persistence), while
// pure configuration weaknesses use a descriptive key the correlator tolerates as
// an empty tactic (it does not advance the kill chain but still stores + reports).
// So this milestone is agent-side only; the center is unchanged.
//
// File split (mirrors the persist / vulnscan collectors so the checks and the
// orchestration stay independently testable):
//   - wordpress.go   this file: public types, the Run loop, dedup, event shaping,
//     site discovery, and the shared file/PHP helpers every checker uses.
//   - core.go        checkCore(site) []Finding — core loader injection + obfuscated/known-malware PHP in wp-admin/wp-includes (prefix core*).
//   - content.go     checkContent(site) []Finding — executable PHP dropped under wp-content/uploads and sibling data dirs (prefix upl*).
//   - extensions.go  checkExtensions(site) []Finding — mu-plugin / drop-in backdoors, functions.php injection, hidden-admin creation code (prefix ext*).
//   - config.go      checkConfig(site) []Finding — wp-config.php backup exposure, injected code, debug/secret leakage (prefix cfg*).
package wordpress

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/collector/cmsinventory"
	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

// Severity-band fallback scores. When a checker leaves Finding.Score zero, the
// score is derived from its Severity via scoreForSeverity, so every emitted event
// carries a non-zero 0-100 pre-score.
const (
	scoreLow      = 20
	scoreMedium   = 50
	scoreHigh     = 75
	scoreCritical = 92
)

// Collector defaults and bounds.
const (
	// defaultScanInterval is coarse: a WordPress install layout is slow-moving and
	// the scan walks several directories, so a 10-minute cadence is a fine safety
	// net beside FIM's near-real-time watching of the same web roots.
	defaultScanInterval = 10 * time.Minute
	// defaultMaxSites caps how many WordPress installs a single scan will inspect,
	// bounding cost on a host packed with vhosts.
	defaultMaxSites = 64
	// maxWalkDepth bounds how deep discovery descends below a web root looking for
	// an install (BaoTa puts a site at /www/wwwroot/<domain>[/subdir]).
	maxWalkDepth = 4
	// maxDiscoveryVisits caps directories visited during discovery so a hostile or
	// pathological tree cannot stall the scan.
	maxDiscoveryVisits = 100_000
	// maxFilesPerScan bounds how many files a single checker walk will visit under
	// one directory, passed to walkFiles by the checkers.
	maxFilesPerScan = 6000
	// maxEvidenceLen caps a finding's evidence snippet (runes).
	maxEvidenceLen = 200
	// wpMaxFileRead bounds bytes read from any single PHP/config file. WordPress
	// source files are small; this caps a hostile or truncated file.
	wpMaxFileRead = 512 << 10
	// defaultAttackType labels a finding whose checker left AttackType empty. It is
	// intentionally not a center tacticLookup key, so it is tolerated as an empty
	// tactic (stored + reported, does not advance the kill chain).
	defaultAttackType = "wordpress_anomaly"
)

// defaultRoots are the web roots discovery scans when Config.Roots is empty. It
// matches the FIM default so the two collectors cover the same tree by default.
var defaultRoots = []string{"/www/wwwroot"}

// Finding is one WordPress problem produced by a checker. A checker knows its own
// severity — a PHP shell in uploads/ is inherently critical, an exposed wp-config
// backup high, a debug.log merely medium — so Severity is carried through
// verbatim; Score may be left 0 to accept the severity-band default.
type Finding struct {
	ID         string            // stable rule id, e.g. "uploads_php"
	Category   string            // grouping: "core" | "content" | "extension" | "config"
	Title      string            // human-readable one-line title
	Severity   model.Severity    // checker-assigned severity (info..critical)
	Score      int               // 0-100 local pre-score; 0 => derived from Severity
	AttackType string            // ATT&CK class; "" => defaultAttackType. Reuse a center-mapped key for real attack steps.
	Target     string            // UNIQUE artifact id for this finding: dedup key + trace key (usually the file path).
	Detail     string            // one-line human description / remediation
	Evidence   string            // short snippet of the offending line/content
	Entities   map[string]string // typed identifiers (e.g. {"file":"/www/wwwroot/x/wp-content/uploads/a.php"})
	Data       map[string]any    // extra structured detail merged into Event.Data (reserved keys not overridable)
}

// Config controls the WordPress collector.
type Config struct {
	// ScanInterval is the re-scan cadence; <= 0 defaults to 10m.
	ScanInterval time.Duration
	// Roots are the web roots discovery scans for WordPress installs; empty
	// defaults to {"/www/wwwroot"}. Tests point this at a fixture tree.
	Roots []string
	// MaxSites caps how many discovered installs a scan inspects; <= 0 defaults to 64.
	MaxSites int
	// ChecksumManifestDir holds local version manifests. Empty disables exact
	// checksum verification while retaining the structural checks.
	ChecksumManifestDir string
}

// Site is one discovered WordPress installation. Root is the absolute install
// directory (the one holding wp-config.php / wp-load.php and wp-includes). The
// path methods derive the standard sub-directories; they assume the default
// WordPress layout (a relocated WP_CONTENT_DIR is a documented v1 limitation).
type Site struct {
	Root    string // absolute path to the WordPress install root
	Version string // WordPress version from wp-includes/version.php, "" if unknown
}

func (s Site) wpAdmin() string    { return filepath.Join(s.Root, "wp-admin") }
func (s Site) wpIncludes() string { return filepath.Join(s.Root, "wp-includes") }
func (s Site) wpContent() string  { return filepath.Join(s.Root, "wp-content") }
func (s Site) uploads() string    { return filepath.Join(s.Root, "wp-content", "uploads") }
func (s Site) plugins() string    { return filepath.Join(s.Root, "wp-content", "plugins") }
func (s Site) muPlugins() string  { return filepath.Join(s.Root, "wp-content", "mu-plugins") }
func (s Site) themes() string     { return filepath.Join(s.Root, "wp-content", "themes") }
func (s Site) configPath() string { return filepath.Join(s.Root, "wp-config.php") }

// Collector discovers WordPress installs and runs the checkers on a ticker,
// emitting integrity events for newly-found problems. It is single-goroutine (Run
// drives the only loop), so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the problem clears)
	core *corecheck.Verifier
	// inventoryDigests suppress unchanged core/plugin/theme snapshots
	// independently from security-finding deduplication.
	inventoryDigests map[string]string
	// missingChecksums prevents a warning storm while preserving operator
	// visibility that a discovered version lacks exact-verification coverage.
	// Keys are checksumVersionLabel values (at most 64 bytes, never raw rejected
	// site text) and are pruned to this round's site versions after every scan,
	// so the table holds at most one entry per discovered site.
	missingChecksums map[string]bool
}

// New builds a WordPress collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if len(cfg.Roots) == 0 {
		cfg.Roots = append([]string(nil), defaultRoots...)
	}
	if cfg.MaxSites <= 0 {
		cfg.MaxSites = defaultMaxSites
	}
	collector := &Collector{
		cfg: cfg, log: log, seen: make(map[string]bool), inventoryDigests: make(map[string]string),
		missingChecksums: make(map[string]bool),
	}
	if strings.TrimSpace(cfg.ChecksumManifestDir) != "" {
		collector.core = corecheck.New(cfg.ChecksumManifestDir)
	}
	return collector
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "wordpress" }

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

// scan discovers installs, gathers findings and emits the new ones. The first
// rejected delivery ends the round's emission (findings and inventory
// snapshots alike); whatever was not accepted stays uncommitted and is offered
// again next round.
func (c *Collector) scan(emit collector.Emit) {
	sites, discoveryComplete := discoverSitesWithStatus(c.cfg.Roots, c.cfg.MaxSites)
	if !c.emitFindings(c.gatherSites(sites), emit) {
		c.logDeliveryDeferred()
		return
	}
	if !c.emitInventory(sites, discoveryComplete, emit) || !c.emitExtensionInventories(sites, discoveryComplete, emit) {
		c.logDeliveryDeferred()
	}
}

// emitFindings emits an event for each finding not already reported, then prunes
// dedup keys for problems absent from this run so a later re-plant re-alerts.
// A key is committed only after the pipeline accepts its event. After the first
// backpressure rejection the pass stops emitting but still walks every finding,
// so the observed set is complete and pruning stays exact; unsent findings are
// retried next round. An ErrEventTooLarge refusal skips only that finding. It
// reports whether every new finding was accepted or individually refused.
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
		if err := emit(c.event(f)); err != nil {
			if !errors.Is(err, collector.ErrEventTooLarge) {
				delivered = false
			}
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

// logDeliveryDeferred records, with a fixed message only, that this round left
// events unaccepted for the next round to retry.
func (c *Collector) logDeliveryDeferred() {
	if c.log == nil {
		return
	}
	defer func() { _ = recover() }()
	c.log.Warn("wordpress event delivery deferred; will retry")
}

// gatherSites runs every checker against the already-discovered sites and stamps
// site context onto the findings. Discovery is shared with the version inventory
// so one scan never walks the web roots twice.
func (c *Collector) gatherSites(sites []Site) []Finding {
	var findings []Finding
	for _, site := range sites {
		var fs []Finding
		structuralCore := checkCore(site)
		fs = append(fs, structuralCore...)
		fs = mergeCoreFindings(fs, c.checkCoreChecksums(site))
		fs = append(fs, checkContent(site)...)
		fs = append(fs, checkExtensions(site)...)
		fs = append(fs, checkConfig(site)...)
		for i := range fs {
			stampSite(&fs[i], site)
		}
		findings = append(findings, fs...)
	}
	c.pruneMissingChecksums(sites)
	return findings
}

func (c *Collector) emitInventory(sites []Site, discoveryComplete bool, emit collector.Emit) bool {
	components := make([]cmsinventory.Component, 0, len(sites))
	complete := discoveryComplete
	for _, site := range sites {
		component := cmsinventory.Component{
			Name: "wordpress", Version: strings.TrimSpace(site.Version), Kind: "core",
			InstanceKey: site.Root, SiteRoot: site.Root,
		}
		if !cmsinventory.ValidComponent(component) {
			complete = false
			continue
		}
		components = append(components, component)
	}
	return c.emitVersionSnapshot(cmsinventory.Snapshot{
		Ecosystem:  cmsinventory.WordPressCoreEcosystem,
		Components: components,
		Complete:   complete,
	}, emit)
}

func (c *Collector) emitExtensionInventories(sites []Site, discoveryComplete bool, emit collector.Emit) bool {
	plugins, pluginsComplete := inventoryWordPressPlugins(sites, discoveryComplete)
	if !c.emitVersionSnapshot(cmsinventory.Snapshot{
		Ecosystem: cmsinventory.WordPressPluginEcosystem, Components: plugins, Complete: pluginsComplete,
	}, emit) {
		return false
	}

	themes, themesComplete := inventoryWordPressThemes(sites, discoveryComplete)
	return c.emitVersionSnapshot(cmsinventory.Snapshot{
		Ecosystem: cmsinventory.WordPressThemeEcosystem, Components: themes, Complete: themesComplete,
	}, emit)
}

// emitVersionSnapshot offers a changed inventory snapshot, sized to the event
// budget by inventoryOffer, and records the digest of the offered event only
// once the pipeline accepts it, so a rejected snapshot is re-sent next round
// instead of being suppressed until the inventory changes. It returns false
// only for a backpressure rejection; an unchanged or unencodable snapshot has
// nothing to deliver, and an ErrEventTooLarge refusal (which inventoryOffer
// rules out) concerns this snapshot alone and does not end the round.
func (c *Collector) emitVersionSnapshot(snapshot cmsinventory.Snapshot, emit collector.Emit) bool {
	event, digest, err := inventoryOffer(snapshot)
	if err != nil {
		c.log.Warn("wordpress version inventory encoding failed")
		return true
	}
	if digest == c.inventoryDigests[snapshot.Ecosystem] {
		return true
	}
	if err := emit(event); err != nil {
		return errors.Is(err, collector.ErrEventTooLarge)
	}
	c.inventoryDigests[snapshot.Ecosystem] = digest
	return true
}

// mergeCoreFindings keeps the higher-confidence structural finding when exact
// verification also reports the same target, avoiding duplicate operator alerts.
func mergeCoreFindings(existing, checksums []Finding) []Finding {
	targets := make(map[string]struct{}, len(existing))
	for _, finding := range existing {
		targets[finding.Target] = struct{}{}
	}
	for _, finding := range checksums {
		if _, duplicate := targets[finding.Target]; duplicate {
			continue
		}
		existing = append(existing, finding)
		targets[finding.Target] = struct{}{}
	}
	return existing
}

// stampSite records the owning install on a finding's Data (for report context)
// without overriding anything a checker set explicitly.
//
// wp_version is stamped only when the site version is a well-formed version
// token (validChecksumVersion); otherwise the key is omitted. The version comes
// from wp-includes/version.php, which lives in the site tree and is writable by
// whoever compromises the site, and versionRe can capture up to ~64 KiB
// (newlines included) from it — site text that must not ride on every finding.
// The center reads wp_version as an optional key that, when present, must be
// 1..64 bytes of [A-Za-z0-9._+-] other than "." or ".." (the same token rule);
// an absent key is its "version unknown" form, whereas the "<invalid>" log
// label, any truncated fragment or an empty string would fail that check and
// fail the finding's evidence read closed. Valid versions are stamped verbatim,
// so a core checksum finding — produced only for a version corecheck accepted —
// still carries a wp_version equal to its checksum_version.
func stampSite(f *Finding, site Site) {
	if f.Data == nil {
		f.Data = map[string]any{}
	}
	if _, ok := f.Data["site"]; !ok {
		// Same evidence form as the target, so the Center can still prove the
		// emitted artifact lies under the emitted site root.
		f.Data["site"] = wpDisplayPath(site.Root)
	}
	if _, ok := f.Data["wp_version"]; !ok && validChecksumVersion(site.Version) {
		f.Data["wp_version"] = site.Version
	}
}

// dedupKey identifies "the same problem on the same target" so a standing implant
// alerts once across scans. Target usually embeds the install path, so the key is
// naturally distinct across sites.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The offending artifact is the
// TraceKey and the "file" entity, so repeat findings on one target group and (on
// the center) tie to any attack-chain signal touching the same file — including
// the FIM/webshell event for the very same path.
func (c *Collector) event(f Finding) model.Event {
	score := f.Score
	if score == 0 {
		score = scoreForSeverity(f.Severity)
	}
	attackType := f.AttackType
	if attackType == "" {
		attackType = defaultAttackType
	}

	// The emitted path is the bounded evidence form; f.Target stays raw for the
	// de-duplication key and every detection decision.
	target := wpDisplayPath(f.Target)
	data := map[string]any{
		"attack_type": attackType,
		"category":    f.Category,
		"rule":        f.ID,
		"target":      target,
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
	for k, v := range f.Entities {
		if v != "" {
			entities[k] = wpDisplayPath(v)
		}
	}
	// Fallback: a file-based checker may set only Target; treat it as the file.
	if _, ok := entities["file"]; !ok && f.Target != "" {
		entities["file"] = target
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

// traceKey ties findings on the same artifact together. Target is stable and
// unique enough to serve directly; the "file" entity carries the raw path so a
// cross-collector signal (FIM, webshell) on the same file still correlates.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "wordpress:" + wpDisplayPath(f.Target)
	}
	return "wordpress:" + f.Category + ":" + f.ID
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// flattenControl maps every Unicode control character (C0 including NUL, DEL
// and C1) to a space so an evidence snippet copied from site-controlled bytes
// stays on one line and never carries a character the center cannot persist.
// encoding/json writes NUL as \u0000, which PostgreSQL jsonb rejects outright:
// one NUL on a payload line made the whole event fail to insert — a permanent
// Worker error that left the detection unpersisted and redelivered forever,
// and an attacker can append that byte to the very line being reported.
// Evidence is display-only, so flattening never changes what was detected.
func flattenControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// ---- site discovery -------------------------------------------------------

// versionRe extracts the WordPress version from wp-includes/version.php, e.g.
//
//	$wp_version = '6.4.2';
var versionRe = regexp.MustCompile(`(?m)\$wp_version\s*=\s*['"]([^'"]+)['"]`)

// discoverSites walks each web root (bounded in depth and total visits) for
// WordPress installs, returning at most max of them in deterministic (lexical)
// order. A directory is a WordPress root when it holds wp-includes/version.php,
// or wp-config.php beside a wp-includes directory. A matched root is not
// descended into, so a nested copy under it is not double-counted.
// DiscoverSites returns the same bounded site census used by the security
// collector. complete is false after an unreadable tree or a discovery cap, so
// callers never treat a partial census as authority to close old facts.
func DiscoverSites(roots []string, max int) ([]Site, bool) {
	return discoverSitesWithStatus(roots, max)
}

func discoverSitesWithStatus(roots []string, max int) ([]Site, bool) {
	if max <= 0 {
		max = defaultMaxSites
	}
	var sites []Site
	visits := 0
	complete := true
	for _, root := range roots {
		if root == "" {
			continue
		}
		if len(sites) >= max {
			complete = false
			break
		}
		base := filepath.Clean(root)
		rootInfo, statErr := os.Lstat(base)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil || !rootInfo.IsDir() {
			complete = false
			continue
		}
		walkErr := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if path == base && errors.Is(err, os.ErrNotExist) {
					return nil
				}
				complete = false
				// Unreadable dir: skip its subtree, keep scanning siblings.
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if depthUnder(base, path) <= maxWalkDepth {
					complete = false
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			if visits++; visits > maxDiscoveryVisits || len(sites) >= max {
				complete = false
				return filepath.SkipAll
			}
			if depthUnder(base, path) > maxWalkDepth {
				return fs.SkipDir
			}
			if isWordPressRoot(path) {
				sites = append(sites, Site{Root: path, Version: readWPVersion(path)})
				return fs.SkipDir // don't descend into a matched install
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, os.ErrNotExist) {
			complete = false
		}
	}
	return sites, complete
}

// depthUnder returns how many path segments path lies below base (base itself is
// depth 0).
func depthUnder(base, path string) int {
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == "." {
		return 0
	}
	return strings.Count(rel, string(filepath.Separator)) + 1
}

// isWordPressRoot reports whether dir looks like a WordPress install root.
func isWordPressRoot(dir string) bool {
	if isRegularFile(filepath.Join(dir, "wp-includes", "version.php")) {
		return true
	}
	return isRegularFile(filepath.Join(dir, "wp-config.php")) && isDir(filepath.Join(dir, "wp-includes"))
}

// readWPVersion best-effort reads the WordPress version from version.php.
func readWPVersion(dir string) string {
	b, ok := readFileLimited(filepath.Join(dir, "wp-includes", "version.php"), 64<<10)
	if !ok {
		return ""
	}
	if m := versionRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// ---- shared file / PHP helpers (used by every checker) --------------------

// transientReadAttempts / transientReadBackoff bound how hard readFileLimited
// retries a file whose open or read failed with a *transient* error. A security
// file scanner that silently skips a file it could have read a moment later has a
// detection blind spot: a planted webshell held under a brief lock, a file caught
// mid-write (EBUSY), or an interrupted syscall (EINTR) would evade the scan. The
// retry is deliberately tiny — transient errors are rare, so a clean walk of
// thousands of files pays nothing, while a momentary failure gets a couple of
// chances to clear. A genuinely missing / forbidden / directory path is NOT
// transient and returns on the first attempt (no added latency on the common
// "file isn't there" case).
const (
	transientReadAttempts = 3
	transientReadBackoff  = 2 * time.Millisecond
)

// errWPNotRegular is returned by wpOpenRegularFile when a path resolved to a
// non-regular file (a FIFO, device, socket, or directory). It is a PERMANENT
// condition — isTransientReadErr treats an unknown error as non-transient — so
// readFileLimited skips the path immediately without retrying. It exists so the
// bounded reader can reject a hostile named pipe planted in a scanned tree
// without following the historical blocking open into a denial-of-service.
var errWPNotRegular = errors.New("wordpress: not a regular file")

// readFileLimited reads at most max bytes from path. A missing or unreadable file
// reports ok=false so the caller skips that check — a best-effort security probe
// never surfaces an error, panic, or log. A transient open/read failure (a brief
// lock, EBUSY, an interrupted syscall) is retried a few times before giving up so
// a momentarily-unavailable file is not silently skipped, which would be a
// detection blind spot an attacker could hide behind.
func readFileLimited(path string, max int64) ([]byte, bool) {
	for attempt := 0; ; attempt++ {
		b, err := readFileOnce(path, max)
		if err == nil {
			return b, true
		}
		if attempt+1 >= transientReadAttempts || !isTransientReadErr(err) {
			return nil, false
		}
		time.Sleep(transientReadBackoff)
	}
}

// readFileOnce performs a single bounded open+read, returning the raw error so the
// caller can classify it (transient vs permanent) for retry. The open goes through
// wpOpenRegularFile, which never blocks on a named pipe and refuses a non-regular
// or final-symlink target — a scanned WordPress media/core directory is
// attacker-writable in exactly the scenario this collector defends (a file-upload
// bug), and a bare blocking os.Open on a planted `mkfifo x.php` would hang the
// single-goroutine scan forever, blacking out all further WordPress detection.
func readFileOnce(path string, max int64) ([]byte, error) {
	f, err := wpOpenRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, err
	}
	return b, nil
}

// isTransientReadErr reports whether err from opening or reading a file is a
// transient condition worth a brief retry rather than a permanent one. Missing
// (ENOENT), permission-denied (EACCES/EPERM), and is-a-directory are permanent —
// retrying them only wastes time across a large tree. An interrupted syscall
// (EINTR), a resource temporarily unavailable (EAGAIN), or a busy file mid-write
// (EBUSY) are transient. Unknown errors are treated as permanent (skip, as
// before) so the retry can never loop on a novel, non-clearing failure. The
// classifier targets the Linux production target's transient set and does NOT
// special-case Windows sharing violations (an AV lock on a dev host stays a
// documented test artifact, not something production behaviour bends to).
func isTransientReadErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return false
	}
	return errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EBUSY)
}

// isRegularFile reports whether path exists and is a regular file.
func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// isDir reports whether path exists and is a directory.
func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// phpExts are the executable-PHP extensions the checkers treat as script files.
var phpExts = map[string]bool{
	".php": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true,
	".phtml": true, ".phar": true, ".pht": true, ".phps": true,
}

// isPHPFile reports whether name has an executable-PHP extension (case-insensitive).
func isPHPFile(name string) bool {
	return phpExts[strings.ToLower(filepath.Ext(name))]
}

// walkFiles visits regular files under dir, in WalkDir's lexical order, calling
// fn(path) for up to maxFiles of them. A missing or unreadable dir is skipped
// (no error, no panic), and an unreadable subtree is skipped rather than aborting
// the walk — so a checker degrades to "nothing found" on a partial tree. Bounded
// by maxFiles to keep a hostile deep tree from stalling the scan.
func walkFiles(dir string, maxFiles int, fn func(path string)) {
	if maxFiles <= 0 {
		maxFiles = maxFilesPerScan
	}
	count := 0
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if count >= maxFiles {
			return filepath.SkipAll
		}
		count++
		fn(path)
		return nil
	})
}

// decoderFns are PHP decode/inflate calls that, wrapped around eval/assert, mark
// an obfuscated payload. Legit WordPress source does not ship eval(decoder(...)).
var decoderFns = []string{
	"base64_decode", "gzinflate", "gzuncompress", "gzdecode",
	"str_rot13", "convert_uudecode", "hex2bin", "pack(",
}

// codeSinks are PHP calls that execute a string as code or a shell command.
var codeSinks = []string{
	"eval(", "assert(", "system(", "passthru(", "shell_exec(",
	"popen(", "proc_open(", "pcntl_exec(",
}

// superGlobals are the request-controlled inputs that, feeding a code/command
// sink, indicate a live webshell.
var superGlobals = []string{
	"$_get", "$_post", "$_request", "$_cookie", "$_server", "$_files",
	"php://input", "$http_raw_post_data", "getallheaders(",
}

// suspiciousPHPHead reports whether PHP content carries a high-signal injection /
// webshell marker, returning (true, shortReason) on the first match. It is
// deliberately conservative — it targets the obfuscated-preamble and
// request-into-sink shapes a WordPress infection almost always takes, which legit
// core/theme/plugin PHP essentially never contains — so it complements, rather
// than duplicates, the generic webshell scanner FIM already runs. The check is
// purely lexical over a lower-cased copy of the (already bounded) content.
func suspiciousPHPHead(content string) (bool, string) {
	l := strings.ToLower(content)

	// 1) eval/assert wrapped around a decoder: the canonical packed payload.
	if containsCallAny(l, codeSinks) && containsAny(l, decoderFns) {
		return true, "obfuscated eval(decoder(...)) payload"
	}
	// 2) preg_replace with the /e (eval) modifier — a classic RCE backdoor.
	if strings.Contains(l, "preg_replace") &&
		(strings.Contains(l, "/e'") || strings.Contains(l, "/e\"") ||
			strings.Contains(l, "/ei'") || strings.Contains(l, "/ie'") ||
			strings.Contains(l, "/e ") || strings.Contains(l, "/em'")) {
		return true, "preg_replace /e code execution"
	}
	// 3) create_function used with a decoder or request input — lambda backdoor.
	if strings.Contains(l, "create_function(") &&
		(containsAny(l, decoderFns) || containsAny(l, superGlobals)) {
		return true, "create_function backdoor"
	}
	// 4) request input flowing into a code/command sink (webshell body).
	if containsAny(l, superGlobals) && containsCallAny(l, codeSinks) {
		return true, "request input passed to a code/command sink"
	}
	// 5) hex-escaped code: a run of \xNN escapes alongside a sink is obfuscation.
	if strings.Count(l, `\x`) >= 8 && containsCallAny(l, codeSinks) {
		return true, "hex-obfuscated code"
	}
	// 6) remote / stream include: code pulled off the network or php://input, but
	//    only when the wrapper is the actual include/require TARGET. A bare URL in
	//    a header docblock (@link https://...) or the substring "wp-includes" /
	//    "required" must not trip it — that over-match flagged stock wp-config.php
	//    and core files as CRITICAL, risking alert fatigue and, if auto-response is
	//    wired, quarantine of legitimate framework files (self-DoS).
	if remoteIncludeExec(l) {
		return true, "remote/stream include"
	}
	return false, ""
}

// containsAny reports whether l (already lower-cased by the caller) contains any
// of subs.
func containsAny(l string, subs []string) bool {
	for _, s := range subs {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// isPHPWordByte reports whether c is an identifier byte in PHP source (letters,
// digits, underscore). Used to test call/keyword boundaries so a marker is only
// matched as a whole token, not as a fragment of a longer identifier.
func isPHPWordByte(c byte) bool {
	return c == '_' ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

// isPHPSpace reports whether c is PHP source whitespace (space, tab, newline,
// carriage return, vertical tab or form feed) — the bytes PHP accepts between a
// call name and its opening parenthesis.
func isPHPSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// containsCallAny reports whether l (already lower-cased) invokes any of the
// given function calls, each written with a trailing "(". Unlike a bare substring
// test it matches only a whole call: the name must sit at an identifier boundary
// (so "system(" is not found inside the core API "wp_filesystem(" and "eval(" is
// not found inside "retrieval("), and — because PHP accepts whitespace between a
// function/construct name and its "(" — the "(" may be separated from the name by
// spaces, tabs or newlines. A single space defeated the old fixed "eval("
// substring test (`@eval ($_POST[x])` slipped through), a well-worn scanner-
// evasion trick, so the gap between the name and its paren is skipped here rather
// than required to be empty. Mirrors the eyoucms scanner's identical helper.
func containsCallAny(l string, calls []string) bool {
	for _, c := range calls {
		name := strings.TrimSuffix(c, "(")
		if name == "" {
			continue
		}
		from := 0
		for {
			i := strings.Index(l[from:], name)
			if i < 0 {
				break
			}
			pos := from + i
			from = pos + len(name)
			// Left edge: reject a name that is the tail of a longer identifier.
			if pos > 0 && isPHPWordByte(l[pos-1]) {
				continue
			}
			// Right edge: skip PHP whitespace, then require the call's "(".
			j := pos + len(name)
			for j < len(l) && isPHPSpace(l[j]) {
				j++
			}
			if j < len(l) && l[j] == '(' {
				return true
			}
		}
	}
	return false
}

// remoteWrappers are URL/stream wrappers that, as the target of include/require,
// pull code off the network or an attacker-controlled stream.
var remoteWrappers = []string{
	"http://", "https://", "ftp://", "php://input", "data://", "phar://",
}

// remoteIncludeExec reports whether l (already lower-cased) contains an
// include/require whose target is a remote or stream wrapper. It requires the
// wrapper to appear inside the include/require STATEMENT: the keyword must be a
// whole word (so "wp-includes" and "required" do not match) and a wrapper must
// occur before the statement's terminating ';' or newline, within a short window.
// This keeps a genuine include('http://evil/x') firing while a license-header URL
// or a require_once ABSPATH.'wp-settings.php' on a clean file does not.
func remoteIncludeExec(l string) bool {
	const window = 96
	for _, kw := range []string{"include", "require"} {
		from := 0
		for {
			i := strings.Index(l[from:], kw)
			if i < 0 {
				break
			}
			pos := from + i
			from = pos + len(kw)
			// Word boundary before the keyword: reject "wp-includes", "myrequire".
			if pos > 0 && isPHPWordByte(l[pos-1]) {
				continue
			}
			end := pos + len(kw)
			if strings.HasPrefix(l[end:], "_once") { // include_once / require_once
				end += len("_once")
			}
			// Word boundary after: reject "includes", "required", "require_xyz".
			if end < len(l) && isPHPWordByte(l[end]) {
				continue
			}
			// The wrapper must appear within this statement (bounded by ; / newline
			// so it cannot bleed into an unrelated following line or comment).
			hi := end + window
			if hi > len(l) {
				hi = len(l)
			}
			seg := l[end:hi]
			if j := strings.IndexAny(seg, ";\n"); j >= 0 {
				seg = seg[:j]
			}
			if containsAny(seg, remoteWrappers) {
				return true
			}
		}
	}
	return false
}
