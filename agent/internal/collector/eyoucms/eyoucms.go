// Package eyoucms is an EyouCMS-aware security baseline collector. EyouCMS (易优CMS)
// is a widely-deployed PHP content-management system built on the ThinkPHP 5
// framework and commonly hosted on BaoTa (宝塔) servers. On a periodic tick this
// collector discovers EyouCMS installations under the configured web roots and
// inspects the places an attacker plants an EyouCMS/ThinkPHP compromise — a PHP
// shell dropped into uploads/, injected code in the known-clean core/ framework,
// a hand-planted executable in the ThinkPHP data/runtime cache, a backdoored
// weapp/ plugin, injected code in an auto-loaded application hook, a leaked or
// injected application/database.php, an exposed SQL dump under data/ — emitting
// one event per newly found problem. Findings are de-duplicated so a standing
// implant alerts once, and a key is pruned once the problem clears so a re-plant
// re-alerts.
//
// Scope & non-goals. This collector adds *EyouCMS/ThinkPHP-structure awareness* on
// top of the generic FIM + webshell content scanning that already runs over the
// same web roots. Its edge is location and layout: PHP under uploads/ is always
// wrong; core/ ships stable, known-clean framework code so any obfuscated eval
// there is injection; data/runtime is auto-generated cache so a hand-planted
// executable PHP with a webshell marker there is a stealth backdoor; the
// auto-loaded application files (common.php, tags.php behavior hooks, function.php)
// run on every request, a classic persistence spot; application/database.php is the
// crown-jewels credentials file (the wp-config.php equivalent). Every check is a
// pure, bounded read of an on-disk file — no database access, no network, no
// external feed, no privileged syscall.
//
// True `ey_admin` hidden-admin inspection still needs the site DB and remains
// deliberately deferred. Exact core-framework verification is available from
// trusted local per-version SHA-256 manifests; it remains network-free and is
// additive to the structural obfuscation/injection checks.
//
// Portability & safety. Discovery and every checker treat a missing or unreadable
// path as "nothing to report" (skip, never error), so the collector degrades to an
// empty result on a non-EyouCMS or non-Linux host, and unit tests drive it against
// a fixture EyouCMS tree rooted at a temp dir. It never writes, never executes, and
// reads each file through a bounded reader — hunting for backdoors must not itself
// weaken or destabilise the host. Discovery is depth- and count-bounded so a
// hostile deep tree cannot stall the scan.
//
// Credential safety. application/database.php, its backups, and the SQL dumps under
// data/sqldata and data/backup all carry live DB credentials and admin password
// hashes. The config checker reads these files ONLY to detect structural markers
// (define/return-array key names, an injected code sink, a dump's readability) and
// NEVER emits a credential value, password, secret, or hash byte: evidence is
// synthesised from constant marker names, never from the bytes read. A redaction
// unit test asserts a known password string never appears in any finding field.
//
// Center integration. Events carry Type=="integrity", an event type the center
// storage layer already accepts (it is in the event_type_t enum and the ingest
// whitelist), so no schema change or migration is needed. Each finding sets
// Data["attack_type"] to a precise class: genuine attack steps reuse keys the
// center's chain correlator already maps to ATT&CK (webshell/backdoor →
// persistence, rogue_account → persistence), while pure configuration weaknesses
// use a descriptive key the correlator tolerates as an empty tactic (it does not
// advance the kill chain but still stores + reports). So this milestone is
// agent-side only; the center is unchanged.
//
// File split (mirrors the wordpress / persist collectors so the checks and the
// orchestration stay independently testable):
//   - eyoucms.go     this file: public types, the Run loop, dedup, event shaping,
//     site discovery, and the shared file/PHP helpers every checker uses.
//   - core.go        checkCore(site) []Finding — core/ framework injection, a
//     planted PHP loader in the install root, and a leftover install/ directory (prefix core*).
//   - content.go     checkContent(site) []Finding — executable PHP dropped under
//     uploads/ and the public static dirs, double-extension and .htaccess tricks (prefix upl*).
//   - extensions.go  checkExtensions(site) []Finding — weapp/plugin backdoors,
//     data/runtime cache poisoning, auto-loaded application-hook injection, template PHP (prefix ext*).
//   - config.go      checkConfig(site) []Finding — application/database.php backup
//     exposure and injection, SQL-dump exposure, app_debug leakage (prefix cfg*).
package eyoucms

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	// defaultScanInterval is coarse: an EyouCMS install layout is slow-moving and
	// the scan walks several directories, so a 10-minute cadence is a fine safety
	// net beside FIM's near-real-time watching of the same web roots.
	defaultScanInterval = 10 * time.Minute
	// defaultMaxSites caps how many EyouCMS installs a single scan will inspect,
	// bounding cost on a host packed with vhosts.
	defaultMaxSites = 64
	// maxWalkDepth bounds how deep discovery descends below a web root looking for
	// an install (BaoTa puts a site at /www/wwwroot/<domain>[/subdir]).
	maxWalkDepth = 4
	// maxDiscoveryVisits caps directories visited during discovery so a hostile or
	// pathological tree cannot stall the scan.
	maxDiscoveryVisits = 100_000
	// maxFilesPerScan bounds how many files a single checker walk will visit under
	// one directory, passed to walkFiles by the checkers. Set well above a typical
	// EyouCMS subtree (a busy uploads/ can legitimately hold thousands of images) so
	// a full scan is the norm, while still capping cost on a hostile deep tree;
	// visiting a name is cheap (reads are gated behind isPHPFile/extension checks),
	// and any walk that still hits the cap emits a low-severity coverage finding
	// (coverageFinding) so the truncation is never silent.
	maxFilesPerScan = 20000
	// maxEvidenceLen caps a finding's evidence snippet (runes).
	maxEvidenceLen = 200
	// eyMaxFileRead bounds bytes read from any single PHP/config file. EyouCMS
	// source files are small; this caps a hostile or truncated file.
	eyMaxFileRead = 512 << 10
	// defaultAttackType labels a finding whose checker left AttackType empty. It is
	// intentionally not a center tacticLookup key, so it is tolerated as an empty
	// tactic (stored + reported, does not advance the kill chain).
	defaultAttackType = "eyoucms_anomaly"
)

// defaultRoots are the web roots discovery scans when Config.Roots is empty. It
// matches the FIM default so the two collectors cover the same tree by default.
var defaultRoots = []string{"/www/wwwroot"}

// Finding is one EyouCMS problem produced by a checker. A checker knows its own
// severity — a PHP shell in uploads/ is inherently critical, an exposed database
// backup high, app_debug merely medium — so Severity is carried through verbatim;
// Score may be left 0 to accept the severity-band default.
type Finding struct {
	ID         string            // stable rule id, e.g. "ey_uploads_php"
	Category   string            // grouping: "core" | "content" | "extension" | "config"
	Title      string            // human-readable one-line title
	Severity   model.Severity    // checker-assigned severity (info..critical)
	Score      int               // 0-100 local pre-score; 0 => derived from Severity
	AttackType string            // ATT&CK class; "" => defaultAttackType. Reuse a center-mapped key for real attack steps.
	Target     string            // UNIQUE artifact id for this finding: dedup key + trace key (usually the file path).
	Detail     string            // one-line human description / remediation
	Evidence   string            // short snippet of the offending line/content (NEVER a credential value)
	Entities   map[string]string // typed identifiers (e.g. {"file":"/www/wwwroot/x/uploads/a.php"})
	Data       map[string]any    // extra structured detail merged into Event.Data (reserved keys not overridable)
}

// Config controls the EyouCMS collector.
type Config struct {
	// ScanInterval is the re-scan cadence; <= 0 defaults to 10m.
	ScanInterval time.Duration
	// Roots are the web roots discovery scans for EyouCMS installs; empty
	// defaults to {"/www/wwwroot"}. Tests point this at a fixture tree.
	Roots []string
	// MaxSites caps how many discovered installs a scan inspects; <= 0 defaults to 64.
	MaxSites int
	// ChecksumManifestDir holds local version manifests. Empty disables exact
	// checksum verification while retaining the structural checks.
	ChecksumManifestDir string
}

// Site is one discovered EyouCMS installation. Root is the absolute install
// directory (the one holding application/, core/ and index.php). The path methods
// derive the standard sub-directories of the default EyouCMS layout, where the web
// root is the project root itself (index.php + the admin entry sit at the top,
// unlike a hardened ThinkPHP deployment that points the docroot at public/).
type Site struct {
	Root    string // absolute path to the EyouCMS install root
	Version string // EyouCMS version from data/conf/version.txt, "" if unknown
}

func (s Site) application() string  { return filepath.Join(s.Root, "application") }
func (s Site) core() string         { return filepath.Join(s.Root, "core") }
func (s Site) runtime() string      { return filepath.Join(s.Root, "data", "runtime") }
func (s Site) sqldata() string      { return filepath.Join(s.Root, "data", "sqldata") }
func (s Site) backupDir() string    { return filepath.Join(s.Root, "data", "backup") }
func (s Site) weappData() string    { return filepath.Join(s.Root, "data", "weapp") }
func (s Site) uploads() string      { return filepath.Join(s.Root, "uploads") }
func (s Site) publicDir() string    { return filepath.Join(s.Root, "public") }
func (s Site) template() string     { return filepath.Join(s.Root, "template") }
func (s Site) installDir() string   { return filepath.Join(s.Root, "install") }
func (s Site) weapp() string        { return filepath.Join(s.Root, "weapp") }
func (s Site) plugins() string      { return filepath.Join(s.Root, "application", "plugins") }
func (s Site) extend() string       { return filepath.Join(s.Root, "extend") }
func (s Site) databasePath() string { return filepath.Join(s.Root, "application", "database.php") }
func (s Site) configPath() string   { return filepath.Join(s.Root, "application", "config.php") }

// Collector discovers EyouCMS installs and runs the checkers on a ticker, emitting
// integrity events for newly-found problems. It is single-goroutine (Run drives the
// only loop), so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the problem clears)
	core *corecheck.Verifier
	// inventoryDigests suppress unchanged core/weapp snapshots independently
	// from security-finding deduplication.
	inventoryDigests map[string]string
	// missingChecksums prevents a warning storm while preserving operator
	// visibility that a discovered version lacks exact-verification coverage.
	// Keys are checksumVersionLabel values (at most 64 bytes, never raw rejected
	// site text) and are pruned to this round's site versions after every scan,
	// so the table holds at most one entry per discovered site.
	missingChecksums map[string]bool
}

// New builds an EyouCMS collector, applying defaults.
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
func (c *Collector) Name() string { return "eyoucms" }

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
	if !c.emitInventory(sites, discoveryComplete, emit) || !c.emitWeappInventory(sites, discoveryComplete, emit) {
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
	c.log.Warn("eyoucms event delivery deferred; will retry")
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
			Name: "eyoucms", Version: strings.TrimSpace(site.Version), Kind: "core",
			InstanceKey: site.Root, SiteRoot: site.Root,
		}
		if !cmsinventory.ValidComponent(component) {
			complete = false
			continue
		}
		components = append(components, component)
	}
	return c.emitVersionSnapshot(cmsinventory.Snapshot{
		Ecosystem:  cmsinventory.EyouCMSCoreEcosystem,
		Components: components,
		Complete:   complete,
	}, emit)
}

func (c *Collector) emitWeappInventory(sites []Site, discoveryComplete bool, emit collector.Emit) bool {
	components, complete := inventoryEyouCMSWeapps(sites, discoveryComplete)
	return c.emitVersionSnapshot(cmsinventory.Snapshot{
		Ecosystem: cmsinventory.EyouCMSWeappEcosystem, Components: components, Complete: complete,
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
		c.log.Warn("eyoucms version inventory encoding failed")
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
// eyou_version is stamped only when the site version is a well-formed version
// token (validChecksumVersion); otherwise the key is omitted. The version is the
// first line of data/conf/version.txt, which lives in the site tree and is
// writable by whoever compromises the site; readEyouVersion's 32-rune cap still
// leaves arbitrary bytes plus an ellipsis — site text that must not ride on
// every finding. The center reads eyou_version as an optional key that, when
// present, must be 1..64 bytes of [A-Za-z0-9._+-] other than "." or ".." (the
// same token rule); an absent key is its "version unknown" form, whereas the
// "<invalid>" log label, the truncated fragment or an empty string would fail
// that check and fail the finding's evidence read closed. Valid versions are
// stamped verbatim, so a core checksum finding — produced only for a version
// corecheck accepted — still carries an eyou_version equal to its
// checksum_version.
func stampSite(f *Finding, site Site) {
	if f.Data == nil {
		f.Data = map[string]any{}
	}
	if _, ok := f.Data["site"]; !ok {
		// Same evidence form as the target, so the Center can still prove the
		// emitted artifact lies under the emitted site root.
		f.Data["site"] = eyDisplayPath(site.Root)
	}
	if _, ok := f.Data["eyou_version"]; !ok && validChecksumVersion(site.Version) {
		f.Data["eyou_version"] = site.Version
	}
}

// dedupKey identifies "the same problem on the same target" so a standing implant
// alerts once across scans. Target usually embeds the install path, so the key is
// naturally distinct across sites.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The offending artifact is the TraceKey
// and the "file" entity, so repeat findings on one target group and (on the center)
// tie to any attack-chain signal touching the same file — including the FIM/webshell
// event for the very same path.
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
	target := eyDisplayPath(f.Target)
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
			entities[k] = eyDisplayPath(v)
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

// traceKey ties findings on the same artifact together. Target is stable and unique
// enough to serve directly; the "file" entity carries the raw path so a
// cross-collector signal (FIM, webshell) on the same file still correlates.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "eyoucms:" + eyDisplayPath(f.Target)
	}
	return "eyoucms:" + f.Category + ":" + f.ID
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ---- site discovery -------------------------------------------------------

// discoverSites walks each web root (bounded in depth and total visits) for EyouCMS
// installs, returning at most max of them in deterministic (lexical) order. A
// matched root is not descended into, so a nested copy under it is not
// double-counted.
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
			if isEyouCMSRoot(path) {
				sites = append(sites, Site{Root: path, Version: readEyouVersion(path)})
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

// isEyouCMSRoot reports whether dir looks like an EyouCMS install root. EyouCMS
// renames the ThinkPHP framework directory to core/ and ships an application/ tree;
// that pair alone would also match a bare ThinkPHP app, so we additionally require
// at least one EyouCMS-distinctive marker: the version file under data/conf, a
// root-level weapp/ plugin directory, a template/pc theme directory, or the
// application/database.php credentials file created at install time.
func isEyouCMSRoot(dir string) bool {
	if !isDir(filepath.Join(dir, "core")) || !isDir(filepath.Join(dir, "application")) {
		return false
	}
	return isRegularFile(filepath.Join(dir, "data", "conf", "version.txt")) ||
		isDir(filepath.Join(dir, "weapp")) ||
		isDir(filepath.Join(dir, "template", "pc")) ||
		isRegularFile(filepath.Join(dir, "application", "database.php"))
}

// readEyouVersion best-effort reads the EyouCMS version string from
// data/conf/version.txt (its first non-empty line, whitespace-trimmed and capped).
// A missing/unreadable file yields "".
func readEyouVersion(dir string) string {
	b, ok := readFileLimited(filepath.Join(dir, "data", "conf", "version.txt"), 64<<10)
	if !ok {
		return ""
	}
	for _, raw := range strings.Split(string(b), "\n") {
		if line := strings.TrimSpace(raw); line != "" {
			return truncate(line, 32)
		}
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

// errEyNotRegular is returned by eyOpenRegularFile when a path resolved to a
// non-regular file (a FIFO, device, socket, or directory). It is a PERMANENT
// condition — isTransientReadErr treats an unknown error as non-transient — so
// readFileLimited skips the path immediately without retrying. It exists so the
// bounded reader can reject a hostile named pipe planted in a scanned tree
// (uploads/, data/runtime, weapp/, template/ are all web-writable in the very
// scenario this collector defends) without following the historical blocking open
// into a denial-of-service.
var errEyNotRegular = errors.New("eyoucms: not a regular file")

// readFileOnce performs a single bounded open+read, returning the raw error so the
// caller can classify it (transient vs permanent) for retry. The open goes through
// eyOpenRegularFile, which never blocks on a named pipe and refuses a non-regular
// or final-symlink target — a scanned EyouCMS upload/cache/plugin directory is
// attacker-writable in exactly the scenario this collector defends (a file-upload
// or plugin bug), and a bare blocking os.Open on a planted `mkfifo x.php` would
// hang the single-goroutine scan forever, blacking out all further EyouCMS
// detection.
func readFileOnce(path string, max int64) ([]byte, error) {
	f, err := eyOpenRegularFile(path)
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

// isPHPFile reports whether name resolves to an executable-PHP extension
// (case-insensitive). Trailing dots and spaces are stripped before the extension
// is taken: a file named "shell.php." keeps its real ".php" handler on Apache
// (mod_mime ignores the empty trailing extension) and on filesystems that
// silently discard a trailing dot/space, so it must be treated as PHP even though
// filepath.Ext("shell.php.") is only ".". This closes the trailing-dot upload
// bypass web shells use to dodge an extension filter.
func isPHPFile(name string) bool {
	trimmed := strings.TrimRight(name, ". ")
	return phpExts[strings.ToLower(filepath.Ext(trimmed))]
}

// walkFiles visits regular files under dir, in WalkDir's lexical order, calling
// fn(path) for up to maxFiles of them. A missing or unreadable dir is skipped (no
// error, no panic), and an unreadable subtree is skipped rather than aborting the
// walk — so a checker degrades to "nothing found" on a partial tree. Bounded by
// maxFiles to keep a hostile deep tree from stalling the scan.
//
// It returns truncated=true when the per-directory file cap was reached before the
// tree was exhausted, i.e. at least one further file (in lexical order) went
// UNvisited. A silent cap is exploitable — an attacker can flood a web-writable
// directory with benign files whose names sort ahead of a planted payload, pushing
// the payload past the limit so it is never inspected — so the caller turns this
// signal into a visible coverage finding rather than scanning blind.
func walkFiles(dir string, maxFiles int, fn func(path string)) (truncated bool) {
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
			truncated = true
			return filepath.SkipAll
		}
		count++
		fn(path)
		return nil
	})
	return truncated
}

// coverageFinding records a scan blind spot: walkFiles reached its per-directory
// file cap (maxFilesPerScan) before finishing dir, so files beyond it — in
// WalkDir's lexical order — were never inspected. Severity is LOW, not high: FIM
// watches the same web roots in near-real-time, so a payload hidden behind a flood
// of benign files is still subject to independent real-time detection — this is a
// defense-in-depth coverage notice, not a missed-detection alarm. The Target embeds
// the directory so the finding dedups per-directory (a standing oversized dir
// alerts once), and Evidence carries only the non-leaking label and the cap, never
// the absolute install prefix. category matches the emitting checker.
func coverageFinding(category, dir, label string) Finding {
	return Finding{
		ID:       "ey_scan_coverage_truncated",
		Category: category,
		Title:    "EyouCMS scan coverage truncated",
		Severity: model.SevLow,
		Target:   "ey_coverage:" + dir,
		Detail:   "This directory holds more files than a single scan inspects; files past the cap were not scanned. A flood of benign files can hide a payload beyond the limit — reduce the directory's file count and rely on real-time FIM for it.",
		Evidence: "scan truncated at " + strconv.Itoa(maxFilesPerScan) + " files under " + label,
		Entities: map[string]string{"dir": dir},
	}
}

// decoderFns are PHP decode/inflate calls that, wrapped around eval/assert, mark an
// obfuscated payload. Legit EyouCMS/ThinkPHP source does not ship eval(decoder(...)).
var decoderFns = []string{
	"base64_decode", "gzinflate", "gzuncompress", "gzdecode",
	"str_rot13", "convert_uudecode", "hex2bin", "pack(",
}

// codeSinks are PHP calls that execute a string as code or a shell command.
var codeSinks = []string{
	"eval(", "assert(", "system(", "passthru(", "shell_exec(",
	"popen(", "proc_open(", "pcntl_exec(",
}

// superGlobals are the request-controlled inputs that, feeding a code/command sink,
// indicate a live webshell.
var superGlobals = []string{
	"$_get", "$_post", "$_request", "$_cookie", "$_server", "$_files",
	"php://input", "$http_raw_post_data", "getallheaders(",
}

// pregEvalModifierMarkers enumerates the preg_replace /e (eval) modifier written
// against each PHP regex delimiter an attacker realistically uses. The pattern's
// closing delimiter is immediately followed by the modifier letters, so a '/'-only
// test was evaded with e.g. preg_replace('#.*#e', $_POST['x'], $s); we therefore
// test the same high-signal modifier suffixes against every delimiter in the safe
// set. The '/' delimiter reproduces the six forms the check historically hardcoded,
// so no prior detection is lost. Delimiters with a common benign collision ('%' →
// sprintf "%e", '|' → alternation, '@' → e-mail "@e") are deliberately excluded to
// keep false positives at the pre-fix level.
var pregEvalModifierMarkers = buildPregEvalModifierMarkers()

// buildPregEvalModifierMarkers is the one-time cross product of the safe delimiter
// set with the /e modifier suffixes.
func buildPregEvalModifierMarkers() []string {
	delims := []byte{'/', '#', '~', '!'}
	suffixes := []string{"e'", "e\"", "ei'", "ie'", "e ", "em'"}
	markers := make([]string, 0, len(delims)*len(suffixes))
	for _, d := range delims {
		for _, s := range suffixes {
			markers = append(markers, string(d)+s)
		}
	}
	return markers
}

// suspiciousPHPHead reports whether PHP content carries a high-signal injection /
// webshell marker, returning (true, shortReason) on the first match. It is
// deliberately conservative — it targets the obfuscated-preamble and
// request-into-sink shapes an EyouCMS/ThinkPHP infection almost always takes, which
// legit framework/theme/plugin PHP essentially never contains — so it complements,
// rather than duplicates, the generic webshell scanner FIM already runs. The check
// is purely lexical over a lower-cased copy of the (already bounded) content.
func suspiciousPHPHead(content string) (bool, string) {
	l := strings.ToLower(content)

	// 1) eval/assert wrapped around a decoder: the canonical packed payload.
	if containsCallAny(l, codeSinks) && containsAny(l, decoderFns) {
		return true, "obfuscated eval(decoder(...)) payload"
	}
	// 2) preg_replace with the /e (eval) modifier — a classic RCE backdoor. The
	// modifier can trail ANY PHP regex delimiter, not just '/', so the marker set
	// carries the high-signal /e forms against every delimiter in the safe set.
	if strings.Contains(l, "preg_replace") && containsAny(l, pregEvalModifierMarkers) {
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
	//    only when the wrapper is the actual include/require TARGET. EyouCMS is
	//    built on ThinkPHP 5, whose files carry license-header URLs
	//    (http://thinkphp.cn, http://www.apache.org/licenses/) and pervasively use
	//    require/include; a bare-substring match on "include"/"require" + any URL
	//    flagged clean core/ files as CRITICAL backdoors — alert fatigue and, if
	//    auto-response is wired, quarantine of legitimate framework files.
	if remoteIncludeExec(l) {
		return true, "remote/stream include"
	}
	return false, ""
}

// containsAny reports whether l (already lower-cased by the caller) contains any of
// subs.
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
// (so "system(" is not found inside "filesystem(" and "eval(" is not found inside
// "retrieval("), and — because PHP accepts whitespace between a function/construct
// name and its "(" — the "(" may be separated from the name by spaces, tabs or
// newlines. A single space defeated the old fixed "eval(" substring test
// (`@eval ($_POST[x])` slipped through), a well-worn scanner-evasion trick, so the
// gap between the name and its paren is skipped here rather than required to be
// empty.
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
// whole word (so "wp-includes"-style tokens and "required" do not match) and a
// wrapper must occur before the statement's terminating ';' or newline, within a
// short window. This keeps a genuine include('http://evil/x') firing while a
// license-header URL or a require __DIR__.'/helper.php' on a clean file does not.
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
			// Word boundary before the keyword: reject a keyword embedded in a
			// longer identifier (e.g. "myrequire", "...-include").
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
