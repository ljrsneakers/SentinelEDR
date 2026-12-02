// Package siteguard is the multi-site isolation posture collector. On a BaoTa
// (宝塔) / nginx / apache host that shares one machine across many tenant web
// sites, the security boundary between sites is filesystem isolation: each site
// should live under its own document root, owned by its own system user, with no
// path that lets one tenant read or write another's tree. When that isolation is
// weak — two sites sharing a doc root, a doc root owned by root, a world-writable
// web root, a symlink from one site into another, one site's doc root nested
// inside another's — a single compromised site (a webshell in one tenant's
// uploads) can pivot to every other site on the box. This collector discovers the
// sites on the host and audits that isolation, emitting one `vuln` event per
// weakness.
//
// Design mirrors the other baseline collectors (vulnscan/eyoucms/honeypot):
//   - Strictly read-only. Every check stats or reads config; nothing is written,
//     executed, or modified. Vhost files are read under a size cap; a doc root is
//     walked only to a bounded depth to find cross-site symlinks.
//   - Portable + degrade-to-empty. Ownership-based checks resolve the doc root's
//     owning uid via a build-tagged syscall (Linux) and silently no-op elsewhere,
//     so a non-Linux build or a host with no web sites emits nothing rather than
//     mis-fires. Path/permission checks (shared/nested doc root, world-writable,
//     cross-site symlink) are portable and run everywhere.
//   - Deterministic + single-goroutine. Run drives the only loop, so the cross-scan
//     de-dup set needs no lock. Discovery and audit are pure functions of the
//     filesystem, and both sort their output, so a given host state always yields
//     the same events in the same order (replayable, unit-testable).
//
// File split (frozen-contract + parallel authoring): this owner file holds the
// public API, orchestration, event shaping and the shared helpers/types/consts.
// Three sibling files implement one frozen entry function each, using disjoint
// identifier prefixes so they never collide at package scope:
//   - vhostparse.go (vhp*)  -> parseNginxVhost / parseApacheVhost  (pure parsers)
//   - discover.go   (dis*)  -> discoverSites                        (fs + parsers)
//   - audit.go      (aud*)  -> auditIsolation                       (the checks)
package siteguard

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

const (
	// defaultScanInterval is the re-scan cadence; a site layout / ownership map is
	// slow-moving, so the baseline is coarse (15m), matching vulnscan.
	defaultScanInterval = 15 * time.Minute
	// defaultMaxSites caps how many sites a single scan tracks, bounding work on a
	// host packed with hundreds of vhosts.
	defaultMaxSites = 128
	// maxSupportedSites 与 Center storage.MaxSiteCensusRecords 手工同步。生产配置
	// 会在 config.Validate 失败关闭；构造器仍二次钳制直接调用，避免绕过配置层。
	maxSupportedSites = 128
	// sgMaxWalkDepth bounds the per-doc-root walk used to find cross-site symlinks
	// (depth relative to the doc root). Deep enough to catch a planted link, shallow
	// enough to stay cheap on a large site.
	sgMaxWalkDepth = 4
	// sgMaxWalkEntries caps how many entries the cross-site symlink walk visits per
	// site, a second guard against a pathologically large tree.
	sgMaxWalkEntries = 20000
	// sgMaxVhostBytes bounds a single vhost config read.
	sgMaxVhostBytes = 512 * 1024
	// maxEvidenceLen rune-caps evidence strings carried in events.
	maxEvidenceLen = 200

	// Severity-band fallback scores, used when a checker leaves Finding.Score zero.
	scoreLow      = 25
	scoreMedium   = 55
	scoreHigh     = 80
	scoreCritical = 94
)

// Finding categories (grouping dimension; part of the de-dup key and trace key).
const (
	catInventory  = "inventory"  // the one-shot "N sites discovered" summary
	catIsolation  = "isolation"  // shared/nested doc root, cross-site symlink
	catOwnership  = "ownership"  // doc root owned by root, no per-site user separation
	catPermission = "permission" // world-writable doc root
)

// Attack-type slugs stamped into Event.Data["attack_type"]. The genuine
// cross-tenant breach indicators map (center-side tacticLookup) to ATT&CK
// tactics so a site-isolation hit advances the kill chain; the pure posture
// findings use attackDefault, which is intentionally left unmapped (like
// vulnscan's "misconfig") so a slow-moving baseline weakness does not by itself
// push a chain stage forward.
const (
	attackCrossLink     = "cross_site_symlink"     // symlink from one site into another  => lateral_movement
	attackNestedRoot    = "nested_docroot"         // one doc root nested in another       => lateral_movement
	attackWorldWritable = "world_writable_docroot" // anyone can drop a file in the web root => privilege_escalation
	attackSharedRoot    = "shared_docroot"         // two sites, one doc root (unmapped)
	attackOwnerDrift    = "docroot_owner_drift"    // root-owned / no user separation (unmapped)
	attackDefault       = "site_isolation"         // generic fallback (unmapped)
)

// Default discovery locations (BaoTa / 宝塔 layout).
const (
	defaultNginxVhostDir  = "/www/server/panel/vhost/nginx"
	defaultApacheVhostDir = "/www/server/panel/vhost/apache"
	defaultWebRoot        = "/www/wwwroot"
)

// Config controls the siteguard collector.
type Config struct {
	// NginxVhostDirs are directories of per-site nginx .conf files; empty =>
	// {defaultNginxVhostDir}.
	NginxVhostDirs []string
	// ApacheVhostDirs are directories of per-site apache .conf files; empty =>
	// {defaultApacheVhostDir}.
	ApacheVhostDirs []string
	// Roots are web roots whose immediate subdirectories are treated as candidate
	// doc roots when no vhost declares them; empty => {defaultWebRoot}.
	Roots []string
	// ScanInterval is the re-scan cadence; <= 0 defaults to defaultScanInterval.
	ScanInterval time.Duration
	// MaxSites caps sites tracked per scan; <= 0 defaults to defaultMaxSites.
	MaxSites int
}

// Site is one discovered web site and the isolation dimensions that matter:
// which domain, where its files live, and which system user owns them. It is a
// pure snapshot (no open handles) and is JSON-serialisable so discovery output
// can be logged or asserted verbatim in tests.
type Site struct {
	Domain      string `json:"domain"`
	DocRoot     string `json:"doc_root"`
	SystemUser  string `json:"system_user"`            // owner of DocRoot; "" if ownership could not be resolved
	UID         uint32 `json:"uid"`                    // owning uid; meaningful only when SystemUser != ""
	PHPVersion  string `json:"php_version,omitempty"`  // best-effort, from the vhost fastcgi socket
	ListenPorts []int  `json:"listen_ports,omitempty"` // best-effort, from the vhost listen directives
	Source      string `json:"source"`                 // "nginx" | "apache" | "root"
}

// vhSite is the frozen output of the vhost parsers: the raw server-block facts
// (server_name / root / listen) discoverSites turns into a Site. Pure data, no
// filesystem awareness — the parsers never touch disk.
type vhSite struct {
	ServerNames []string // every name on the server_name line(s), in file order
	Root        string   // the server-level root directive, "" if none
	Listen      []int    // listen ports, in file order, de-duplicated
	PHPSocket   string   // fastcgi_pass socket/endpoint, "" if none (for php version inference)
}

// Finding is one isolation weakness produced by a checker, before it is shaped
// into an Event. Category groups it; Severity is checker-assigned; Score may be
// left 0 to accept the severity-band fallback; Target is the primary path/domain
// the finding is about (and the trace key + "file" entity).
type Finding struct {
	ID         string
	Category   string
	Title      string
	Detail     string
	Evidence   string
	Severity   model.Severity
	Score      int
	Target     string
	Domain     string         // owning site domain (telemetry)
	SystemUser string         // owning site system user (telemetry + "user" entity)
	Peer       string         // the other site involved in a cross-site finding; "" otherwise
	AttackType string         // "" => attackDefault
	Data       map[string]any // extra structured detail merged into Event.Data
}

// attackType returns the finding's attack-type slug, defaulting to the generic
// site_isolation tag so Event.Data always carries a value.
func (f Finding) attackType() string {
	if f.AttackType != "" {
		return f.AttackType
	}
	return attackDefault
}

// Collector runs discovery + the isolation checks on a ticker and emits vuln
// events for newly-found weaknesses. Single-goroutine (Run drives the only loop),
// so its de-dup state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // dedup key -> already alerted (pruned when the weakness clears)
}

// New builds a siteguard collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxSites <= 0 {
		cfg.MaxSites = defaultMaxSites
	} else if cfg.MaxSites > maxSupportedSites {
		cfg.MaxSites = maxSupportedSites
	}
	if len(cfg.NginxVhostDirs) == 0 {
		cfg.NginxVhostDirs = []string{defaultNginxVhostDir}
	}
	if len(cfg.ApacheVhostDirs) == 0 {
		cfg.ApacheVhostDirs = []string{defaultApacheVhostDir}
	}
	if len(cfg.Roots) == 0 {
		cfg.Roots = []string{defaultWebRoot}
	}
	return &Collector{cfg: cfg, log: log, seen: make(map[string]bool)}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "siteguard" }

// Run scans immediately (so a standing weakness surfaces at startup) then on
// every tick until ctx is cancelled.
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

// scan discovers sites, audits their isolation, and emits newly-found weaknesses.
func (c *Collector) scan(emit collector.Emit) {
	c.emitFindings(c.gather(), emit)
}

// gather runs discovery then the isolation audit. A host with no discoverable
// sites (non-web, non-Linux, or empty roots) yields nil, so scan emits nothing.
// When sites exist, a single Info inventory summary precedes the audit findings.
func (c *Collector) gather() []Finding {
	sites := discoverSites(c.cfg, c.log)
	if len(sites) == 0 {
		return nil
	}
	findings := make([]Finding, 0, len(sites)+1)
	findings = append(findings, c.inventoryFinding(sites))
	findings = append(findings, auditIsolation(sites, c.log)...)
	return findings
}

// inventoryFinding builds the one-shot Info summary of the discovered site set.
// Its de-dup key is stable across scans, so it alerts once (useful "here is the
// tenant map of this host" telemetry) without re-emitting every tick.
//
// Beyond the human-facing domain list, it carries the full structured census
// under Data["site_records"] — the center ingests this into its per-server site
// registry (M3.7b) and later stamps site_id onto any event/finding whose file
// lies under one of these document roots. Only isolation-relevant, non-secret
// fields travel: domain, doc_root, system_user, php_version, source.
func (c *Collector) inventoryFinding(sites []Site) Finding {
	domains := make([]string, 0, len(sites))
	records := make([]map[string]any, 0, len(sites))
	for _, s := range sites {
		d := s.Domain
		if d == "" {
			d = s.DocRoot
		}
		domains = append(domains, d)

		rec := map[string]any{
			"domain":   s.Domain,
			"doc_root": s.DocRoot,
			"source":   s.Source,
		}
		if s.SystemUser != "" {
			rec["system_user"] = s.SystemUser
		}
		if s.PHPVersion != "" {
			rec["php_version"] = s.PHPVersion
		}
		records = append(records, rec)
	}
	list := strings.Join(domains, ", ")
	return Finding{
		ID:       "site_inventory",
		Category: catInventory,
		Title:    fmt.Sprintf("Discovered %d web site(s)", len(sites)),
		Detail:   truncate(list, maxEvidenceLen),
		Severity: model.SevInfo,
		Data: map[string]any{
			"site_count":   len(sites),
			"sites":        domains,
			"site_records": records,
		},
	}
}

// emitFindings emits an event for each finding not already reported, then prunes
// dedup keys for weaknesses absent from this run so a later regression re-alerts.
// A key is committed only after the pipeline accepts its event, so a rejected
// site_inventory census (whose key never changes across scans) is re-sent next
// scan rather than withheld until restart. After the first rejection the pass
// stops emitting but still walks every finding, keeping pruning exact. It
// reports whether every new finding was accepted.
// Split from scan so the dedup/prune logic is unit-testable independently of the
// filesystem inputs.
func (c *Collector) emitFindings(findings []Finding, emit collector.Emit) bool {
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, f := range findings {
		key := dedupKey(f)
		alive[key] = true
		if !delivered || c.seen[key] {
			continue
		}
		if emit(c.event(f)) != nil {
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
	if !delivered {
		c.logDeliveryDeferred()
	}
	return delivered
}

// logDeliveryDeferred records, with a fixed message only, that this scan left
// findings unaccepted for the next scan to retry.
func (c *Collector) logDeliveryDeferred() {
	if c.log == nil {
		return
	}
	defer func() { _ = recover() }()
	c.log.Warn("siteguard event delivery deferred; will retry")
}

// dedupKey identifies "the same weakness on the same target" so a standing
// isolation problem alerts once across scans.
func dedupKey(f Finding) string {
	return f.Category + "|" + f.ID + "|" + f.Target
}

// event shapes a Finding into a model.Event. The offending doc root/path is the
// "file" entity and (with the owning user) ties this weakness to any attack-chain
// signal touching the same artifact or tenant.
func (c *Collector) event(f Finding) model.Event {
	score := f.Score
	if score == 0 {
		score = scoreForSeverity(f.Severity)
	}

	// The evidence path (see sgDisplayPath) replaces the raw target in every
	// field the Center indexes, lists or validates; the three must stay equal.
	shown := f
	shown.Target = sgDisplayPath(f.Target)
	data := map[string]any{
		"attack_type": f.attackType(),
		"category":    f.Category,
		"rule":        f.ID,
		"target":      shown.Target,
	}
	if f.Domain != "" {
		data["domain"] = f.Domain
	}
	if f.SystemUser != "" {
		data["system_user"] = f.SystemUser
	}
	if f.Peer != "" {
		data["peer"] = f.Peer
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
	if shown.Target != "" {
		entities["file"] = shown.Target
	}
	if f.SystemUser != "" {
		entities["user"] = f.SystemUser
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

// traceKey ties findings about the same artifact together; the target
// path/domain is stable and unique enough to serve directly.
func traceKey(f Finding) string {
	if f.Target != "" {
		return "site:" + f.Target
	}
	return "site:" + f.Category + ":" + f.ID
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

// --- shared helpers used by the checker files (frozen contract) --------------

// sgWithin reports whether target is base itself or a path nested inside base,
// after cleaning both. It guards against "../" escapes: a target that resolves
// outside base returns false. base and target should be absolute (or both
// relative to the same root) for the comparison to be meaningful.
func sgWithin(base, target string) bool {
	base = filepath.Clean(base)
	target = filepath.Clean(target)
	if base == target {
		return true
	}
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	// Any leading ".." means target climbs out of base.
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// sgUserName resolves a uid to its login name, caching lookups (uid->name is
// stable for the process lifetime). Unknown uids render as "#<uid>" so callers
// always get a non-empty, human-meaningful token.
var (
	sgUserCacheMu sync.Mutex
	sgUserCache   = map[uint32]string{}
)

func sgUserName(uid uint32) string {
	sgUserCacheMu.Lock()
	defer sgUserCacheMu.Unlock()
	if name, ok := sgUserCache[uid]; ok {
		return name
	}
	name := "#" + strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil && u.Username != "" {
		name = u.Username
	}
	sgUserCache[uid] = name
	return name
}

// sgStatOwner extracts the owning uid/gid from a FileInfo. It is build-tagged:
// on Linux it reads the underlying syscall.Stat_t; elsewhere it returns ok=false
// so ownership-based checks silently no-op (see owner_linux.go / owner_other.go).
// Declared here for documentation; the implementation lives in the tagged files.
var _ = func(info fs.FileInfo) (uint32, uint32, bool) { return sgStatOwner(info) }

// sgSortSites orders sites deterministically by doc root then domain, so
// discovery output and any audit that iterates it are replay-stable.
func sgSortSites(sites []Site) {
	sort.Slice(sites, func(i, j int) bool {
		if sites[i].DocRoot != sites[j].DocRoot {
			return sites[i].DocRoot < sites[j].DocRoot
		}
		return sites[i].Domain < sites[j].Domain
	})
}

// sgSortFindings orders findings deterministically by (Target, Category, ID) so
// the emitted event stream is stable regardless of check/map iteration order.
func sgSortFindings(findings []Finding) {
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
