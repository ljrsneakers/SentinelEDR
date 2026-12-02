package siteguard

// audit.go implements the frozen entry function auditIsolation: given the set of
// discovered sites, it runs the six portable/ownership isolation checks and
// returns a deterministic, sorted slice of Findings. It is strictly read-only —
// every check stats, reads a link, or walks a bounded tree; nothing is written or
// executed. All package-level identifiers added here are prefixed "aud" so this
// file never collides at package scope with its siblings; auditIsolation is the
// sole exception (the frozen contract with the owner file).

import (
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// auditIsolation runs every isolation check over the discovered sites and returns
// the findings in a stable order. It is a pure function of the site set and the
// filesystem state under each doc root, so a given host state always yields the
// same findings in the same order (replayable, unit-testable). It degrades to
// empty: an empty or one-element site set where no check can fire returns nil.
// The log parameter is part of the frozen signature; the checks are silent
// (best-effort, degrade-to-empty), so it is currently unused.
func auditIsolation(sites []Site, log *slog.Logger) []Finding {
	var findings []Finding
	findings = append(findings, audSharedDocRoots(sites)...)
	findings = append(findings, audNested(sites)...)
	findings = append(findings, audWorldWritable(sites)...)
	findings = append(findings, audOwner(sites)...)
	findings = append(findings, audCrossSiteLinks(sites)...)
	if len(findings) == 0 {
		return nil
	}
	// Stable output regardless of check order / map iteration order.
	sgSortFindings(findings)
	return findings
}

// audSharedDocRoots flags a document root served by two or more DISTINCT domains.
// Two tenants sharing one tree have no filesystem boundary at all: either can
// read or overwrite the other's files. Sites that merely repeat the same domain
// on one root (aliases) are not a cross-tenant share and are ignored.
func audSharedDocRoots(sites []Site) []Finding {
	// docroot -> set of distinct domains on it.
	byRoot := map[string]map[string]bool{}
	for _, s := range sites {
		if s.DocRoot == "" {
			continue // an empty/unknown doc root is not a meaningful shared target
		}
		set := byRoot[s.DocRoot]
		if set == nil {
			set = map[string]bool{}
			byRoot[s.DocRoot] = set
		}
		set[s.Domain] = true
	}

	// Iterate doc roots in sorted order for deterministic output.
	roots := make([]string, 0, len(byRoot))
	for r := range byRoot {
		roots = append(roots, r)
	}
	sort.Strings(roots)

	var findings []Finding
	for _, root := range roots {
		domains := make([]string, 0, len(byRoot[root]))
		for d := range byRoot[root] {
			domains = append(domains, d)
		}
		if len(domains) < 2 {
			continue // one distinct domain: not shared across tenants
		}
		sort.Strings(domains)
		findings = append(findings, Finding{
			ID:         "shared_docroot",
			Category:   catIsolation,
			Title:      "Document root shared by multiple sites",
			Detail:     fmt.Sprintf("%d distinct domains resolve to the same document root", len(domains)),
			Evidence:   truncate("shared by: "+strings.Join(domains, ", "), maxEvidenceLen),
			Severity:   model.SevHigh,
			AttackType: attackSharedRoot,
			Target:     root,
			Domain:     "", // multiple owners; no single owning domain
			Peer:       domains[1],
			Data: map[string]any{
				"sites": domains,
			},
		})
	}
	return findings
}

// audNested flags a document root that lies inside another site's tree: site a
// can then serve or read every file of the nested site b. It considers every
// ordered pair and de-duplicates by (child, ancestor) so a root nested under
// several ancestors yields one finding per pair but never repeats a pair.
func audNested(sites []Site) []Finding {
	seen := map[string]bool{} // key: Target + \x00 + Peer
	var findings []Finding
	for _, a := range sites {
		for _, b := range sites {
			if a.DocRoot == "" || b.DocRoot == "" {
				continue
			}
			if a.DocRoot == b.DocRoot {
				continue // same root string: a shared root, not a nested one
			}
			// Differently-spelled but identical cleaned roots are also "shared",
			// not "nested"; skip so we do not report a root nested in itself.
			if filepath.Clean(a.DocRoot) == filepath.Clean(b.DocRoot) {
				continue
			}
			// A docroot nested inside another root of the SAME domain is one
			// tenant's own layout (e.g. a run-directory /public beneath the site
			// home), never a cross-tenant exposure. Only distinct domains can
			// violate isolation here, so skip same-domain pairs. Empty domains are
			// treated as potentially-distinct and are deliberately NOT skipped.
			if a.Domain != "" && a.Domain == b.Domain {
				continue
			}
			if !sgWithin(a.DocRoot, b.DocRoot) {
				continue // b's root is not inside a's tree
			}
			peer := a.Domain
			if peer == "" {
				peer = a.DocRoot
			}
			key := b.DocRoot + "\x00" + peer
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, Finding{
				ID:         "nested_docroot",
				Category:   catIsolation,
				Title:      "Nested document root",
				Detail:     "one site's document root lies inside another site's tree",
				Evidence:   truncate(b.DocRoot+" is inside "+a.DocRoot, maxEvidenceLen),
				Severity:   model.SevHigh,
				AttackType: attackNestedRoot,
				Target:     b.DocRoot,
				Domain:     b.Domain,
				Peer:       peer,
			})
		}
	}
	return findings
}

// audWorldWritable flags a web root that anyone can write to (other-write bit set)
// without the sticky bit that would restrict rename/delete to owners. Such a root
// lets any local account drop or replace files — e.g. plant a webshell. Missing
// or non-directory roots are skipped.
func audWorldWritable(sites []Site) []Finding {
	var findings []Finding
	for _, s := range sites {
		info, err := os.Stat(s.DocRoot)
		if err != nil || !info.IsDir() {
			continue
		}
		perm := info.Mode().Perm()
		if perm&0o002 == 0 {
			continue // not world-writable
		}
		if info.Mode()&os.ModeSticky != 0 {
			continue // sticky bit restricts rename/delete to the owner: mitigated
		}
		mode := fmt.Sprintf("%04o", perm)
		findings = append(findings, Finding{
			ID:         "world_writable_docroot",
			Category:   catPermission,
			Title:      "World-writable document root",
			Detail:     "any local account can create or replace files in the web root",
			Evidence:   fmt.Sprintf("mode %04o", perm),
			Severity:   model.SevHigh,
			AttackType: attackWorldWritable,
			Target:     s.DocRoot,
			Domain:     s.Domain,
			SystemUser: s.SystemUser,
			Data: map[string]any{
				"mode": mode,
			},
		})
	}
	return findings
}

// audOwner covers the two ownership-drift findings:
//
//  1. A doc root owned by root (SystemUser == "root"): a webshell there runs as
//     root and its files are not attributable to any tenant.
//  2. No per-site user separation: two or more non-root sites all running as the
//     SAME system user, so compromising one tenant reaches the others.
//
// Sites with an unresolved owner (SystemUser == "") are skipped throughout, which
// keeps non-Linux builds (where ownership cannot be resolved) quiet.
func audOwner(sites []Site) []Finding {
	var findings []Finding

	// Part 1: root-owned document roots.
	for _, s := range sites {
		if s.SystemUser != "root" {
			continue
		}
		findings = append(findings, Finding{
			ID:         "docroot_owner_root",
			Category:   catOwnership,
			Title:      "Document root owned by root",
			Detail:     "document root owned by root; a webshell here runs as root and files are not attributable to a tenant",
			Severity:   model.SevMedium,
			AttackType: attackOwnerDrift,
			Target:     s.DocRoot,
			Domain:     s.Domain,
			SystemUser: "root",
		})
	}

	// Part 2: per-site user separation among the resolved, non-root sites. Group
	// sites by their owning system user and flag EVERY user that owns 2+ distinct
	// tenants — those tenants share one uid with no filesystem boundary, so a
	// webshell in one reaches the others. Firing per over-shared user (rather than
	// only when the WHOLE host collapses onto a single user) catches the common
	// BaoTa layout where an admin isolates one site but leaves a large cluster on
	// the default "www": the old `len(users) == 1` gate saw two distinct users and
	// went fully silent, missing the still-shared cluster.
	//
	// Tenants are keyed by domain, falling back to the doc root when the domain is
	// unresolved. This makes one tenant that legitimately appears as two same-domain
	// doc roots — an http/https or nginx+apache split — count once, so it cannot
	// self-trigger, mirroring audNested's same-domain skip. Distinct doc roots under
	// an empty domain stay distinct (they are most likely separate tenants).
	byUser := map[string]map[string]bool{} // user -> set of distinct tenant labels
	for _, s := range sites {
		if s.SystemUser == "" || s.SystemUser == "root" {
			continue
		}
		label := s.Domain
		if label == "" {
			label = s.DocRoot
		}
		if byUser[s.SystemUser] == nil {
			byUser[s.SystemUser] = map[string]bool{}
		}
		byUser[s.SystemUser][label] = true
	}

	// Collect the over-shared users in deterministic order.
	var sharedUsers []string
	for u, tenants := range byUser {
		if len(tenants) >= 2 {
			sharedUsers = append(sharedUsers, u)
		}
	}
	sort.Strings(sharedUsers)

	if len(sharedUsers) > 0 {
		var (
			detailParts []string
			eviParts    []string
			worstUser   string
			worstCount  int
		)
		for _, u := range sharedUsers {
			labels := make([]string, 0, len(byUser[u]))
			for l := range byUser[u] {
				labels = append(labels, l)
			}
			sort.Strings(labels)
			n := len(labels)
			if n > worstCount {
				worstCount, worstUser = n, u
			}
			detailParts = append(detailParts, fmt.Sprintf("%q (%d sites)", u, n))
			eviParts = append(eviParts, fmt.Sprintf("%s: %s", u, strings.Join(labels, ", ")))
		}
		findings = append(findings, Finding{
			ID:       "no_user_separation",
			Category: catOwnership,
			Title:    "No per-site user separation",
			Detail: "system users owning multiple sites with no per-site separation: " +
				strings.Join(detailParts, ", ") +
				"; a compromise of one tenant can read/write the others sharing its user",
			Evidence:   truncate("shared users -> sites: "+strings.Join(eviParts, "; "), maxEvidenceLen),
			Severity:   model.SevMedium,
			AttackType: attackOwnerDrift,
			Target:     "", // host-level finding; owner's traceKey/entity logic handles empty target
			SystemUser: worstUser,
			// Data keeps exactly the original single-user shape: the worst offender
			// as shared_user/site_count. The center site-isolation evidence view
			// accepts this event only with its fixed nine detail keys, so the extra
			// per-user breakdown keys made every no_user_separation evidence read
			// fail. Detail still names every over-shared user with its site count,
			// and Evidence lists their sites (rune-capped).
			Data: map[string]any{
				"shared_user": worstUser,
				"site_count":  worstCount,
			},
		})
	}
	return findings
}

// audCrossSiteLinks walks each site's doc root looking for a symlink that escapes
// into a PEER site's tree — a direct lateral-movement path between tenants. The
// walk is bounded twice: it stops descending beyond sgMaxWalkDepth levels below
// the doc root and stops entirely after sgMaxWalkEntries visited entries. WalkDir
// does not follow symlinks, so links are inspected, never traversed.
func audCrossSiteLinks(sites []Site) []Finding {
	sep := string(filepath.Separator)
	var findings []Finding
	for _, site := range sites {
		if site.DocRoot == "" {
			continue
		}
		info, err := os.Stat(site.DocRoot)
		if err != nil || !info.IsDir() {
			continue // only walk an existing directory
		}
		root := site.DocRoot
		entries := 0
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil // ignore unreadable entries and keep going
			}
			entries++
			if entries > sgMaxWalkEntries {
				return filepath.SkipAll // second guard: bound total work per site
			}
			// Depth bound: do not descend beyond sgMaxWalkDepth levels below root.
			if d.IsDir() {
				if rel, rerr := filepath.Rel(root, path); rerr == nil && rel != "." {
					if strings.Count(rel, sep)+1 > sgMaxWalkDepth {
						return filepath.SkipDir
					}
				}
			}
			if d.Type()&fs.ModeSymlink == 0 {
				return nil
			}
			target, rlErr := os.Readlink(path)
			if rlErr != nil {
				return nil
			}
			// Resolve to an absolute, cleaned path for the containment tests.
			resolved := target
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(path), resolved)
			}
			resolved = filepath.Clean(resolved)

			// A link that stays within our own tree is fine; only a hop into a
			// peer is a cross-site leak.
			if sgWithin(site.DocRoot, resolved) {
				return nil
			}
			for _, p := range sites {
				if p.DocRoot == "" || p.DocRoot == site.DocRoot {
					continue // not a distinct peer
				}
				// A second doc root of the SAME domain is the same tenant (an
				// nginx run directory such as .../public beside an apache vhost on
				// the project root): a link between them, e.g. Laravel's
				// public/storage -> ../storage/app/public, crosses no tenant
				// boundary. This mirrors audNested's and audOwner's same-domain
				// rule; reporting it also produced a finding whose site and peer
				// are identical, which the center evidence view rejects. Keep
				// scanning so a distinct-domain peer containing the target still
				// wins.
				if p.Domain != "" && p.Domain == site.Domain {
					continue
				}
				if !sgWithin(p.DocRoot, resolved) {
					continue
				}
				peer := p.Domain
				if peer == "" {
					peer = p.DocRoot
				}
				findings = append(findings, Finding{
					ID:         "cross_site_symlink",
					Category:   catIsolation,
					Title:      "Cross-site symlink",
					Detail:     "a symlink in this site's tree points into another site's document root",
					Evidence:   truncate(path+" -> "+resolved, maxEvidenceLen),
					Severity:   model.SevHigh,
					AttackType: attackCrossLink,
					Target:     path,
					Domain:     site.Domain,
					Peer:       peer,
					Data: map[string]any{
						"target": resolved,
					},
				})
				break // one finding per offending symlink; first matching peer wins
			}
			return nil
		})
	}
	return findings
}
