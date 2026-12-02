package wordpress

import (
	"path/filepath"

	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

var checksumScope = corecheck.WordPressScope()

// checksumMaxTargetLen rune-caps the path a checksum finding carries in its
// Target, Entities["file"] and TraceKey. corecheck reports an unexpected core
// file by its relative path; corecheck's own fd-relative walk now caps that path
// (maxWalkPathBytes), but joining it onto site.Root — itself up to PATH_MAX —
// could still overflow the center's 8192-byte finding-entity cap, which
// fail-closes the tenant's whole findings page and blinds the console to the very
// "unexpected core file" finding that flags an attacker's drop. Capping the joined
// target here bounds the emitted field regardless of site.Root's length. 1024
// runes (<=4096 bytes) stays well under the cap while preserving every legitimate
// core path, which is always far shorter. Mirrors the truncate-at-emit discipline
// used for the URL, user-agent and account-name fields in the other collectors.
const checksumMaxTargetLen = 1024

// checksumMaxVersionBytes mirrors corecheck's version-token byte bound.
const checksumMaxVersionBytes = 64

// checksumInvalidVersion is the fixed stand-in recorded instead of a site version
// corecheck would never use to address a manifest. wp-includes/version.php lives
// in the site tree and is writable by whoever compromises the site; versionRe can
// capture up to ~64 KiB (newlines included) from it, so the raw capture must not
// become a log value or an unbounded dedup key. The '<' and '>' bytes lie outside
// the version-token alphabet, so the stand-in can never collide with a real
// version.
const checksumInvalidVersion = "<invalid>"

// validChecksumVersion reports whether version is a token corecheck.Verify accepts
// as a manifest name: non-empty, not "." or "..", at most 64 bytes, and only
// ASCII letters, digits and "._+-". It is a hand-synced copy of corecheck's
// private validateToken (kept lexical, identical to the eyoucms copy) and
// TestValidChecksumVersionMatchesCorecheck pins the two together through Verify
// itself, so a drift on either side fails the test gate.
func validChecksumVersion(version string) bool {
	if version == "" || version == "." || version == ".." || len(version) > checksumMaxVersionBytes {
		return false
	}
	for i := 0; i < len(version); i++ {
		b := version[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '+' || b == '-' {
			continue
		}
		return false
	}
	return true
}

// checksumVersionLabel is the identity under which a site version is logged and
// deduplicated: the version itself when corecheck could look it up, otherwise the
// fixed checksumInvalidVersion. Either way the label is at most 64 bytes and never
// carries site-controlled text that corecheck rejected.
func checksumVersionLabel(version string) string {
	if validChecksumVersion(version) {
		return version
	}
	return checksumInvalidVersion
}

// checkCoreChecksums compares one installation with a trusted local manifest.
// Missing manifests are silent coverage gaps; malformed manifests are logged and
// never converted into host findings. No digest or source byte reaches a Finding.
func (c *Collector) checkCoreChecksums(site Site) []Finding {
	if c.core == nil || site.Root == "" || site.Version == "" {
		return nil
	}
	label := checksumVersionLabel(site.Version)
	result, found, err := c.core.Verify(checksumScope, site.Version, site.Root)
	if err != nil {
		c.log.Warn("wordpress core checksum manifest rejected", "version", label)
		return nil
	}
	if !found {
		if !c.missingChecksums[label] {
			c.log.Warn("wordpress core checksum coverage unavailable", "version", label)
			c.missingChecksums[label] = true
		}
		return nil
	}
	delete(c.missingChecksums, label)
	if result.Truncated {
		c.log.Warn("wordpress core checksum result truncated", "version", label, "site", site.Root)
	}
	findings := make([]Finding, 0, len(result.Issues))
	for _, issue := range result.Issues {
		findings = append(findings, checksumFinding(site, issue, result.Truncated))
	}
	return findings
}

// pruneMissingChecksums forgets missing-manifest notices for versions no site of
// this round still reports (the site is gone or its version changed). Without it
// the table only shrank when a manifest appeared, so a site whose version.php is
// rewritten every scan grew it without bound. After the prune the table holds at
// most one label per site of this round, and a version still missing keeps its
// entry, so a standing coverage gap is still logged only once.
func (c *Collector) pruneMissingChecksums(sites []Site) {
	if len(c.missingChecksums) == 0 {
		return
	}
	present := make(map[string]struct{}, len(sites))
	for _, site := range sites {
		if site.Root == "" || site.Version == "" {
			continue // mirrors checkCoreChecksums: never reaches a manifest lookup
		}
		present[checksumVersionLabel(site.Version)] = struct{}{}
	}
	for label := range c.missingChecksums {
		if _, ok := present[label]; !ok {
			delete(c.missingChecksums, label)
		}
	}
}

func checksumFinding(site Site, issue corecheck.Issue, truncated bool) Finding {
	title, detail := "WordPress core checksum mismatch", "A release-owned WordPress core file differs from the trusted local version manifest. Restore the matching official release and audit the installation."
	switch issue.Kind {
	case corecheck.IssueMissing:
		title = "WordPress core file missing"
	case corecheck.IssueUnexpected:
		title = "Unexpected file in WordPress core"
	case corecheck.IssueNonRegular:
		title = "Unsafe non-regular WordPress core path"
	}
	target := truncate(filepath.Join(site.Root, filepath.FromSlash(issue.Path)), checksumMaxTargetLen)
	return Finding{
		ID:         "core_checksum_" + string(issue.Kind),
		Category:   "core",
		Title:      title,
		Severity:   model.SevHigh,
		Score:      82,
		AttackType: "core_integrity",
		Target:     target,
		Detail:     detail,
		Evidence:   "sha256 verification failed against trusted local WordPress manifest",
		Entities:   map[string]string{"file": target},
		Data: map[string]any{
			"checksum_schema":    corecheck.SchemaV1,
			"checksum_product":   checksumScope.Product,
			"checksum_version":   site.Version,
			"checksum_issue":     string(issue.Kind),
			"checksum_truncated": truncated,
		},
	}
}
