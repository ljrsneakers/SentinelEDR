// core.go — checkCore: EyouCMS/ThinkPHP core-framework injection, a planted PHP
// loader dropped directly into the install root, and a leftover install/ setup
// directory. core/ ships stable, known-clean framework PHP, so any obfuscated or
// request-driven code there is a high-confidence injected loader; a non-standard
// PHP file carrying a webshell marker in the web root is a planted loader; and an
// un-renamed install/ directory is a re-install / site-takeover surface. Every
// package-level identifier here is prefixed core* (besides checkCore) to avoid
// collisions with the sibling checker files in this package.
package eyoucms

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// coreRootWhitelist is the set of PHP filenames that legitimately live at the top
// of an EyouCMS install: the front controller (index.php), the (renamable) admin
// entry (login.php) and a common alternate admin entry (admin.php). Keys are
// lower-cased; callers lower-case the basename before lookup.
var coreRootWhitelist = map[string]bool{
	"index.php": true,
	"login.php": true,
	"admin.php": true,
}

// checkCore inspects the core-framework and install-root surface of one EyouCMS
// site and returns findings in a deterministic order: first every injected core/
// file (lexical), then every planted root loader (lexical), then at most one
// leftover-installer finding. It is a pure, bounded, read-only probe; a missing or
// unreadable path is "nothing to report", so on a non-EyouCMS host it returns nil.
func checkCore(site Site) []Finding {
	var findings []Finding

	// Files flagged as core injections; recorded so the root-loader pass below does
	// not double-report a file that both lives in core/ and sits at (a copy in) the
	// root. Local, never a package-level map.
	injected := map[string]bool{}

	// 1) ey_core_injection — obfuscated / request-driven PHP inside the known-clean
	// core/ framework directory. Critical: this is an injected loader.
	if isDir(site.core()) {
		truncated := walkFiles(site.core(), maxFilesPerScan, func(path string) {
			if !isPHPFile(path) {
				return
			}
			b, ok := readFileLimited(path, eyMaxFileRead)
			if !ok {
				return
			}
			bad, reason := suspiciousPHPHead(string(b))
			if !bad {
				return
			}
			injected[path] = true
			findings = append(findings, coreFinding(
				"ey_core_injection",
				"Injected PHP in EyouCMS core framework",
				"EyouCMS/ThinkPHP core ships known-clean PHP; obfuscated or request-driven code here is an injected loader — restore from an official release and audit.",
				model.SevCritical,
				"backdoor",
				path,
				reason,
			))
		})
		if truncated {
			findings = append(findings, coverageFinding("core", site.core(), "core"))
		}
	}

	// 2) ey_root_php — a non-whitelisted PHP file that is a DIRECT child of the
	// install root and carries a webshell/injection marker: a planted loader.
	root := filepath.Clean(site.Root)
	rootTruncated := walkFiles(site.Root, maxFilesPerScan, func(path string) {
		if filepath.Dir(path) != root {
			return // only direct children of the install root
		}
		if !isPHPFile(path) {
			return
		}
		if coreRootWhitelist[strings.ToLower(filepath.Base(path))] {
			return // a standard EyouCMS root entry
		}
		if injected[path] {
			return // already reported as a core injection
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			return
		}
		bad, reason := suspiciousPHPHead(string(b))
		if !bad {
			return // clean custom root script — not flagged on name alone
		}
		findings = append(findings, coreFinding(
			"ey_root_php",
			"Suspicious PHP file in EyouCMS install root",
			"a non-standard PHP file in the EyouCMS root carrying a webshell/injection marker is a planted loader — verify its origin and remove it.",
			model.SevHigh,
			"webshell",
			path,
			reason,
		))
	})
	if rootTruncated {
		findings = append(findings, coverageFinding("core", site.Root, "install root"))
	}

	// 3) ey_installer_present — a still-present setup directory. EyouCMS renames
	// install/ after setup, so a leftover installer allows re-installation and full
	// site takeover. Emit at most one finding.
	if isDir(site.installDir()) {
		indexPath := filepath.Join(site.installDir(), "index.php")
		hasIndex := isRegularFile(indexPath)
		hasTemplate := isDir(filepath.Join(site.installDir(), "template"))
		if hasIndex || hasTemplate {
			target := site.installDir()
			if hasIndex {
				target = indexPath
			}
			findings = append(findings, coreFinding(
				"ey_installer_present",
				"Leftover EyouCMS installer directory",
				"EyouCMS renames install/ after setup; a still-present installer allows re-installation and full site takeover — remove or rename it.",
				model.SevHigh,
				"config_exposure",
				target,
				"leftover EyouCMS installer directory (install/ not renamed after setup)",
			))
		}
	}

	return findings
}

// coreFinding builds a "core"-category Finding, wiring Target and the "file" entity
// to path and normalising the evidence text through coreSnippet.
func coreFinding(id, title, detail string, sev model.Severity, attack, path, evidence string) Finding {
	return Finding{
		ID:         id,
		Category:   "core",
		Title:      title,
		Severity:   sev,
		AttackType: attack,
		Target:     path,
		Detail:     detail,
		Evidence:   coreSnippet(evidence),
		Entities:   map[string]string{"file": path},
	}
}

// coreSnippet collapses all whitespace (including \r\n\t and runs of spaces) to a
// single space and rune-caps the result to maxEvidenceLen, so evidence is always a
// compact single line and never dumps whole-file content.
func coreSnippet(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), maxEvidenceLen)
}
