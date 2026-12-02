// content.go — checkContent: executable PHP dropped under uploads/ and the public
// static dirs, plus the two evasions attackers pair with it — a double-extension
// disguise (x.php.jpg) and a .htaccess that re-enables the PHP handler inside an
// otherwise-static tree. The verdict here is location-based: uploads/ and the
// public/static|upload|uploads subtrees must hold ONLY static assets, so any
// PHP-family file is a webshell by where it lives, whatever its bytes say. Reading
// a file only ENRICHES the evidence; it never downgrades the severity. Every check
// is a bounded, best-effort read — a missing or unreadable path is skipped, so on a
// non-EyouCMS host (no such dirs) checkContent returns nil.
package eyoucms

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// checkContent sweeps the static upload directories of an EyouCMS install for
// planted PHP and its common evasions, returning one Finding per offending file.
// It walks a FIXED slice of directories in order and, within each, visits files in
// walkFiles' lexical order, so its output is deterministic. Each file is classified
// into at most one finding (the sweeps are mutually exclusive and short-circuit), so
// one path is never reported twice.
func checkContent(site Site) []Finding {
	var findings []Finding
	for _, dir := range uplStaticDirs(site) {
		if !isDir(dir) {
			continue // a static dir that isn't present is simply skipped
		}
		label := uplDirLabel(site, dir)
		truncated := walkFiles(dir, maxFilesPerScan, func(path string) {
			base := filepath.Base(path)

			// Sweep 1: executable PHP by location — critical regardless of content.
			if isPHPFile(base) {
				findings = append(findings, uplScanPHP(path, label))
				return
			}
			// Sweep 2: double-extension disguise (e.g. a.php.jpg). Disjoint from
			// sweep 1 because the final extension here is NOT a PHP extension.
			if ok, reason := uplDisguised(base); ok {
				findings = append(findings, uplFinding(
					"ey_uploads_disguised",
					"Disguised double-extension PHP in static upload directory",
					"A double-extension file smuggles a PHP payload past an extension filter.",
					model.SevHigh, path,
					"disguised upload in "+label+": "+reason))
				return
			}
			// Sweep 3: a .htaccess that re-enables the PHP handler in a static dir.
			if strings.EqualFold(base, ".htaccess") {
				if ok, desc := uplHtaccessEnables(path); ok {
					findings = append(findings, uplFinding(
						"ey_uploads_htaccess_exec",
						".htaccess re-enables PHP in static upload directory",
						"An .htaccess re-enabling the PHP handler inside a static upload dir turns dropped files into executable shells.",
						model.SevHigh, path, desc))
				}
				return
			}
		})
		if truncated {
			findings = append(findings, coverageFinding("content", dir, label))
		}
	}
	return findings
}

// uplStaticDirs is the fixed, ordered set of directories that must contain only
// static assets: the install-root uploads/ dir, then public/static, public/upload
// and public/uploads. Iterating this slice (never a map) keeps ordering
// deterministic; a directory that does not exist is skipped by the caller.
func uplStaticDirs(site Site) []string {
	pub := site.publicDir()
	return []string{
		site.uploads(),
		filepath.Join(pub, "static"),
		filepath.Join(pub, "upload"),
		filepath.Join(pub, "uploads"),
	}
}

// uplDirLabel maps a static directory to a short, non-leaking label ("uploads",
// "public/static", …) for use in evidence, so a finding names WHICH static dir the
// file sits in without echoing the absolute install prefix the Target already
// carries. An unrecognised dir falls back to its base name.
func uplDirLabel(site Site, dir string) string {
	pub := site.publicDir()
	switch dir {
	case site.uploads():
		return "uploads"
	case filepath.Join(pub, "static"):
		return "public/static"
	case filepath.Join(pub, "upload"):
		return "public/upload"
	case filepath.Join(pub, "uploads"):
		return "public/uploads"
	default:
		return filepath.Base(dir)
	}
}

// uplScanPHP builds the ey_uploads_php finding for an executable-PHP file found in a
// static dir. The severity is ALWAYS critical (webshell by location); the file is
// read best-effort only to enrich the evidence — if suspiciousPHPHead recognises an
// injection/webshell shape the reason is appended, otherwise a generic location note
// is used. An unreadable file still yields the critical location-based finding.
func uplScanPHP(path, label string) Finding {
	evidence := "executable PHP file in static upload dir (" + label + ")"
	if b, ok := readFileLimited(path, eyMaxFileRead); ok {
		if bad, reason := suspiciousPHPHead(string(b)); bad {
			evidence = "executable PHP in static dir (" + label + "): " + reason
		}
	}
	return uplFinding(
		"ey_uploads_php",
		"Executable PHP in static upload directory",
		"uploads/public static directories must never contain executable PHP; this is a webshell by location — remove it and audit the upload path.",
		model.SevCritical, path, evidence)
}

// uplPHPTokens are the PHP-family extension tokens (without the dot) that mark a
// segment as PHP when it appears as an INTERIOR component of a multi-dotted name.
var uplPHPTokens = map[string]bool{
	"php": true, "php3": true, "php4": true, "php5": true, "php7": true,
	"phtml": true, "phar": true, "pht": true, "phps": true,
}

// uplDisguised reports whether name is a double-extension disguise: a PHP-family
// token sitting as an INTERIOR segment (strictly between the base name and the final
// extension) while the FINAL extension is non-PHP, e.g. "evil.php.jpg" or
// "b.phtml.png". A plain ".php" is deliberately NOT flagged here (that is
// ey_uploads_php); a name with fewer than three dot-separated segments cannot hide a
// PHP token behind a different final extension, so it is rejected outright.
func uplDisguised(name string) (bool, string) {
	parts := strings.Split(strings.ToLower(name), ".")
	if len(parts) < 3 {
		return false, ""
	}
	final := parts[len(parts)-1]
	if final == "" || uplPHPTokens[final] {
		// Empty trailing segment, or a PHP final ext (which is finding #1, not a
		// disguise): not a double-extension smuggle.
		return false, ""
	}
	for _, seg := range parts[1 : len(parts)-1] {
		if uplPHPTokens[seg] {
			return true, "double extension ." + seg + "." + final
		}
	}
	return false, ""
}

// uplHtaccessEnablers are the enabling directives that re-activate the PHP handler,
// each paired with a constant, credential-free description used as evidence. The
// tokens mirror the frozen enabling-directive set; PHP-specific tokens precede the
// generic AddHandler so the most informative description wins when several match. A
// deny-only .htaccess (e.g. "php_flag engine off") contains none of these and is
// therefore not flagged — the check is biased strictly to the enabling direction.
var uplHtaccessEnablers = []struct{ token, desc string }{
	{"addtype application/x-httpd-php", "AddType maps a static extension to the PHP handler"},
	{"sethandler application/x-httpd-php", "SetHandler routes files to the PHP handler"},
	{"php_flag engine on", "php_flag engine On re-enables the PHP engine"},
	{"x-httpd-php", "maps files to the x-httpd-php handler"},
	{"addhandler", "AddHandler assigns a handler to an extension"},
}

// uplHtaccessEnables reports whether the .htaccess at path re-enables PHP execution,
// returning a constant description of the first enabling directive found. The file
// is read best-effort and matched case-insensitively; the returned string never
// echoes raw file bytes.
func uplHtaccessEnables(path string) (bool, string) {
	b, ok := readFileLimited(path, eyMaxFileRead)
	if !ok {
		return false, ""
	}
	l := strings.ToLower(string(b))
	for _, e := range uplHtaccessEnablers {
		if strings.Contains(l, e.token) {
			return true, "static-dir .htaccess re-enables PHP: " + e.desc
		}
	}
	return false, ""
}

// uplSnippet normalises evidence text: collapse all runs of whitespace to single
// spaces, then rune-cap to maxEvidenceLen.
func uplSnippet(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), maxEvidenceLen)
}

// uplFinding assembles a content-category webshell Finding with the shared shape
// every checkContent finding uses: Target and the "file" entity both carry the
// offending path, AttackType is "webshell" (center-mapped to persistence), and the
// evidence is passed through uplSnippet.
func uplFinding(id, title, detail string, sev model.Severity, path, evidence string) Finding {
	return Finding{
		ID:         id,
		Category:   "content",
		Title:      title,
		Severity:   sev,
		AttackType: "webshell",
		Target:     path,
		Detail:     detail,
		Evidence:   uplSnippet(evidence),
		Entities:   map[string]string{"file": path},
	}
}
