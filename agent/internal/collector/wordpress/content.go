package wordpress

// content.go — checkContent: executable code planted in a WordPress *media* tree.
//
// wp-content/uploads is where WordPress writes user-uploaded images, videos and
// documents. It is a data directory: by design it must contain ONLY static
// assets. That single fact makes it one of the highest-signal places on a
// WordPress host — any file the web server would run as code there is malicious
// by *location*, independent of its bytes. A legitimate plugin never ships a PHP
// file into uploads; an attacker who found a file-upload bug almost always does.
//
// This checker therefore looks for three shapes of "code in a media dir":
//
//  1. uploads_php            — a file uploads/ that the PHP handler executes
//                              (name ends in .php/.phtml/.phar/... ). Always
//                              critical: executable code in a media dir == a shell.
//  2. uploads_disguised      — a double-extension payload (avatar.php.jpg): the
//                              PHP-ish token is NOT the final extension, so the
//                              location-based #1 check (which only sees the final
//                              extension) misses it, yet a mis-configured or
//                              PATH_INFO-handling server may still run the inner .php.
//  3. uploads_htaccess_exec  — an .htaccess that re-enables the PHP handler inside
//                              uploads/, a hardening bypass that lets an otherwise
//                              inert uploaded file execute.
//
// Every identifier in this file except checkContent carries the `upl` prefix, per
// the package file-split convention, so it cannot collide with core.go / config.go
// / extensions.go. The checker is read-only, bounded, deterministic, and degrades
// to an empty result on a missing/unreadable tree — hunting for shells must never
// destabilise the host.

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// uplPHPTokens are the PHP-ish extension tokens that, when they appear *before*
// the final extension of a filename, mark a disguised double-extension payload
// (e.g. `shell.php.jpg`, `x.phtml.png`, `avatar.php5.jpg`). isPHPFile only inspects
// the FINAL extension, so these tokens are how uploads_disguised catches what
// uploads_php cannot. Each token keeps its leading dot so a match is anchored on an
// extension boundary rather than a mid-word substring. The set MUST stay in lockstep
// with phpExts (the final-extension set): a numbered handler such as .php5 is a real
// PHP execution extension on many stacks, so a `avatar.php5.jpg` double-extension
// payload was previously missed by BOTH checks — the final ext (.jpg) is inert and
// ".php." never matched ".php5.". Longer/numbered tokens are ordered so
// uplHiddenPHPToken reports the most specific one (e.g. .phtml before .pht).
var uplPHPTokens = []string{
	".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".pht", ".phps",
}

// uplHandlerPHPTokens are the substrings that mark an .htaccess directive as
// referring to the PHP engine/handler. `php` already subsumes the `x-httpd-php`
// MIME type; the remaining tokens catch handler directives written against a
// bare PHP-family extension. Used only after the caller has lower-cased the line.
var uplHandlerPHPTokens = []string{"php", "phtml", "phar", "pht"}

// uplHtaccessMarkers are the directive keywords that can (re-)enable PHP
// execution in a media directory. They act as a cheap first-pass filter: a line
// that names none of them cannot be a handler-enabling directive, so it is
// skipped before the precise per-directive logic in uplHtaccessEnablesPHP runs.
// Legit uploads hardening does the opposite — `<Files *.php> deny`, or
// `php_flag engine off` — and is deliberately NOT matched (see uplHtaccessEnablesPHP).
var uplHtaccessMarkers = []string{
	"addhandler", "addtype", "sethandler", "removehandler",
	"php_flag", "php_admin_flag",
}

// checkContent scans a site's media upload directories for executable code and
// returns one Finding per problem. A missing uploads directory yields nil (the
// var stays nil and nothing is appended), which is the common case on a freshly
// installed or non-WordPress tree.
func checkContent(site Site) []Finding {
	var findings []Finding

	// Primary media directory: wp-content/uploads.
	uplScanDir(site.uploads(), &findings)

	// Legacy multisite upload directory. Pre-3.5 network installs stored each
	// blog's uploads under wp-content/blogs.dir/<id>/files; the "media only" rule
	// applies there identically, and old sites that were upgraded in place can
	// still carry that tree, so it is an equally valid drop spot for a shell.
	uplScanDir(uplBlogsDir(site), &findings)

	return findings
}

// uplBlogsDir returns the legacy multisite upload directory for a site.
func uplBlogsDir(site Site) string {
	return filepath.Join(site.wpContent(), "blogs.dir")
}

// uplScanDir walks one media directory and appends a Finding for every file that
// represents code-in-a-media-dir. It is the shared walk used for both the modern
// uploads/ tree and the legacy blogs.dir tree. A missing/relocated/unreadable
// directory is treated as "nothing to report" (isDir guards it, and walkFiles
// itself degrades to empty on a partial tree), so the checker never errors. The
// walk is bounded by maxFilesPerScan so a hostile deep tree cannot stall the scan.
func uplScanDir(dir string, out *[]Finding) {
	if !isDir(dir) {
		return
	}
	walkFiles(dir, maxFilesPerScan, func(path string) {
		base := filepath.Base(path)

		// #1 — final extension is a PHP-family script: always malicious here.
		if isPHPFile(base) {
			*out = append(*out, uplPHPFinding(path))
			return
		}
		// #2 — a PHP-ish token hides behind a later (non-PHP) extension.
		if token := uplHiddenPHPToken(base); token != "" {
			*out = append(*out, uplDisguisedFinding(path, base, token))
			return
		}
		// #3 — an .htaccess that re-enables PHP execution in the media dir.
		if strings.EqualFold(base, ".htaccess") {
			if f, ok := uplHtaccessFinding(path); ok {
				*out = append(*out, f)
			}
		}
	})
}

// uplHiddenPHPToken reports the disguising PHP token in a double-extension
// filename, or "" if the name is not a disguised payload. The name qualifies when
// a PHP-ish token appears with another extension after it — i.e. the token is
// immediately followed by a dot (`x.php.jpg` contains ".php."). A name whose PHP
// token IS the final extension (`x.jpg.php`) is intentionally left to the
// uploads_php check, so the two rules never both fire on the same file.
func uplHiddenPHPToken(base string) string {
	lower := strings.ToLower(base)
	for _, tok := range uplPHPTokens {
		if strings.Contains(lower, tok+".") {
			return tok
		}
	}
	return ""
}

// uplPHPFinding builds the critical uploads_php finding for a PHP file located in
// a media directory. The severity is location-based and non-negotiable: a media
// dir must hold static assets only, so any script there is a dropped shell. A
// best-effort bounded content read then tries to enrich the report with a
// recognizable webshell/injection marker — but its ABSENCE never downgrades the
// finding, because location alone is disqualifying.
func uplPHPFinding(path string) Finding {
	f := Finding{
		ID:         "uploads_php",
		Category:   "content",
		Title:      "PHP script in a WordPress media directory",
		Severity:   model.SevCritical,
		AttackType: "webshell", // center-mapped webshell -> persistence
		Target:     path,
		Detail:     "Executable PHP in wp-content/uploads; a media directory must hold static assets only, so this script is flagged by location as a dropped webshell.",
		Entities:   map[string]string{"file": path},
	}
	if b, ok := readFileLimited(path, wpMaxFileRead); ok {
		if bad, reason := suspiciousPHPHead(string(b)); bad {
			f.Detail = "Webshell/injected PHP in wp-content/uploads (" + reason + "); a media directory must hold static assets only."
			f.Evidence = uplSnippet(reason)
			f.Data = map[string]any{"basis": "location+content", "reason": reason}
		}
	}
	if f.Data == nil {
		// Plain PHP with no marker: still critical, but note the basis so the
		// report is honest about *why* — location, not content.
		f.Data = map[string]any{"basis": "location"}
	}
	return f
}

// uplDisguisedFinding builds the high-severity uploads_disguised finding for a
// double-extension payload. It is High rather than Critical because execution is
// conditional on a server mis-handling the inner extension (PATH_INFO, a stray
// AddHandler, a mis-ordered mod_mime rule), whereas a bare .php in uploads runs
// under any default config.
func uplDisguisedFinding(path, base, token string) Finding {
	return Finding{
		ID:         "uploads_disguised",
		Category:   "content",
		Title:      "Disguised PHP payload in a WordPress media directory",
		Severity:   model.SevHigh,
		AttackType: "webshell", // center-mapped webshell -> persistence
		Target:     path,
		Detail:     "Filename hides a PHP extension (" + token + ") behind a later one — a double-extension upload the final-extension check misses, which a mis-configured server may execute as PHP.",
		Evidence:   uplSnippet(base),
		Entities:   map[string]string{"file": path},
		Data:       map[string]any{"php_token": token},
	}
}

// uplHtaccessFinding reads a media-directory .htaccess and, if it re-enables PHP
// execution, builds the high-severity uploads_htaccess_exec finding. An
// unreadable file or a benign (hardening) .htaccess yields ok=false so the caller
// emits nothing.
func uplHtaccessFinding(path string) (Finding, bool) {
	b, ok := readFileLimited(path, wpMaxFileRead)
	if !ok {
		return Finding{}, false
	}
	line, ok := uplHtaccessEnablesPHP(string(b))
	if !ok {
		return Finding{}, false
	}
	return Finding{
		ID:         "uploads_htaccess_exec",
		Category:   "content",
		Title:      "'.htaccess' re-enables PHP execution in a WordPress media directory",
		Severity:   model.SevHigh,
		AttackType: "webshell", // center-mapped webshell -> persistence
		Target:     path,
		Detail:     "An .htaccess in wp-content/uploads re-enables the PHP handler, letting an uploaded file execute as PHP — a hardening bypass that pairs with a file-upload vulnerability.",
		Evidence:   uplSnippet(line),
		Entities:   map[string]string{"file": path},
	}, true
}

// uplHtaccessEnablesPHP scans .htaccess content line by line and returns the first
// directive line that (re-)enables PHP execution, together with ok=true. Comment
// and blank lines are skipped. The logic is deliberately biased toward the
// EXECUTION-ENABLING direction so it does not false-positive on legitimate
// uploads hardening, which does the opposite:
//
//   - `php_flag engine off`      — disables PHP (we require engine ... on).
//   - `<Files *.php> deny ...`   — blocks PHP (contains no handler-enable directive).
//
// A `<Files>`/`<FilesMatch>` block that RE-enables PHP does so via an inner
// SetHandler/AddHandler/AddType line, which the handler rules below catch on that
// inner line — so the block itself needs no separate (and FP-prone) rule.
func uplHtaccessEnablesPHP(content string) (string, bool) {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		l := strings.ToLower(line)
		// Fast reject: not a handler-related directive at all.
		if !containsAny(l, uplHtaccessMarkers) {
			continue
		}
		switch {
		// Map a (non-PHP) extension onto the PHP handler: AddHandler ... .jpg.
		case strings.Contains(l, "addhandler") && uplMentionsPHP(l):
			return line, true
		// Map an extension onto the PHP MIME type: AddType application/x-httpd-php .jpg.
		case strings.Contains(l, "addtype") && strings.Contains(l, "x-httpd-php"):
			return line, true
		// Force the PHP handler for matched files: SetHandler application/x-httpd-php.
		case strings.Contains(l, "sethandler") && uplMentionsPHP(l):
			return line, true
		// Strip a protective handler that had neutralised PHP, restoring execution.
		case strings.Contains(l, "removehandler") && uplMentionsPHP(l):
			return line, true
		// Explicitly turn the engine back on: php_flag / php_admin_flag engine on.
		case (strings.Contains(l, "php_flag") || strings.Contains(l, "php_admin_flag")) &&
			strings.Contains(l, "engine") && strings.Contains(l, "on"):
			return line, true
		}
	}
	return "", false
}

// uplMentionsPHP reports whether an already-lower-cased .htaccess line references
// the PHP engine/handler.
func uplMentionsPHP(l string) bool {
	return containsAny(l, uplHandlerPHPTokens)
}

// uplSnippet renders a short, single-line evidence string: every control
// character (control whitespace, NUL, ...) is flattened to a space and the result
// is rune-capped to maxEvidenceLen so a finding never carries a multi-line,
// unpersistable or oversized excerpt (and never a whole file).
func uplSnippet(s string) string {
	s = strings.TrimSpace(flattenControl(s))
	return truncate(s, maxEvidenceLen)
}
