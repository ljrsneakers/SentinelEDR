// core.go — checkCore: WordPress core-integrity checks.
//
// This structural checker complements the exact local-manifest verifier in
// checksum.go. It remains useful when a site version is unknown or its manifest is
// not installed, and catches high-confidence code shapes independently of hashes.
// It leans on a structural fact:
// wp-admin/ and wp-includes/ ship stable, known-clean PHP, so *any* obfuscated or
// request-driven code found there is high-confidence injection rather than a
// legitimate customisation. On top of that it flags a curated set of known
// core-malware filenames (wp-vcd family and friends) and a planted loader dropped
// into the fixed WordPress install root. Every operation is a bounded, read-only
// Stat/Read via the shared helpers; a missing or unreadable path is skipped, so on
// a host with no WordPress checkCore returns nil.
//
// Identifier hygiene: this file shares package `wordpress` with three sibling
// checker files, so every package-level identifier below (except the entry point
// checkCore) carries the `core` prefix to stay collision-free.
package wordpress

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// coreKnownIoCNames are base filenames that are strong indicators of specific
// WordPress core-malware families dropping a payload into wp-includes. The mere
// presence of one of these beside the real core is itself the indicator of
// compromise — no stock WordPress release ships them — so we do not need to read
// the file to raise the alert. The wp-vcd family plants wp-vcd.php / wp-tmp.php /
// wp-feed.php / class.wp.php; other droppers leave wp-cache.php / wp-conf.php in
// wp-includes. Kept as a slice (not a map) so the iteration order — and therefore
// the emitted finding order — is deterministic; keep it lexically sorted.
var coreKnownIoCNames = []string{
	"class.wp.php",
	"wp-cache.php",
	"wp-conf.php",
	"wp-feed.php",
	"wp-tmp.php",
	"wp-vcd.php",
}

// coreRootWhitelist is the fixed set of PHP files a stock WordPress ships directly
// in its install root. A PHP file sitting in the root that is NOT on this list and
// ALSO matches an injection marker is a planted loader. We require the marker so a
// legitimate custom root script (some stacks add a health-check or router there)
// is never flagged on filename alone. Keys are lower-cased base filenames.
var coreRootWhitelist = map[string]bool{
	"index.php":            true,
	"wp-load.php":          true,
	"wp-config.php":        true,
	"wp-settings.php":      true,
	"wp-blog-header.php":   true,
	"wp-cron.php":          true,
	"wp-login.php":         true,
	"wp-links-opml.php":    true,
	"wp-mail.php":          true,
	"wp-signup.php":        true,
	"wp-activate.php":      true,
	"wp-comments-post.php": true,
	"wp-trackback.php":     true,
	"xmlrpc.php":           true,
}

// coreMarkerTokens are lower-cased substrings whose presence on a line makes that
// line the most useful *evidence* to surface — the injection primitives that
// suspiciousPHPHead keys on. This list is used only to pick a representative line
// for the Evidence snippet; detection itself stays entirely in suspiciousPHPHead.
// It is intentionally a small superset of the package's sink/decoder/superglobal
// lists so the preg_replace / create_function / remote-include shapes also yield a
// good evidence line rather than falling back to the first source line.
var coreMarkerTokens = []string{
	"eval(", "assert(", "system(", "passthru(", "shell_exec(", "popen(",
	"proc_open(", "pcntl_exec(", "base64_decode", "gzinflate", "gzuncompress",
	"gzdecode", "str_rot13", "preg_replace", "create_function(", "$_get",
	"$_post", "$_request", "$_cookie", "$_server", "php://input",
}

// checkCore approximates WordPress core-integrity verification. It emits, in a
// deterministic order:
//   - core_injection  — obfuscated / request-driven PHP inside wp-admin or
//     wp-includes (those dirs ship known-clean code, so this is injection);
//   - core_known_ioc  — a known core-malware filename present at the top of
//     wp-includes;
//   - core_root_php   — a non-whitelisted PHP file in the install root that also
//     carries an injection marker (a planted loader).
//
// It is read-only and best-effort: a missing/unreadable file or dir is skipped, no
// error is ever returned, and on a non-WordPress host it returns nil.
func checkCore(site Site) []Finding {
	if site.Root == "" {
		return nil
	}

	var findings []Finding
	// injected records paths already flagged as core_injection so the known-IoC
	// pass does not raise a second critical on the very same file (dedupe by
	// path+id; a wp-vcd.php that is also obfuscated is reported once, as injection).
	injected := map[string]bool{}

	// #1 Injected / obfuscated PHP in the known-clean core directories. wp-admin
	// and wp-includes ship stable content, so an obfuscated eval or a
	// request-into-sink here is injection, not a feature. Walk order is lexical.
	coreScanInjection(site.wpAdmin(), &findings, injected)
	coreScanInjection(site.wpIncludes(), &findings, injected)

	// #2 Known core-malware filenames dropped into wp-includes (top level only).
	coreScanKnownIoC(site, &findings, injected)

	// #3 A planted PHP loader sitting directly in the fixed WordPress install root.
	coreScanRootPHP(site, &findings)

	return findings
}

// coreScanInjection walks a core directory for PHP files and emits a critical
// core_injection finding for any file whose content trips suspiciousPHPHead. The
// walk is bounded by maxFilesPerScan and degrades to nothing on a missing tree.
// Flagged paths are recorded in injected so the known-IoC pass can dedupe.
func coreScanInjection(dir string, out *[]Finding, injected map[string]bool) {
	if !isDir(dir) {
		return
	}
	label := filepath.Base(dir) // "wp-admin" | "wp-includes", for report context
	walkFiles(dir, maxFilesPerScan, func(path string) {
		if !isPHPFile(filepath.Base(path)) {
			return
		}
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			return
		}
		bad, reason := suspiciousPHPHead(string(b))
		if !bad {
			return
		}
		*out = append(*out, Finding{
			ID:         "core_injection",
			Category:   "core",
			Title:      "Injected code in WordPress core directory",
			Severity:   model.SevCritical,
			AttackType: "backdoor", // center-mapped: backdoor -> persistence
			Target:     path,
			Detail:     "WordPress core (" + label + ") ships known-clean PHP; obfuscated or request-driven code here is an injected loader. Restore this file from an official WordPress release and audit the install.",
			Evidence:   coreSnippet(reason, string(b)),
			Entities:   map[string]string{"file": path},
			Data:       map[string]any{"reason": reason, "core_dir": label},
		})
		injected[path] = true
	})
}

// coreScanKnownIoC flags any curated core-malware filename present at the top level
// of wp-includes. It reports on filename alone (the name is the indicator), but
// skips a path the injection pass already flagged so the same file is not reported
// twice.
func coreScanKnownIoC(site Site, out *[]Finding, injected map[string]bool) {
	inc := site.wpIncludes()
	if !isDir(inc) {
		return
	}
	for _, name := range coreKnownIoCNames {
		path := filepath.Join(inc, name)
		if !isRegularFile(path) {
			continue
		}
		if injected[path] {
			// #1 already raised core_injection for this exact file; a second
			// critical on the same path would just be noise.
			continue
		}
		*out = append(*out, Finding{
			ID:         "core_known_ioc",
			Category:   "core",
			Title:      "Known WordPress core-malware filename in wp-includes",
			Severity:   model.SevCritical,
			AttackType: "backdoor", // center-mapped: backdoor -> persistence
			Target:     path,
			Detail:     "This filename matches a known WordPress core-infection dropper (e.g. the wp-vcd family) and is not part of any stock release; treat the install as compromised.",
			Evidence:   truncate("known core-malware filename: "+name, maxEvidenceLen),
			Entities:   map[string]string{"file": path},
			Data:       map[string]any{"ioc_name": name},
		})
	}
}

// coreScanRootPHP flags a non-whitelisted PHP file sitting directly in the install
// root that also matches an injection marker — a planted loader. The install root
// holds a fixed set of WordPress PHP files (coreRootWhitelist); anything else there
// that carries a webshell/injection marker is suspect. We require the marker so a
// clean custom root script is not flagged on name alone.
//
// It reads only the root's *direct children* with a single non-recursive ReadDir —
// deliberately NOT the recursive walkFiles. Recursing here would descend the entire
// install (wp-content/uploads/plugins/themes — routinely far more than a checker's
// file budget) only to discard everything below the root, and once that budget was
// spent inside a large subtree the walk aborted before ever reaching root children
// that sort after wp-content/ (wp-load.php, xmlrpc.php, a planted wso.php/x.php…),
// silently missing exactly the planted loader this check exists to catch. Files
// under wp-admin / wp-includes / wp-content are covered by their own checks.
// ReadDir returns entries sorted by name, so finding order stays deterministic.
func coreScanRootPHP(site Site, out *[]Finding) {
	root := filepath.Clean(site.Root)
	entries, err := os.ReadDir(root)
	if err != nil {
		return // missing or unreadable install root: nothing to report
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue // subdirs (wp-admin/wp-includes/wp-content) have their own checks
		}
		name := entry.Name()
		if !isPHPFile(name) {
			continue
		}
		if coreRootWhitelist[strings.ToLower(name)] {
			continue // a stock root PHP file
		}
		path := filepath.Join(root, name)
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			continue
		}
		bad, reason := suspiciousPHPHead(string(b))
		if !bad {
			// Non-standard but clean: could be a legitimate custom script, so the
			// injection marker is what turns it into a finding.
			continue
		}
		*out = append(*out, Finding{
			ID:         "core_root_php",
			Category:   "core",
			Title:      "Suspicious non-standard PHP in WordPress root",
			Severity:   model.SevHigh,
			AttackType: "webshell", // center-mapped: webshell -> persistence
			Target:     path,
			Detail:     "This PHP file is not part of the stock WordPress root set and carries a webshell/injection marker — a planted loader. Remove it and audit the install.",
			Evidence:   coreSnippet(reason, string(b)),
			Entities:   map[string]string{"file": path},
			// Same evidence form as the emitted target, so the Center can match
			// the file name against the target's last element.
			Data: map[string]any{"reason": reason, "filename": wpDisplayPath(name)},
		})
	}
}

// coreSnippet builds a short, safe, single-line evidence string from the matched
// reason plus one representative source line. It never dumps the whole file: the
// line is trimmed, every control character (newlines, tabs, NUL, ...) is
// flattened to a space, and the result is rune-capped at maxEvidenceLen — enough
// to see the shape of the payload without leaking bulk content or secrets.
func coreSnippet(reason, content string) string {
	snippet := reason
	if line := coreExtractLine(content); line != "" {
		snippet = reason + ": " + line
	}
	return truncate(flattenControl(snippet), maxEvidenceLen)
}

// coreExtractLine returns the first source line that carries an injection primitive
// (so the evidence points at the payload), falling back to the first meaningful,
// non-empty line that is not the bare PHP open tag. Comparison is done on a
// lower-cased copy; the original-case line is returned.
func coreExtractLine(content string) string {
	var fallback string
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line == "<?php" || line == "<?" {
			continue
		}
		lower := strings.ToLower(line)
		// Never surface a credential/secret definition as evidence. This checker also
		// reads config-like files (a wp-config backup, any non-whitelisted root PHP),
		// and a reason whose payload line carries no coreMarkerTokens — notably
		// "remote/stream include", where an include('http://…') matches no marker —
		// would otherwise fall back to the file's first meaningful line, which in a
		// config file is a define('DB_USER'/'DB_HOST'/'DB_PASSWORD', …) / auth-key /
		// salt line, leaking a credential into the finding shipped to the center. Skip
		// such a line for BOTH the marker-match and the fallback so it can never become
		// evidence; the guard runs before the marker test because a base64-wrapped
		// secret value would otherwise match base64_decode and be returned directly.
		if coreIsSecretDefine(lower) {
			continue
		}
		if containsAny(lower, coreMarkerTokens) {
			return line
		}
		if fallback == "" {
			fallback = line
		}
	}
	return fallback
}

// coreIsSecretDefine reports whether a lower-cased line is a wp-config-style
// constant definition of a credential or a database-connection value — a DB
// password/user/host/name, an auth key, or a salt. Such a line is never the
// injection payload, so excluding it from evidence selection costs no detection
// signal while guaranteeing a credential is never echoed into a finding. It keys
// on the define( call together with a sensitive name fragment so an ordinary
// payload line that merely reads $_POST['password'] (no define(), and a legitimate
// evidence line) is not suppressed.
//
// The "db_" fragment is deliberately broad: it matches every wp-config database
// constant (DB_NAME / DB_USER / DB_PASSWORD / DB_HOST / DB_CHARSET / DB_COLLATE),
// not just DB_PASSWORD. The database *user* and *host* are credentials in their own
// right — "never echo DB credentials" — and DB_PASSWORD already carries "password",
// so covering the whole DB_ block closes the gap where a config file whose first
// meaningful line is define('DB_USER', …) or define('DB_HOST', …) would otherwise
// have that value surface as the fallback evidence line.
func coreIsSecretDefine(lower string) bool {
	if !strings.Contains(lower, "define(") {
		return false
	}
	return strings.Contains(lower, "password") ||
		strings.Contains(lower, "_key") ||
		strings.Contains(lower, "_salt") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "db_")
}
