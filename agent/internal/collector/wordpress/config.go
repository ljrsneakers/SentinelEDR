package wordpress

// config.go — checkConfig(site): wp-config.php exposure & integrity.
//
// wp-config.php is the crown jewels of a WordPress install: it holds the live
// database credentials (DB_USER / DB_PASSWORD / DB_NAME / DB_HOST) and the eight
// authentication secret keys/salts. Three attacker-relevant conditions live
// around this one file, and this checker covers them:
//   - a readable *backup* of it (wp-config.php.bak, ~, .save, .old, .txt, …) that
//     the web server serves as static text — i.e. the raw credentials are one
//     HTTP GET away, because the file is not parsed as PHP;
//   - *injected* code appended to the live file (a config that should be pure
//     define()+require is a favourite stash for a credential-stealing backdoor
//     with first-class access to the DB password);
//   - *debug leakage* — WP_DEBUG_LOG writing verbose errors (paths, SQL, tokens)
//     to a predictable, web-fetchable wp-content/debug.log, plus the plain
//     hardening gap of leaving the admin file editor enabled.
//
// ===========================================================================
//  REDACTION IS PARAMOUNT.
//  This checker is the ONE place in the collector that deliberately reads a file
//  containing the site's database password and secret keys. Under NO
//  circumstances may a credential value, secret-key value, or password byte
//  appear in a finding's Title / Detail / Evidence / Data. We describe the
//  *shape* of the problem and, at most, the *names* of the markers we matched
//  (e.g. "DB_PASSWORD, AUTH_KEY") — never the value on the right of the '='.
//  Every Evidence string below is synthesised from constants and marker names,
//  never sliced out of the file, and every helper that touches file bytes throws
//  the bytes away after a boolean/marker-name decision. A regression here would
//  turn a security probe into a credential exfiltration channel.
// ===========================================================================
//
// Read-only, deterministic, degrade-to-empty: a missing/unreadable wp-config
// simply skips the content checks (backup and debug.log checks still run
// independently); no panics, logs, or errors ever escape. Every package-level
// identifier here is prefixed cfg* (except checkConfig) so this file never
// collides with core.go / content.go / extensions.go / wordpress.go.

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// cfgCategory is the shared Category for every finding emitted by checkConfig.
// The frozen contract requires it to be "config".
const cfgCategory = "config"

// cfgBackupNames are the sidecar copies of wp-config.php that editors, panels,
// and crashed editors leave in the install root. Their common trait: the web
// server does NOT parse them as PHP (wrong or no .php handler for the trailing
// extension), so a browser request returns the file's raw text — the database
// password and secret keys in the clear. We check each name in site.Root.
var cfgBackupNames = []string{
	"wp-config.php.bak",
	"wp-config.php~",
	"wp-config.php.save",
	"wp-config.php.old",
	"wp-config.php.orig",
	"wp-config.php.swp",
	".wp-config.php.swp",
	"wp-config.php.txt",
	"wp-config.txt",
	"wp-config.php.1",
	"wp-config.php.dist~",
	"wp-config-backup.php",
	"wp-config.bak",
	"wp-config.old",
	"wp-config.php.disabled",
}

// cfgCredMarkers are the define() names that identify a file as a genuine copy
// of wp-config (as opposed to some unrelated file that merely shares a backup
// name). Presence of any one confirms a real credential/secret leak. These are
// MARKER NAMES ONLY — used for matching and, at most, for reporting which names
// were present; their VALUES are never read out or emitted.
var cfgCredMarkers = []string{
	"DB_PASSWORD",
	"DB_USER",
	"DB_NAME",
	"AUTH_KEY",
	"SECRET_KEY",
}

// checkConfig inspects the wp-config.php surface of one install and returns the
// findings, in a deterministic order (exposed backups, then live-config content
// issues, then a stray debug.log). It never writes, never errors, and returns
// nil when the site is clean or absent.
func checkConfig(site Site) []Finding {
	var findings []Finding
	// Backups and debug.log are independent of whether the live wp-config is
	// present/readable, so they always run.
	findings = append(findings, cfgCheckBackups(site)...)
	// Content checks need a readable live wp-config; they no-op otherwise.
	findings = append(findings, cfgCheckConfigContent(site)...)
	if f := cfgCheckDebugLog(site); f != nil {
		findings = append(findings, *f)
	}
	return findings
}

// cfgCheckBackups flags every readable wp-config backup in the install root that
// is confirmed (by credential markers) to be a real copy. CRITICAL: the file is
// read only to (a) confirm it is a config and (b) learn WHICH marker names it
// carries — no line of it is ever placed in the finding.
func cfgCheckBackups(site Site) []Finding {
	var findings []Finding
	for _, name := range cfgBackupNames {
		path := filepath.Join(site.Root, name)
		if !isRegularFile(path) {
			continue
		}
		data, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			continue
		}
		// Confirm it is genuinely a wp-config copy (not an unrelated file that
		// happens to match a backup name) before alerting. The lowercased body
		// is used purely to detect marker NAMES and is discarded immediately.
		present := cfgPresentMarkers(strings.ToLower(string(data)))
		if len(present) == 0 {
			continue
		}
		// REDACTION: Evidence is synthesised from a constant string plus the
		// marker NAMES only. We never echo the define line, so no password or
		// secret-key value can leak here.
		findings = append(findings, Finding{
			ID:         "config_backup_exposed",
			Category:   cfgCategory,
			Title:      "Exposed wp-config.php backup with credentials",
			Severity:   model.SevHigh,
			AttackType: "config_exposure",
			Target:     path,
			Detail:     "A readable, non-executing copy of wp-config.php is served as plain text by the web server, exposing the database password and secret keys to anyone who requests it. Delete it and rotate the leaked credentials.",
			Evidence:   cfgEvidence("contains DB credential/secret definitions (values redacted): " + strings.Join(present, ", ")),
			Entities:   map[string]string{"file": path},
			// Only marker NAMES — never values — are recorded for operator context.
			Data: map[string]any{"markers": present},
		})
	}
	return findings
}

// cfgCheckConfigContent reads the live wp-config.php once and derives up to three
// findings from it: injected code (critical), debug logging enabled (medium),
// and the file-editor hardening gap (low). A missing or unreadable file returns
// nil so the whole thing degrades to empty. No define value is ever emitted.
func cfgCheckConfigContent(site Site) []Finding {
	path := site.configPath()
	data, ok := readFileLimited(path, wpMaxFileRead)
	if !ok {
		// No live wp-config (non-WordPress dir, or unreadable): nothing to inspect.
		return nil
	}
	content := string(data)
	lower := strings.ToLower(content)
	// defs is the comment-stripped view used ONLY for the boolean define() checks:
	// a define that is commented out (// … , # … , /* … */) is not active and must
	// not be read as if it were, in either direction — a commented-out
	// DISALLOW_FILE_EDIT/WP_DEBUG_DISPLAY must not suppress a real finding, and a
	// commented-out WP_DEBUG must not conjure a phantom one. suspiciousPHPHead still
	// runs on the RAW content below: an injected payload can hide inside a comment
	// and must not be stripped from that scan.
	defs := cfgStripComments(lower)

	var findings []Finding

	// 1) Injected / obfuscated PHP. A clean wp-config is only define() calls and
	//    a final require of wp-settings.php. suspiciousPHPHead returns a fixed
	//    English reason (never a slice of the file), so no define value can leak
	//    into Evidence even though the payload sits beside the DB password.
	if bad, reason := suspiciousPHPHead(content); bad {
		findings = append(findings, Finding{
			ID:         "config_injection",
			Category:   cfgCategory,
			Title:      "Injected code in wp-config.php",
			Severity:   model.SevCritical,
			AttackType: "backdoor", // center-mapped attack step → persistence
			Target:     path,
			Detail:     "wp-config.php should contain only define() calls and a final require; obfuscated or request-driven code here is an injected backdoor with direct access to the database credentials.",
			Evidence:   cfgEvidence(reason),
			Entities:   map[string]string{"file": path},
		})
	}

	// 2) Debug leakage: WP_DEBUG on, WP_DEBUG_LOG on, and display NOT explicitly
	//    disabled → verbose errors (paths, SQL, occasionally secrets) are written
	//    to a predictable, web-fetchable log. Booleans only, nothing to redact.
	if cfgDefineTrue(defs, "WP_DEBUG") && cfgDefineTrue(defs, "WP_DEBUG_LOG") &&
		!cfgDefineFalse(defs, "WP_DEBUG_DISPLAY") {
		findings = append(findings, Finding{
			ID:         "config_debug_enabled",
			Category:   cfgCategory,
			Title:      "Debug logging enabled in wp-config.php",
			Severity:   model.SevMedium,
			AttackType: "config_exposure",
			Target:     path,
			Detail:     "WP_DEBUG with WP_DEBUG_LOG (and display not disabled) writes verbose errors — file paths, SQL, sometimes secrets — to a predictable web-readable log. Disable debug logging on production.",
			Evidence:   cfgEvidence("WP_DEBUG + WP_DEBUG_LOG enabled; WP_DEBUG_DISPLAY not disabled"),
			Entities:   map[string]string{"file": path},
		})
	}

	// 3) Hardening gap: the built-in theme/plugin editor lets a compromised admin
	//    write PHP. Locking it needs define('DISALLOW_FILE_EDIT', true). Emit ONE
	//    low finding when it is not set true; stay quiet, this is advisory.
	if !cfgDefineTrue(defs, "DISALLOW_FILE_EDIT") {
		findings = append(findings, Finding{
			ID:         "config_file_edit_allowed",
			Category:   cfgCategory,
			Title:      "Built-in file editor not disabled (DISALLOW_FILE_EDIT)",
			Severity:   model.SevLow,
			AttackType: "config_exposure",
			Target:     path,
			Detail:     "Without define('DISALLOW_FILE_EDIT', true) the admin theme/plugin editor can write PHP, turning a stolen admin session into code execution. Set it to true.",
			Evidence:   cfgEvidence("DISALLOW_FILE_EDIT not set true"),
			Entities:   map[string]string{"file": path},
		})
	}

	return findings
}

// cfgCheckDebugLog flags an existing, readable wp-content/debug.log. Such a file
// under the web root can be fetched directly and leaks absolute paths, SQL, and
// occasionally secrets. IMPORTANT: we prove readability by opening at most one
// byte and DISCARDING it — the log may itself contain credentials, so its
// contents are never read into or emitted from the finding.
func cfgCheckDebugLog(site Site) *Finding {
	path := filepath.Join(site.wpContent(), "debug.log")
	if !isRegularFile(path) {
		return nil
	}
	// Openability == web-servability. Read a single byte only to confirm the
	// server could serve it; the byte is intentionally thrown away (redaction).
	if _, ok := readFileLimited(path, 1); !ok {
		return nil
	}
	return &Finding{
		ID:         "debug_log_present",
		Category:   cfgCategory,
		Title:      "Web-readable WordPress debug.log present",
		Severity:   model.SevMedium,
		AttackType: "config_exposure",
		Target:     path,
		Detail:     "wp-content/debug.log is directly fetchable under the web root and leaks absolute paths, SQL, and sometimes secrets. Remove it and disable WP_DEBUG_LOG.",
		Evidence:   cfgEvidence("web-readable debug.log present (contents intentionally not read)"),
		Entities:   map[string]string{"file": path},
	}
}

// cfgPresentMarkers returns the credential-marker NAMES present in the already
// lowercased content, preserving the display casing from cfgCredMarkers. It only
// ever returns names — never the value assigned to any marker.
func cfgPresentMarkers(lower string) []string {
	var present []string
	for _, m := range cfgCredMarkers {
		if strings.Contains(lower, strings.ToLower(m)) {
			present = append(present, m)
		}
	}
	return present
}

// cfgDefineTrue reports whether the (already lowercased) config content defines
// name to boolean true. It is a small tolerant matcher for the shapes WordPress
// admins actually write — define('WP_DEBUG', true), define( "WP_DEBUG" , TRUE ),
// define('WP_DEBUG',true) — by stripping whitespace and quotes and then looking
// for the exact define(<name>,true) skeleton. The trailing comma anchors the
// name so WP_DEBUG does not match WP_DEBUG_LOG.
func cfgDefineTrue(lower, name string) bool {
	return cfgDefineIs(lower, name, "true")
}

// cfgDefineFalse is the false-valued counterpart of cfgDefineTrue, used to tell
// whether WP_DEBUG_DISPLAY was explicitly disabled.
func cfgDefineFalse(lower, name string) bool {
	return cfgDefineIs(lower, name, "false")
}

// cfgDefineIs is the shared engine for cfgDefineTrue/cfgDefineFalse: it compares
// the whitespace/quote-stripped content against define(<name>,<want>). Operating
// on the caller's already-lowercased text makes both the name and the boolean
// literal (true/TRUE, false/FALSE) case-insensitive.
func cfgDefineIs(lower, name, want string) bool {
	compact := cfgStripSpaceQuotes(lower)
	return strings.Contains(compact, "define("+strings.ToLower(name)+","+want+")")
}

// cfgStripComments removes PHP comments from already-lowercased wp-config text so
// a commented-out define() is never mistaken for an active one: line comments
// (// … and # … to end of line) and block comments (/* … */). Quoted string
// literals are honoured — a //, # or /* inside '…' or "…" (e.g. the // in an
// http:// URL value or a password) is left intact and never treated as a comment
// — and \-escapes inside quotes are respected so an embedded \' or \" does not end
// the string early. Scans byte-wise, which is safe because every delimiter it
// looks for is ASCII (UTF-8 continuation bytes are all ≥ 0x80). The result feeds
// only the boolean define() checks and is never emitted, so redaction is
// preserved. Newlines are kept so token boundaries survive for the matcher.
func cfgStripComments(s string) string {
	const (
		normal = iota
		inSingle
		inDouble
		inLine
		inBlock
	)
	var b strings.Builder
	b.Grow(len(s))
	state := normal
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch state {
		case normal:
			switch {
			case c == '/' && i+1 < len(s) && s[i+1] == '/':
				state = inLine
				i++
			case c == '#':
				state = inLine
			case c == '/' && i+1 < len(s) && s[i+1] == '*':
				state = inBlock
				i++
			case c == '\'':
				state = inSingle
				b.WriteByte(c)
			case c == '"':
				state = inDouble
				b.WriteByte(c)
			default:
				b.WriteByte(c)
			}
		case inSingle:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i++
			} else if c == '\'' {
				state = normal
			}
		case inDouble:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i++
			} else if c == '"' {
				state = normal
			}
		case inLine:
			if c == '\n' {
				state = normal
				b.WriteByte(c) // keep the newline; token boundaries must survive
			}
		case inBlock:
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				state = normal
				i++
			}
		}
	}
	return b.String()
}

// cfgStripSpaceQuotes removes ASCII whitespace and quote characters from s so the
// tolerant define matcher can ignore the many spacing/quoting styles a hand-
// edited wp-config uses. It allocates a fresh string and never mutates input.
func cfgStripSpaceQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '\n', '\r', '\f', '\v', '\'', '"':
			// drop whitespace and quotes
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cfgEvidence normalises a synthesised evidence string: it strips newlines/tabs
// (so a finding stays one line) and rune-caps to maxEvidenceLen. Every caller
// passes a value-free, pre-scrubbed string — this is the final safety net, not
// the redaction mechanism itself.
func cfgEvidence(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	return truncate(s, maxEvidenceLen)
}
