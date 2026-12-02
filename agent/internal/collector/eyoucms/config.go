// ============================================================================
// CREDENTIAL REDACTION — READ BEFORE EDITING
// ----------------------------------------------------------------------------
// The files this checker touches carry LIVE secrets:
//   - application/database.php and its backups: DB host, user and PASSWORD.
//   - application/config.php: framework settings (may hold app secrets).
//   - data/sqldata/* and data/backup/*: SQL dumps with every row, including
//     admin password HASHES.
// These files are read ONLY to detect STRUCTURAL MARKERS — config key NAMES
// (cfgCredMarkers), an injected code sink (suspiciousPHPHead), an app_debug
// toggle, or the mere readability of a dump. NO credential value, password,
// secret, or hash byte is EVER copied into a Finding field (ID/Title/Detail/
// Target/Evidence/Entities/Data). Every Evidence string emitted here is
// synthesised from CONSTANT marker text (or a constant reason category returned
// by suspiciousPHPHead), never from the bytes read off disk. The SQL-dump probe
// reads exactly ONE byte and DISCARDS it — the dump body is never read. A unit
// test (TestConfig_*) asserts a known password never appears in any finding
// field. If you extend this file, keep that invariant: never pass file bytes to
// cfgSnippet or into any Finding field.
// ============================================================================

// config.go — checkConfig: EyouCMS credential-file exposure and hardening. It
// flags a readable database.php backup served as text (leaks DB credentials), an
// injected code sink inside the config-loader files that must be pure return
// arrays, a SQL dump/backup archive exposed under the web root, and ThinkPHP
// app_debug left enabled in production. Every package-level identifier here is
// prefixed cfg* (besides checkConfig) to avoid collisions with the sibling
// checker files in this package. Pure, bounded, read-only: a missing or
// unreadable path is "nothing to report", so on a non-EyouCMS host it returns nil.
package eyoucms

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// cfgCredMarkers are the KEY NAMES that identify a DB-config file (database.php
// or one of its backups). Detection counts how many DISTINCT markers appear and
// requires >= 2, so a stray occurrence of one word never trips it. These are the
// quoted key names only — the checker NEVER reads or emits the value beside a key.
var cfgCredMarkers = []string{
	"'hostname'", "\"hostname\"",
	"'database'", "\"database\"",
	"'username'", "\"username\"",
	"'password'", "\"password\"",
	"'hostport'", "\"hostport\"",
}

// cfgBackupNames are the editor/backup/copy filenames a database.php or config.php
// commonly gets left behind as, next to the live file under application/. Served
// as text over HTTP they leak the raw credentials. Kept lexically ordered and
// iterated as a slice for deterministic output.
var cfgBackupNames = []string{
	"config.php.bak",
	"config.php.bak.php",
	"config.php.old",
	"database.bak",
	"database.php.bak",
	"database.php.old",
	"database.php.orig",
	"database.php.save",
	"database.php.swp",
	"database.php.txt",
	"database.php~",
}

// cfgDumpExts are the lower-cased extensions of a DB dump / backup archive that
// must never be reachable under the web root. Matched by exact extension.
var cfgDumpExts = []string{".sql", ".gz", ".zip", ".tar", ".bak"}

// checkConfig inspects the credential/config surface of one EyouCMS site and
// returns findings in a fixed, deterministic order:
//  1. ey_config_backup_exposed — readable database.php/config.php backups,
//  2. ey_config_injection      — a code sink in the config-loader files,
//  3. ey_sql_backup_exposed     — SQL dumps/archives under the web root,
//  4. ey_debug_enabled          — ThinkPHP app_debug enabled in production.
//
// It is a pure, bounded, read-only probe. Credential values are never read past
// their structural markers and never enter a finding (see the redaction block).
func checkConfig(site Site) []Finding {
	var findings []Finding

	// 1) ey_config_backup_exposed — a readable backup of database.php/config.php
	// sitting next to the live file. We read the bytes only to COUNT distinct
	// credential KEY markers (>= 2 => it is a DB-config file); the values are never
	// inspected and the evidence text is a constant.
	for _, name := range cfgBackupNames {
		path := filepath.Join(site.application(), name)
		if !isRegularFile(path) {
			continue
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			continue
		}
		if cfgCountCredMarkers(strings.ToLower(string(b))) < 2 {
			continue
		}
		findings = append(findings, cfgFinding(
			"ey_config_backup_exposed",
			"Readable EyouCMS DB-config backup exposed",
			"a readable backup of database.php served as text leaks DB credentials — delete it or move it outside the web root.",
			model.SevHigh,
			"config_exposure",
			path,
			"readable DB-config backup (credential key markers present, values redacted)",
		))
	}

	// 2) ey_config_injection — application/database.php and config.php must contain
	// ONLY a returned settings array. A code/command sink here is a backdoor planted
	// in the config loader. suspiciousPHPHead returns a CONSTANT reason category
	// (never file bytes), which is the only thing that reaches the evidence.
	for _, path := range []string{site.databasePath(), site.configPath()} {
		if !isRegularFile(path) {
			continue
		}
		b, ok := readFileLimited(path, eyMaxFileRead)
		if !ok {
			continue
		}
		if bad, reason := suspiciousPHPHead(string(b)); bad {
			findings = append(findings, cfgFinding(
				"ey_config_injection",
				"Injected code in EyouCMS config loader",
				"application/database.php and config.php must contain only a returned settings array; executable code here is a backdoor in the config loader.",
				model.SevCritical,
				"backdoor",
				path,
				reason,
			))
		}
	}

	// 3) ey_sql_backup_exposed — a DB dump or backup archive reachable under the web
	// root. Readability is proven by reading exactly ONE byte and discarding it; the
	// dump body is never read, so no data or password hash can reach a finding.
	for _, dir := range []string{site.sqldata(), site.backupDir()} {
		if !isDir(dir) {
			continue
		}
		truncated := walkFiles(dir, maxFilesPerScan, func(path string) {
			ext := strings.ToLower(filepath.Ext(path))
			if !cfgHasExt(ext) {
				return
			}
			// Readability probe: 1 byte, discarded (never stored or emitted).
			if _, ok := readFileLimited(path, 1); !ok {
				return
			}
			findings = append(findings, cfgFinding(
				"ey_sql_backup_exposed",
				"Database dump/backup exposed under EyouCMS web root",
				"SQL dumps under the web root expose all data plus admin password hashes if fetched over HTTP — move backups outside the docroot and block the directory.",
				model.SevHigh,
				"config_exposure",
				path,
				"database dump/backup present under web root (contents not read)",
			))
		})
		if truncated {
			findings = append(findings, coverageFinding("config", dir, filepath.Base(dir)))
		}
	}

	// 4) ey_debug_enabled — ThinkPHP app_debug left true in production leaks file
	// paths, SQL and stack traces. We read config.php only to test the boolean
	// toggles; the evidence is a constant and app_trace is reported as a bare bool.
	if isRegularFile(site.configPath()) {
		if b, ok := readFileLimited(site.configPath(), eyMaxFileRead); ok {
			lower := strings.ToLower(string(b))
			if cfgIsSettingTrue(lower, "app_debug") {
				f := cfgFinding(
					"ey_debug_enabled",
					"ThinkPHP app_debug enabled on EyouCMS site",
					"ThinkPHP app_debug in production leaks file paths, SQL, and stack traces — set it false on a live site.",
					model.SevMedium,
					"config_exposure",
					site.configPath(),
					"app_debug => true",
				)
				f.Data = map[string]any{"app_trace": cfgIsSettingTrue(lower, "app_trace")}
				findings = append(findings, f)
			}
		}
	}

	return findings
}

// cfgCountCredMarkers counts how many DISTINCT cfgCredMarkers key names appear in
// the already lower-cased content. It looks only at key names — never the values.
func cfgCountCredMarkers(lower string) int {
	n := 0
	for _, m := range cfgCredMarkers {
		if strings.Contains(lower, m) {
			n++
		}
	}
	return n
}

// cfgHasExt reports whether ext (already lower-cased) is a known dump/backup
// extension, matched exactly against the cfgDumpExts slice.
func cfgHasExt(ext string) bool {
	for _, e := range cfgDumpExts {
		if ext == e {
			return true
		}
	}
	return false
}

// cfgIsSettingTrue reports whether the already lower-cased PHP config content sets
// key to the literal true, i.e. it contains 'key' => true or "key" => true with
// arbitrary spacing. It normalises by stripping ALL whitespace first (so any run
// of spaces/newlines around => collapses) then does a simple substring test — no
// heavy regex needed. It never inspects any credential value.
func cfgIsSettingTrue(lower, key string) bool {
	compact := strings.Join(strings.Fields(lower), "")
	if strings.Contains(compact, "'"+key+"'=>true") {
		return true
	}
	if strings.Contains(compact, "\""+key+"\"=>true") {
		return true
	}
	return false
}

// cfgFinding builds a "config"-category Finding, wiring Target and the "file"
// entity to path and normalising the evidence text through cfgSnippet. Only
// CONSTANT / derived-marker strings are ever passed as evidence — never file bytes.
func cfgFinding(id, title, detail string, sev model.Severity, attack, path, evidence string) Finding {
	return Finding{
		ID:         id,
		Category:   "config",
		Title:      title,
		Severity:   sev,
		AttackType: attack,
		Target:     path,
		Detail:     detail,
		Evidence:   cfgSnippet(evidence),
		Entities:   map[string]string{"file": path},
	}
}

// cfgSnippet collapses all whitespace to single spaces and rune-caps the result to
// maxEvidenceLen. It must only ever be given constant / derived-marker text; never
// pass file bytes to it (see the redaction block).
func cfgSnippet(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), maxEvidenceLen)
}
