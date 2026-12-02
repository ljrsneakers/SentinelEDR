package wordpress

// extensions.go — checkExtensions: WordPress stealth-persistence spots.
//
// The checks here target the places WordPress runs attacker code *without* the
// code ever appearing in the admin plugin list, so an operator staring at the
// dashboard never sees it:
//   - mu-plugins ("must-use"): WordPress auto-loads every top-level .php in
//     wp-content/mu-plugins on every request and never lists them in the UI.
//   - drop-ins: a fixed set of files placed directly in wp-content/ that core
//     auto-includes (object-cache.php, advanced-cache.php, db.php, ...). Also
//     invisible to the plugins screen.
//   - a theme's functions.php: executed on every page load of the active theme.
//   - rogue-admin code: PHP that programmatically mints or hides an administrator
//     account — the persistence payload these spots usually carry.
//
// Every check is a bounded, read-only, best-effort probe: a missing directory or
// unreadable file is "nothing to report" (nil), never an error, panic, or log.
// Identifiers here are prefixed ext* so the four checker files never collide.

import (
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// extCategory is the grouping every extension finding carries (frozen contract).
const extCategory = "extension"

// extDropInNames are WordPress "drop-in" files: dropped directly into wp-content/
// (top level), core auto-includes each one if present, and none of them show up
// in the plugins admin screen — so a payload here auto-executes yet stays hidden.
var extDropInNames = []string{
	"object-cache.php",    // persistent object cache backend
	"advanced-cache.php",  // page-cache pre-loader
	"db.php",              // custom wpdb / database drop-in
	"sunrise.php",         // multisite domain-mapping bootstrap
	"maintenance.php",     // maintenance-mode screen
	"wp-cache-config.php", // WP Super Cache config include
}

// extAdminSinks are the WordPress user-provisioning/update calls a backdoor uses
// to mint or elevate an account programmatically (as opposed to through the admin
// UI). wp_update_user is included because setting 'role'=>'administrator' on an
// existing user is an equally common elevation-to-admin persistence technique.
var extAdminSinks = []string{"wp_insert_user(", "wp_create_user(", "wp_update_user("}

// checkExtensions scans the stealth-persistence spots of one install and returns a
// Finding per problem. It aggregates four independent, bounded sweeps; each sweep
// degrades to nil on a missing directory, so a non-WordPress tree yields nil.
func checkExtensions(site Site) []Finding {
	var findings []Finding
	findings = append(findings, extCheckMuPlugins(site)...)
	findings = append(findings, extCheckDropIns(site)...)
	findings = append(findings, extCheckThemeFunctions(site)...)
	findings = append(findings, extCheckPluginTop(site)...)
	return findings
}

// extCheckMuPlugins walks wp-content/mu-plugins for PHP and flags any file whose
// head carries an injection/webshell marker. mu-plugins auto-load on every request
// and never appear in the plugins screen, so obfuscated code here is a backdoor.
// The rogue-admin sweep also runs so admin-creation code in a mu-plugin is caught.
func extCheckMuPlugins(site Site) []Finding {
	dir := site.muPlugins()
	if !isDir(dir) {
		return nil
	}
	var out []Finding
	walkFiles(dir, maxFilesPerScan, func(path string) {
		if !isPHPFile(filepath.Base(path)) {
			return
		}
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			return
		}
		content := string(b)
		if bad, reason := suspiciousPHPHead(content); bad {
			out = append(out, extFinding(
				"muplugin_backdoor",
				"Stealth mu-plugin backdoor",
				"Obfuscated/injected PHP in an auto-loading must-use plugin that never appears in the admin plugin list.",
				model.SevCritical, "backdoor", path, reason))
		}
		if hit, why := extHiddenAdminMarkers(strings.ToLower(content)); hit {
			out = append(out, extHiddenAdminFinding(path, why))
		}
	})
	return out
}

// extCheckDropIns inspects each known drop-in that exists at the top level of
// wp-content/. Core auto-includes these regardless of the plugin UI, so a drop-in
// carrying an injection marker OR rogue-admin code is a stealth backdoor. When the
// rogue-admin code fires, hidden_admin_code is also emitted (different ID).
func extCheckDropIns(site Site) []Finding {
	dir := site.wpContent()
	if !isDir(dir) {
		return nil
	}
	var out []Finding
	for _, name := range extDropInNames {
		path := filepath.Join(dir, name)
		if !isRegularFile(path) {
			continue
		}
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			continue
		}
		content := string(b)
		bad, reason := suspiciousPHPHead(content)
		hit, why := extHiddenAdminMarkers(strings.ToLower(content))
		if bad || hit {
			evidence := reason
			if evidence == "" {
				evidence = why
			}
			out = append(out, extFinding(
				"dropin_backdoor",
				"Malicious wp-content drop-in",
				"An auto-included wp-content drop-in carries backdoor or rogue-admin code and bypasses the plugin UI.",
				model.SevCritical, "backdoor", path, evidence))
		}
		if hit {
			out = append(out, extHiddenAdminFinding(path, why))
		}
	}
	return out
}

// extCheckThemeFunctions walks wp-content/themes but only inspects files named
// functions.php (in any theme subdirectory). functions.php runs on every page load
// of its theme, so an injection marker there is persistence. The rogue-admin sweep
// also runs so admin-creation code in a theme is caught.
func extCheckThemeFunctions(site Site) []Finding {
	dir := site.themes()
	if !isDir(dir) {
		return nil
	}
	var out []Finding
	walkFiles(dir, maxFilesPerScan, func(path string) {
		if !strings.EqualFold(filepath.Base(path), "functions.php") {
			return
		}
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			return
		}
		content := string(b)
		if bad, reason := suspiciousPHPHead(content); bad {
			out = append(out, extFinding(
				"theme_functions_injection",
				"Theme functions.php injection",
				"Injected code in a theme functions.php executes on every page load of the theme.",
				model.SevHigh, "webshell", path, reason))
		}
		if hit, why := extHiddenAdminMarkers(strings.ToLower(content)); hit {
			out = append(out, extHiddenAdminFinding(path, why))
		}
	})
	return out
}

// extCheckPluginTop extends only the rogue-admin sweep to the top-level plugin
// entry files (a PHP file directly in wp-content/plugins/, or the top-level file
// of a single plugin folder — plugins/<name>/<file>.php). Regular plugins DO show
// in the admin UI, so the backdoor/injection checks do not apply here; but a plugin
// that programmatically creates or hides an administrator is still persistence.
// Deeper vendor/library trees are left to the generic webshell scanner.
func extCheckPluginTop(site Site) []Finding {
	dir := site.plugins()
	if !isDir(dir) {
		return nil
	}
	var out []Finding
	walkFiles(dir, maxFilesPerScan, func(path string) {
		if !isPHPFile(filepath.Base(path)) {
			return
		}
		// Only entry-level files: depth 1 (plugins/x.php) or depth 2
		// (plugins/name/x.php). depthUnder(dir, dir)==0, a direct child file ==1.
		if depthUnder(dir, path) > 2 {
			return
		}
		b, ok := readFileLimited(path, wpMaxFileRead)
		if !ok {
			return
		}
		if hit, why := extHiddenAdminMarkers(strings.ToLower(string(b))); hit {
			out = append(out, extHiddenAdminFinding(path, why))
		}
	})
	return out
}

// extHiddenAdminMarkers reports whether lower-cased PHP contains code that
// programmatically creates an administrator or hides a user from the admin list —
// a stealth backdoor account. It returns (true, patternReason) on the first match.
// The reason DESCRIBES the pattern; it never contains a credential value, so the
// emitted evidence can never leak a password or hash. Purely lexical.
func extHiddenAdminMarkers(lower string) (bool, string) {
	// 1) A user provisioning/update call that assigns the administrator ROLE. The
	//    match requires the role VALUE to be administrator (role=>administrator,
	//    whitespace/quote-insensitive) — the mere presence of a 'role' key (any
	//    value) or the word "administrator" somewhere in the file is NOT enough, or
	//    every benign wp_insert_user(array('role'=>'subscriber')) would false-alarm.
	if containsAny(lower, extAdminSinks) && extAssignsAdminRole(lower) {
		return true, "wp_insert_user/wp_create_user/wp_update_user assigning the administrator role"
	}
	// 2) Direct role assignment to administrator on an existing user object.
	if containsAny(lower, []string{
		"set_role('administrator')", "set_role(\"administrator\")",
		"set_role( 'administrator'", "set_role( \"administrator\"",
	}) {
		return true, "set_role('administrator') privilege escalation"
	}
	// 3) Defining or granting an administrator-capable role / capability.
	if strings.Contains(lower, "add_role(") &&
		containsAny(lower, []string{"administrator", "manage_options"}) {
		return true, "add_role granting administrator capabilities"
	}
	if strings.Contains(lower, "->add_cap(") &&
		containsAny(lower, []string{"administrator", "manage_options"}) {
		return true, "add_cap granting administrator capabilities"
	}
	// 4) Hiding a specific account from the admin user list: a query-altering hook
	//    that filters a user_login out of the listing (the "hide my admin" trick).
	if (strings.Contains(lower, "pre_user_query") || strings.Contains(lower, "users_list_table")) &&
		strings.Contains(lower, "user_login") &&
		containsAny(lower, []string{"not in", "!=", "<>"}) {
		return true, "pre_user_query filter hiding a user_login from listings"
	}
	return false, ""
}

// extAssignsAdminRole reports whether the (lower-cased) content assigns the
// administrator role via an array argument — 'role' => 'administrator' — tolerant
// of whitespace and quote style. Stripping spaces and quotes collapses every
// spacing/quoting variant to the canonical "role=>administrator" token, so this
// is the precise signal Rule 1 needs: a bare 'role' key of any value, or the word
// "administrator" appearing elsewhere (a comment, a capability note, a
// translation string), is NOT sufficient on its own. Reuses cfgStripSpaceQuotes
// (same package); it drops exactly the whitespace and quote runes.
func extAssignsAdminRole(lower string) bool {
	return strings.Contains(cfgStripSpaceQuotes(lower), "role=>administrator")
}

// extHiddenAdminFinding builds the shared hidden_admin_code finding. Kept separate
// so mu-plugins, drop-ins, theme functions.php and plugin entry files all emit it
// identically. AttackType "rogue_account" is a center-mapped key (→ persistence).
func extHiddenAdminFinding(path, reason string) Finding {
	return extFinding(
		"hidden_admin_code",
		"Hidden-admin creation code",
		"PHP that programmatically creates or hides an administrator account (stealth persistence).",
		model.SevCritical, "rogue_account", path, reason)
}

// extFinding assembles an extension Finding with the frozen-contract fields set:
// Category "extension", Target and Entities["file"] both the offending path, and a
// short, newline-stripped, length-capped evidence snippet.
func extFinding(id, title, detail string, sev model.Severity, attack, path, evidence string) Finding {
	return Finding{
		ID:         id,
		Category:   extCategory,
		Title:      title,
		Severity:   sev,
		AttackType: attack,
		Target:     path,
		Detail:     detail,
		Evidence:   extSnippet(evidence),
		Entities:   map[string]string{"file": path},
	}
}

// extSnippet normalises an evidence string: collapse all whitespace (including
// newlines) to single spaces, trim, then rune-cap to maxEvidenceLen.
func extSnippet(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), maxEvidenceLen)
}
