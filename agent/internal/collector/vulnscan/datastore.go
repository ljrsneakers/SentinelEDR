package vulnscan

import (
	"net"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// Relative locations (under root) probed for each datastore's config, in the
// order a stock distro would use. The first readable path wins; the rest are
// ignored so a host with only one variant is scanned exactly once.
var (
	dsRedisConfRelPaths = []string{"etc/redis/redis.conf", "etc/redis.conf"}
	dsMySQLConfRelPaths = []string{"etc/mysql/my.cnf", "etc/my.cnf", "etc/mysql/mysql.conf.d/mysqld.cnf"}
)

// dsRedisWeakPasswords is the set of well-known / default Redis requirepass
// values. Membership is tested against the lowercased password.
var dsRedisWeakPasswords = map[string]bool{
	"foobared": true,
	"password": true,
	"123456":   true,
	"redis":    true,
	"admin":    true,
	"root":     true,
}

// checkDatastores inspects Redis and MySQL server configuration under root for a
// security baseline (no auth, exposed bind, protected-mode off, ...) and returns
// one Finding per weakness. Portable and best-effort: a missing/unreadable
// config is skipped, so a host without these datastores yields nil. It never
// returns an error and never panics.
func checkDatastores(root string) []Finding {
	findings, _ := checkDatastoresComplete(root)
	return findings
}

func checkDatastoresComplete(root string) ([]Finding, bool) {
	var findings []Finding
	redis, redisComplete := dsCheckRedisComplete(root)
	mysql, mysqlComplete := dsCheckMySQLComplete(root)
	findings = append(findings, redis...)
	findings = append(findings, mysql...)
	return findings, redisComplete && mysqlComplete
}

// dsFinding builds a datastore Finding with the invariant fields pre-filled.
// Score is left 0 so the orchestrator derives it from Severity.
func dsFinding(id, title string, sev model.Severity, target, detail, evidence string) Finding {
	return Finding{
		ID:       id,
		Category: "datastore",
		Title:    title,
		Severity: sev,
		Score:    0,
		Target:   target,
		Detail:   detail,
		Evidence: evidence,
	}
}

// dsReadFirst returns the content and absolute path of the first readable file
// among rels (each joined under root). ok is false if none can be read.
func dsReadFirstComplete(root string, rels ...string) (content string, path string, ok, complete bool) {
	complete = true
	for _, rel := range rels {
		p := filepath.Join(root, rel)
		raw, state := vsReadRootedFile(root, p)
		if state == vsOpenMissing {
			continue
		}
		if state != vsOpenOK {
			complete = false
			continue
		}
		return string(raw), p, true, complete
	}
	return "", "", false, complete
}

// --- Redis -----------------------------------------------------------------

// dsRedisConf is the parsed subset of a redis.conf relevant to the baseline.
type dsRedisConf struct {
	requirepassSet bool     // an uncommented requirepass directive appeared
	requirepassVal string   // its (quote-stripped) value from the LAST occurrence; may be empty
	bindPresent    bool     // a bind directive appeared
	bindTokens     []string // address tokens of the LAST bind directive (redis last-wins)
	protectedMode  string   // lowercased value from the LAST occurrence; "yes" when unset
}

// dsCheckRedis reads the first available redis.conf under root and evaluates the
// R1..R4 baseline rules in order. Skips (nil) when no config is readable.
func dsCheckRedisComplete(root string) ([]Finding, bool) {
	content, target, ok, complete := dsReadFirstComplete(root, dsRedisConfRelPaths...)
	if !ok {
		return nil, complete
	}

	conf := dsParseRedis(content)

	hasAuth := conf.requirepassSet && conf.requirepassVal != ""
	bindAbsent := !conf.bindPresent

	tokenExposed := false
	for _, tok := range conf.bindTokens {
		if dsRedisBindExposed(tok) {
			tokenExposed = true
			break
		}
	}
	// dsBindExposed: bind directive absent, or any bind token is all-interfaces.
	dsBindExposed := bindAbsent || tokenExposed
	pmOff := strings.EqualFold(conf.protectedMode, "no")

	var findings []Finding

	// R1: no auth and reachable from the network — the primary DoD check.
	if !hasAuth && (dsBindExposed || pmOff) {
		evidence := "protected-mode no"
		switch {
		case tokenExposed:
			evidence = "network-exposed bind configured"
		case bindAbsent:
			evidence = "bind (absent: listening on all interfaces)"
		}
		findings = append(findings, dsFinding(
			"redis_no_auth_exposed",
			"Redis has no authentication and is network-exposed",
			model.SevCritical,
			target,
			"Redis has no requirepass and is reachable from the network",
			evidence,
		))
	}

	// R2: no auth but loopback-only and protected-mode not disabled.
	if !hasAuth && !dsBindExposed && !pmOff {
		findings = append(findings, dsFinding(
			"redis_no_auth_local",
			"Redis has no authentication (loopback only)",
			model.SevMedium,
			target,
			"Redis has no requirepass (loopback only)",
			"loopback-only bind; requirepass not set",
		))
	}

	// R3: protected-mode explicitly disabled.
	if pmOff {
		findings = append(findings, dsFinding(
			"redis_protected_mode_off",
			"Redis protected-mode is disabled",
			model.SevHigh,
			target,
			"Redis protected-mode is disabled",
			"protected-mode no",
		))
	}

	// R4: requirepass set to a well-known weak value. Never echo the password.
	if hasAuth && dsRedisWeakPasswords[strings.ToLower(conf.requirepassVal)] {
		findings = append(findings, dsFinding(
			"redis_weak_password",
			"Redis password is a well-known weak value",
			model.SevHigh,
			target,
			"Redis requirepass is a well-known weak value",
			"requirepass ****",
		))
	}

	return findings, complete
}

// dsRedisBindExposed reports whether a redis `bind` address token exposes the
// server beyond loopback. The all-interfaces wildcards `*` (IPv4) and `::*`
// (IPv6) and any routable/LAN address (0.0.0.0, ::, or a specific non-loopback
// IP such as 45.9.148.99 or 192.168.1.10) count as exposed; loopback addresses
// (127.0.0.0/8, ::1) do not. A leading '-' — redis' "optional bind" marker, as
// in the default `bind 127.0.0.1 -::1` and the documented all-interfaces example
// `bind * -::*` — is stripped FIRST, before both the wildcard and the IP test, so
// an optional wildcard such as `-*` or `-::*` is recognised as exposed rather than
// silently slipping through the wildcard check with its marker still attached. A
// token that is neither a wildcard nor a valid IP is treated conservatively as NOT
// exposed so a malformed line can never manufacture a critical finding.
func dsRedisBindExposed(tok string) bool {
	tok = strings.TrimPrefix(tok, "-") // drop the optional-bind marker before any test
	if tok == "*" || tok == "::*" {
		return true // all-interfaces wildcard (IPv4 / IPv6)
	}
	ip := net.ParseIP(tok)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback()
}

// dsParseRedis parses line-based `directive value...` redis.conf content.
// Directives are case-insensitive; blank and '#'-comment lines are skipped.
// The LAST occurrence of requirepass / bind / protected-mode wins, matching
// redis-server's own config loader: it applies directives top-to-bottom and a
// repeated directive overwrites the earlier value (each `bind` line replaces the
// prior address set). A config hardened near the top and loosened further down
// therefore RUNS loosened, and must be scored on its effective (last) state — a
// first-wins reader would score the safe top line and miss a real exposure
// re-enabled below it (or, symmetrically, fire on a top line that a later line
// already tightened).
func dsParseRedis(content string) dsRedisConf {
	var conf dsRedisConf

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		fields := strings.Fields(trimmed)
		directive := strings.ToLower(fields[0])
		// Remainder after the first token, whitespace-trimmed.
		rest := strings.TrimSpace(trimmed[len(fields[0]):])

		switch directive {
		case "requirepass":
			conf.requirepassSet = true
			conf.requirepassVal = dsTrimQuotes(rest)
		case "bind":
			conf.bindPresent = true
			conf.bindTokens = fields[1:]
		case "protected-mode":
			// Guard rest != "" so a malformed bare `protected-mode` line neither
			// panics on Fields(rest)[0] nor clobbers a prior valid value.
			if rest != "" {
				conf.protectedMode = strings.ToLower(strings.Fields(rest)[0])
			}
		}
	}

	// protected-mode defaults to "yes" when unset.
	if conf.protectedMode == "" {
		conf.protectedMode = "yes"
	}
	return conf
}

// dsTrimQuotes strips one pair of surrounding quotes from s. redis-server's
// sdssplitargs strips BOTH single- and double-quoted config values, so
// `requirepass 'foobared'` and `requirepass "foobared"` both yield foobared —
// and both must be matched against the weak-password set.
func dsTrimQuotes(s string) string {
	if len(s) >= 2 {
		if (strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"")) ||
			(strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'")) {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// --- MySQL -----------------------------------------------------------------

// dsMySQLConf is the parsed subset of a my.cnf relevant to the baseline.
type dsMySQLConf struct {
	values map[string]string // key(lower) -> value, last occurrence wins
	flags  map[string]bool   // key(lower) present as a bare flag (no '=')
}

// dsCheckMySQL reads the effective my.cnf under root (base file plus any
// !include / !includedir drop-ins) and evaluates the M1..M3 baseline rules in
// order. Skips (nil) when no config is readable.
func dsCheckMySQLComplete(root string) ([]Finding, bool) {
	conf, target, ok, complete := dsLoadMySQLComplete(root)
	if !ok {
		return nil, complete
	}

	var findings []Finding

	// M1: authentication disabled via skip-grant-tables (flag or truthy value).
	if conf.flags["skip-grant-tables"] || dsTruthy(conf.values["skip-grant-tables"]) {
		findings = append(findings, dsFinding(
			"mysql_skip_grant_tables",
			"MySQL authentication is disabled (skip-grant-tables)",
			model.SevCritical,
			target,
			"MySQL started with authentication disabled (skip-grant-tables)",
			"skip-grant-tables",
		))
	}

	// M2: bind-address exposes the server on all interfaces.
	if v, present := conf.values["bind-address"]; present && dsMySQLBindExposed(v) {
		findings = append(findings, dsFinding(
			"mysql_bind_all",
			"MySQL is bound to all interfaces",
			model.SevMedium,
			target,
			"MySQL bind-address exposes the server on all interfaces",
			"bind-address exposes all interfaces",
		))
	}

	// M3: local-infile enabled (LOAD DATA LOCAL abuse vector). Read both maps
	// like M1: a bare `local-infile` line (no '=') is a valid option-file form
	// that mysqld treats as --local-infile, enabling the boolean sysvar exactly
	// as `local-infile=1` does. The parser routes that value-less line to
	// conf.flags, so a values-only check silently missed the enabled server.
	if conf.flags["local-infile"] || dsTruthy(conf.values["local-infile"]) {
		findings = append(findings, dsFinding(
			"mysql_local_infile",
			"MySQL local-infile is enabled",
			model.SevMedium,
			target,
			"MySQL local-infile enabled (LOAD DATA LOCAL abuse vector)",
			"local-infile enabled",
		))
	}

	return findings, complete
}

// dsMySQLBindExposed reports whether a bind-address value binds MySQL to ALL
// interfaces. It preserves the original all-interfaces-only semantics — a
// specific LAN/routable bind such as 192.168.1.10 is intentional and NOT
// flagged — while handling the value forms the earlier exact-match switch
// missed:
//   - mysqld 8.0.13+ accepts a comma-separated address list (e.g.
//     "127.0.0.1,::"); the value is exposed if ANY token is a wildcard;
//   - values may be wrapped in quotes, which mysqld's parser strips;
//   - `*`, `0.0.0.0`, and `::` are all all-interfaces wildcards (0.0.0.0 and ::
//     being the IPv4/IPv6 unspecified addresses, matched via IsUnspecified so
//     variant spellings like 0:0:0:0:0:0:0:0 are covered too).
//
// A token that is neither `*` nor a parseable IP (e.g. a hostname) is treated as
// NOT all-interfaces, so a name we cannot resolve offline never manufactures a
// finding. This is pure string/net parsing — no regexp — consistent with the
// no-regexp invariant scoped to the vulnscan lexical scanners.
func dsMySQLBindExposed(v string) bool {
	for _, tok := range strings.Split(v, ",") {
		tok = strings.TrimSpace(dsTrimQuotes(strings.TrimSpace(tok)))
		if tok == "*" {
			return true // IPv4+IPv6 all-interfaces wildcard
		}
		if ip := net.ParseIP(tok); ip != nil && ip.IsUnspecified() {
			return true // 0.0.0.0 or ::
		}
	}
	return false
}

// dsMySQLMaxIncludeFiles bounds both how many included option files dsLoadMySQL
// reads and how many the builder accumulates, guarding against a pathological
// !includedir directory (or a my.cnf packed with !includedir lines) from
// growing an unbounded path list before the read cap ever applies.
const dsMySQLMaxIncludeFiles = 256

// dsLoadMySQL reads the first available my.cnf under root and follows its
// !include / !includedir directives (one level, bounded, sorted), merging every
// option line into one dsMySQLConf with last-occurrence-wins (base fed before
// includes, so drop-ins override the base). This mirrors the stock Debian/Ubuntu
// layout where /etc/mysql/my.cnf is only an !includedir stub and the real
// [mysqld] settings live in mysql.conf.d / mariadb.conf.d — a reader that stops
// at the first readable file would see the empty stub and miss them, and a
// first-wins reader would let a safe base directive mask a loosened drop-in.
// target is the base file path (the scan's entry point); ok is false if no base
// file is readable.
func dsLoadMySQLComplete(root string) (dsMySQLConf, string, bool, bool) {
	content, target, ok, complete := dsReadFirstComplete(root, dsMySQLConfRelPaths...)
	if !ok {
		return dsMySQLConf{}, "", false, complete
	}
	conf := dsMySQLConf{
		values: make(map[string]string),
		flags:  make(map[string]bool),
	}
	// Base file first, then its includes: with last-wins parsing a drop-in
	// overrides the base, matching mysqld for the stock stub layout (my.cnf is an
	// !includedir stub) and for settings written BEFORE the includedir line. The
	// only unmodelled edge — base settings written AFTER an !includedir, which
	// mysqld would let win over the drop-ins — is deliberately not interleaved
	// (rare, non-standard) and treated as include-wins here.
	dsParseMySQLInto(&conf, content)
	read := 0
	includes, includesComplete := dsMySQLIncludeFilesComplete(root, content)
	complete = complete && includesComplete
	for _, inc := range includes {
		if read >= dsMySQLMaxIncludeFiles {
			complete = false
			break
		}
		raw, state := vsReadRootedFile(root, inc)
		if state != vsOpenOK {
			complete = false
			continue
		}
		read++
		dsParseMySQLInto(&conf, string(raw))
	}
	return conf, target, true, complete
}

// dsMySQLIncludeFiles resolves the !include / !includedir directives in content
// to a list of option-file paths under root. !include names a single file;
// !includedir names a directory whose *.cnf files are read in sorted order.
// The rooted directory reader rejects symlinks and special files. This does
// not recurse into includes of includes: one level covers every real layout and
// keeps the traversal bounded.
//
// Two bounds keep a crafted my.cnf from turning this into a self-inflicted DoS,
// mirroring the sshd Include path's visited-set-plus-cap strategy:
//   - The accumulated list is capped at dsMySQLMaxIncludeFiles. The read loop in
//     dsLoadMySQLComplete ignores anything past that budget anyway, so a my.cnf
//     packed with !includedir lines (each dir holding up to vsMaxDirEntries *.cnf
//     names) must not be allowed to build a multi-gigabyte path slice before the
//     read cap applies. Hitting the cap truncates enumeration and reports the
//     scan incomplete, matching the read loop's own over-budget signal.
//   - A seenDir set reads each distinct directory at most once, so the same
//     !includedir line repeated thousands of times costs one readdir, not one per
//     repeat. (Repeated single-file !include and repeated distinct dirs remain
//     bounded by the file-count cap above.)
func dsMySQLIncludeFilesComplete(root, content string) ([]string, bool) {
	var files []string
	complete := true
	seenDir := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(dsStripMySQLComment(line))
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "!includedir"):
			arg := strings.TrimSpace(trimmed[len("!includedir"):])
			if arg == "" {
				continue
			}
			dir, resolved := dsResolveUnderRootSafe(root, arg)
			if !resolved {
				complete = false
				continue
			}
			if seenDir[dir] {
				continue // a directory already scanned: never re-read it
			}
			seenDir[dir] = true
			names, state := vsReadRootedDirNames(root, dir)
			if state != vsOpenOK {
				complete = false
				continue
			}
			for _, name := range names {
				if !strings.HasSuffix(name, ".cnf") {
					continue
				}
				if len(files) >= dsMySQLMaxIncludeFiles {
					return files, false // include budget exhausted: enumeration truncated
				}
				files = append(files, filepath.Join(dir, name))
			}
		case strings.HasPrefix(lower, "!include"):
			arg := strings.TrimSpace(trimmed[len("!include"):])
			if arg == "" {
				continue
			}
			path, resolved := dsResolveUnderRootSafe(root, arg)
			if !resolved {
				complete = false
				continue
			}
			if len(files) >= dsMySQLMaxIncludeFiles {
				return files, false // include budget exhausted: enumeration truncated
			}
			files = append(files, path)
		}
	}
	return files, complete
}

// dsResolveUnderRoot maps an option-file path taken from a my.cnf include
// directive to its real location under root. Both absolute (as written in the
// config) and relative paths are re-anchored under root.
func dsResolveUnderRootSafe(root, p string) (string, bool) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", false
	}
	p = dsTrimQuotes(strings.TrimSpace(p))
	p = strings.Trim(filepath.ToSlash(p), "/")
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	path := filepath.Join(root, filepath.FromSlash(p))
	if _, ok := vsRootRelative(root, path); !ok {
		return "", false
	}
	return path, true
}

// dsParseMySQL parses ini-ish my.cnf content into a fresh dsMySQLConf. It is a
// thin wrapper over dsParseMySQLInto for the single-blob case.
func dsParseMySQL(content string) dsMySQLConf {
	conf := dsMySQLConf{
		values: make(map[string]string),
		flags:  make(map[string]bool),
	}
	dsParseMySQLInto(&conf, content)
	return conf
}

// dsParseMySQLInto merges the option lines of content into conf. Section headers
// ([name]), blank lines, '#'/';' comments, and !include / !includedir directives
// are skipped. `key = value` lines split on the first '='; bare lines are flags.
// Option names are canonicalized (lowercased, '_'->'-') and an unquoted
// end-of-line '#' comment is stripped from each line, both matching mysqld's own
// parsing. The LAST occurrence of a key wins (mysqld overwrites on repeat), so
// callers feed the base file BEFORE its includes and drop-ins override the base.
func dsParseMySQLInto(conf *dsMySQLConf, content string) {
	for _, line := range strings.Split(content, "\n") {
		// mysqld strips an unquoted end-of-line '#' comment from each option line
		// (mysys/my_default.cc:remove_end_comment). A mid-line ';' is NOT a
		// comment there, so it is preserved. A line that is only a comment
		// collapses to empty and is skipped below.
		trimmed := strings.TrimSpace(dsStripMySQLComment(line))
		if trimmed == "" ||
			strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, ";") ||
			strings.HasPrefix(trimmed, "[") ||
			strings.HasPrefix(trimmed, "!") {
			continue
		}

		if i := strings.Index(trimmed, "="); i >= 0 {
			key := dsCanonMySQLKey(trimmed[:i])
			if key == "" {
				continue
			}
			// Last occurrence wins: mysqld applies options top-to-bottom and a
			// repeated key overwrites the earlier value, so callers feed the base
			// file BEFORE its includes and a drop-in override lands last (see
			// dsLoadMySQLComplete). A first-wins reader would keep a base-file
			// bind-address=127.0.0.1 and miss a conf.d/*.cnf that re-binds
			// 0.0.0.0.
			conf.values[key] = strings.TrimSpace(trimmed[i+1:])
			continue
		}

		// Bare flag line, e.g. `skip-grant-tables`.
		conf.flags[dsCanonMySQLKey(trimmed)] = true
	}
}

// dsCanonMySQLKey canonicalizes a MySQL option name: lowercased with '_'
// mapped to '-'. mysqld's getopt treats underscores and dashes as
// interchangeable (skip_grant_tables == skip-grant-tables, bind_address ==
// bind-address, local_infile == local-infile), so the baseline rules key on the
// dash form and every writer variant maps onto it.
func dsCanonMySQLKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
}

// dsStripMySQLComment truncates line at the first unquoted '#', mirroring how
// mysqld removes an end-of-line comment from an option value. Single and double
// quotes both suppress a '#'; the quote characters themselves are left in place
// (value quote-stripping, where relevant, happens elsewhere).
func dsStripMySQLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#':
			return line[:i]
		}
	}
	return line
}

// dsTruthy reports whether an ini value denotes an enabled boolean.
func dsTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "on", "true":
		return true
	}
	return false
}
