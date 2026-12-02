package vulnscan

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// sshdConfigRelPath is the location of the sshd configuration relative to root.
const sshdConfigRelPath = "etc/ssh/sshd_config"

// sshdMaxAuthTriesThreshold is the largest MaxAuthTries value considered safe.
// Anything strictly greater than this weakens brute-force resistance.
const sshdMaxAuthTriesThreshold = 6

// sshdMaxIncludeDepth bounds Include nesting and sshdMaxIncludeFiles bounds the
// total number of drop-in files read while expanding includes. Both guard
// against a pathological or cyclic sshd_config.d layout; sshd itself caps
// include depth similarly.
const (
	sshdMaxIncludeDepth = 8
	sshdMaxIncludeFiles = 256
)

// checkSSHD inspects the SSH daemon configuration under root/etc/ssh/sshd_config
// for a hardening baseline and returns one Finding per weakness. Portable and
// best-effort: a missing/unreadable config yields nil. It never returns an
// error and never panics.
func checkSSHD(root string) []Finding {
	findings, _ := checkSSHDComplete(root)
	return findings
}

func checkSSHDComplete(root string) ([]Finding, bool) {
	target := filepath.Join(root, sshdConfigRelPath)

	raw, state := vsReadRootedFile(root, target)
	if state == vsOpenMissing {
		return nil, true
	}
	if state != vsOpenOK {
		return nil, false
	}

	// Assemble the effective configuration: the main file plus any Include'd
	// drop-ins. Stock Ubuntu 22.04+/Debian 12 ship an early
	// `Include /etc/ssh/sshd_config.d/*.conf` and keep real settings there, so a
	// scanner that reads only the main file misses them. First occurrence of a
	// keyword wins, exactly as sshd resolves it.
	directives := make(map[string]string)
	complete := sshdMergeIntoComplete(directives, root, string(raw), 0, map[string]bool{target: true})

	// mk builds a Finding with the invariant fields already filled in.
	mk := func(id, title string, sev model.Severity, detail, evidence string) Finding {
		return Finding{
			ID:       id,
			Category: "ssh",
			Title:    title,
			Severity: sev,
			Score:    0, // orchestrator derives score from Severity
			Target:   target,
			Detail:   detail,
			Evidence: evidence,
		}
	}

	var findings []Finding

	// Rule 1: direct root login.
	if v, ok := directives["permitrootlogin"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_permit_root_login",
			"SSH permits direct root login",
			model.SevHigh,
			"SSH permits direct root login",
			"PermitRootLogin yes",
		))
	}

	// Rule 2: empty passwords.
	if v, ok := directives["permitemptypasswords"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_permit_empty_passwords",
			"SSH permits empty passwords",
			model.SevCritical,
			"SSH permits empty passwords",
			"PermitEmptyPasswords yes",
		))
	}

	// Rule 3: password authentication enabled.
	if v, ok := directives["passwordauthentication"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_password_auth",
			"SSH password authentication enabled",
			model.SevMedium,
			"Password authentication enabled (prefer key-based auth)",
			"PasswordAuthentication yes",
		))
	}

	// Rule 4: legacy protocol v1.
	if v, ok := directives["protocol"]; ok && sshdHasProtocol1(v) {
		findings = append(findings, mk(
			"sshd_protocol_1",
			"Legacy SSH protocol v1 enabled",
			model.SevHigh,
			"Legacy SSH protocol v1 enabled",
			"Protocol includes version 1",
		))
	}

	// Rule 5: gateway ports.
	if v, ok := directives["gatewayports"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_gateway_ports",
			"SSH GatewayPorts enabled",
			model.SevMedium,
			"GatewayPorts allows remote port forwarding tunnels",
			"GatewayPorts yes",
		))
	}

	// Rule 6: X11 forwarding.
	if v, ok := directives["x11forwarding"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_x11_forwarding",
			"SSH X11 forwarding enabled",
			model.SevLow,
			"X11 forwarding enabled (added attack surface)",
			"X11Forwarding yes",
		))
	}

	// Rule 7: user environment.
	if v, ok := directives["permituserenvironment"]; ok && strings.EqualFold(v, "yes") {
		findings = append(findings, mk(
			"sshd_permit_user_environment",
			"SSH PermitUserEnvironment enabled",
			model.SevLow,
			"PermitUserEnvironment can aid persistence/priv-esc",
			"PermitUserEnvironment yes",
		))
	}

	// Rule 8: high MaxAuthTries.
	if v, ok := directives["maxauthtries"]; ok {
		if n, convErr := strconv.Atoi(strings.TrimSpace(v)); convErr == nil && n > sshdMaxAuthTriesThreshold {
			findings = append(findings, mk(
				"sshd_max_auth_tries",
				"SSH MaxAuthTries is high",
				model.SevLow,
				"MaxAuthTries is high, weakening brute-force resistance",
				"MaxAuthTries exceeds safe threshold",
			))
		}
	}

	return findings, complete
}

// sshdMergeInto parses one sshd_config blob into directives (lowercased keyword
// -> first-seen value) and expands Include directives inline, mirroring how sshd
// assembles the effective configuration. Because the first occurrence of a
// keyword wins, a keyword set before an Include beats a drop-in, and a drop-in
// pulled in by an Include beats a later line in the parent — both matching sshd.
// Blank lines and comment lines (first non-space char '#') are skipped. Match
// blocks are not interpreted; all lines are treated as global.
func sshdMergeIntoComplete(directives map[string]string, root, content string, depth int, visited map[string]bool) bool {
	complete := true
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		key, value, ok := sshdSplitDirective(trimmed)
		if !ok {
			// A keyword with no value carries nothing to evaluate.
			continue
		}

		if key == "include" {
			// Expand the drop-in(s) at this point, so their directives take the
			// position of the Include line for first-occurrence-wins.
			if depth < sshdMaxIncludeDepth {
				complete = sshdExpandIncludeComplete(directives, root, value, depth, visited) && complete
			} else {
				complete = false
			}
			continue
		}

		if _, seen := directives[key]; seen {
			// First occurrence wins.
			continue
		}
		directives[key] = value
	}
	return complete
}

// sshdSplitDirective splits a config line into a lowercased keyword and the
// remainder value. sshd's keyword/value delimiter set is whitespace plus one
// optional '=', so `PermitRootLogin yes`, `PermitRootLogin=yes`, and
// `PermitRootLogin = yes` all parse to keyword=permitrootlogin, value=yes. ok is
// false when the line carries no keyword or no value (nothing to evaluate).
//
// sshd's argument tokenizer (argv_split) strips a pair of surrounding double
// quotes from an argument, so `PermitRootLogin "yes"` is read by sshd as the
// single arg yes and enables root login. A reader that compared the raw `"yes"`
// (quotes intact) against "yes" would fail the match and go blind to that
// (valid) hardening violation, so strip one surrounding double-quote pair here
// to mirror sshd. Only a single-token value is unquoted — that covers every
// boolean/numeric directive the baseline evaluates; multi-token quoted lists
// (Ciphers, AllowUsers) are not among the checked rules.
func sshdSplitDirective(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, " \t=")
	if i <= 0 {
		// No delimiter (bare keyword) or a line that begins with the delimiter.
		return "", "", false
	}
	key = strings.ToLower(line[:i])
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	value = strings.TrimSpace(rest)
	value = sshdUnquote(value)
	if value == "" {
		return "", "", false
	}
	return key, value, true
}

// sshdUnquote removes one pair of surrounding double quotes from a single-token
// sshd argument, mirroring argv_split. A value that is not wrapped in a matching
// pair (or that contains an interior space once unwrapped) is returned
// unchanged, so only the simple quoted-scalar case (e.g. "yes", "10") is
// affected — exactly the forms the baseline's boolean/numeric rules read.
func sshdUnquote(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		inner := value[1 : len(value)-1]
		if !strings.ContainsAny(inner, " \t") {
			return inner
		}
	}
	return value
}

// sshdExpandInclude resolves an Include directive's glob pattern(s) and merges
// each matched drop-in file into directives at the point of the Include. Absolute
// patterns (as written in the config) are re-anchored under root; relative
// patterns resolve under root/etc/ssh, matching sshd's ConfigDir. Matches are
// processed in lexical order (as sshd does); the visited set and file cap prevent
// cycles and runaway. It is strictly read-only.
func sshdExpandIncludeComplete(directives map[string]string, root, patterns string, depth int, visited map[string]bool) bool {
	complete := true
	for _, pat := range strings.Fields(patterns) {
		pat = strings.Trim(pat, "\"")
		if pat == "" {
			continue
		}
		glob, ok := sshdRootedPattern(root, pat)
		if !ok {
			complete = false
			continue
		}
		if !sshdPatternPrefixSafe(root, glob) {
			complete = false
			continue
		}
		matches, err := filepath.Glob(glob)
		if err != nil {
			complete = false
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if visited[m] {
				continue
			}
			if len(visited) >= sshdMaxIncludeFiles {
				return false
			}
			visited[m] = true
			raw, state := vsReadRootedFile(root, m)
			if state != vsOpenOK {
				complete = false
				continue
			}
			complete = sshdMergeIntoComplete(directives, root, string(raw), depth+1, visited) && complete
		}
	}
	return complete
}

func sshdRootedPattern(root, pattern string) (string, bool) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", false
	}
	pattern = filepath.ToSlash(pattern)
	for _, part := range strings.Split(pattern, "/") {
		if part == ".." {
			return "", false
		}
	}
	pattern = strings.TrimPrefix(pattern, "/")
	base := root
	if !strings.HasPrefix(filepath.ToSlash(filepath.FromSlash(pattern)), "etc/ssh/") && !strings.HasPrefix(filepath.ToSlash(pattern), "etc/ssh/") {
		base = filepath.Join(root, "etc/ssh")
	}
	glob := filepath.Join(base, filepath.FromSlash(pattern))
	rel, err := filepath.Rel(root, glob)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return glob, true
}

func sshdPatternPrefixSafe(root, glob string) bool {
	prefix := glob
	if i := strings.IndexAny(prefix, "*[?"); i >= 0 {
		prefix = prefix[:i]
	}
	prefix = strings.TrimRight(prefix, string(filepath.Separator))
	if prefix == root {
		return true
	}
	f, state := vsOpenRootedObject(root, prefix, true)
	if state == vsOpenMissing {
		return true
	}
	if state != vsOpenOK {
		return false
	}
	_ = f.Close()
	return true
}

// sshdHasProtocol1 reports whether a Protocol directive value enables protocol
// version 1. The value may list multiple versions separated by commas or
// whitespace (e.g. "2,1" or "1 2").
func sshdHasProtocol1(value string) bool {
	for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		if tok == "1" {
			return true
		}
	}
	return false
}
