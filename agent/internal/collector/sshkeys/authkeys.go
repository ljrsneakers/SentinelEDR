package sshkeys

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/model"
)

// akMaxRead bounds how much of an authorized_keys / sshd_config / passwd file we
// read. These files are tiny; capping avoids an unbounded read if root points at
// something huge or hostile (this is a read-only scanner that must not DoS
// itself).
const akMaxRead = 1 << 20

// akMaxUserLen rune-caps a passwd username before it enters a finding's Detail
// (Message) and Entities["user"]. /etc/passwd field 0 is read raw up to akMaxRead
// (1 MiB), so a root-level attacker (or hostile scan root) can pad it far past the
// center's per-field finding read caps (Message 65536, entity value 8192 bytes),
// fail-closing the tenant's entire findings list. These are High-severity SSH
// backdoor findings, so the padding doubles as anti-forensics. u.name is left
// intact at the parse site because it feeds AuthorizedKeysFile %u path expansion;
// only the display copy inside akCheckFile is bounded. 256 runes stays far under
// the caps even for multibyte input while preserving every real username.
const akMaxUserLen = 256

// akSystemUIDMax is the exclusive upper bound below which an account is treated
// as a system (non-human) account for the T1098.004 check. Distro convention
// reserves UIDs below 1000 for services.
const akSystemUIDMax = 1000

// akUser is one parsed /etc/passwd entry, reduced to the fields the checks need.
type akUser struct {
	name  string
	uid   int
	home  string
	shell string
}

// akKeyTypes is the set of exact public-key algorithm tokens that begin the
// keytype field of an authorized_keys line. It is used to split a line into
// (options, keytype, blob, comment) without a full options tokenizer: the first
// token that is a keytype marks the boundary, because a keytype token never
// contains a space or a quote and so can never appear inside an options list.
var akKeyTypes = map[string]bool{
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ssh-ed25519":                        true,
	"ssh-rsa-cert-v01@openssh.com":       true,
	"ssh-ed25519-cert-v01@openssh.com":   true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// checkAuthorizedKeys reviews every user's SSH authorized_keys files under root
// and returns one Finding per problem. Portable and best-effort: a missing
// passwd file, a missing home or an unreadable key file simply contributes
// nothing, so a minimal host yields nil. It never errors and never panics on a
// malformed line.
func checkAuthorizedKeys(root string) []Finding {
	users := akParsePasswd(root)
	if len(users) == 0 {
		return nil
	}
	patterns := akKeyFilePatterns(root)

	var findings []Finding
	for _, u := range users {
		for _, path := range akUserKeyFiles(root, u, patterns) {
			findings = append(findings, akCheckFile(root, u, path)...)
		}
	}
	if len(findings) == 0 {
		return nil
	}
	return findings
}

// akCheckFile runs every authorized_keys rule against one key file for one user.
// Order is deterministic: the file-level tamper/system-account findings first,
// then per-key findings in file order.
func akCheckFile(root string, u akUser, path string) []Finding {
	data, ok := akReadRootedFile(root, path)
	if !ok {
		return nil // missing/unreadable key file: nothing to report
	}
	keys := akParseKeys(string(data))
	if len(keys) == 0 {
		// An empty or comment-only file is not a persistence artifact even if its
		// permissions are loose, so there is nothing to report.
		return nil
	}

	var findings []Finding

	// Bound the username for display: it is echoed into every finding's Detail
	// and Entities["user"] below, and an unbounded /etc/passwd field 0 would
	// poison the center's findings list (see akMaxUserLen). The raw u.name is
	// still used for the root check and %u path expansion, which truncation must
	// not disturb.
	dispName := truncate(u.name, akMaxUserLen)

	// Rule 1 [T1098.004]: a populated authorized_keys on a no-login system
	// account. A service account that cannot log in interactively has no business
	// carrying an SSH key — this is a classic credential-less backdoor.
	if u.uid >= 0 && u.uid < akSystemUIDMax && akIsNoLogin(u.shell) {
		findings = append(findings, Finding{
			ID:         "ssh_authkeys_system_account",
			Category:   "sshkey",
			Title:      "authorized_keys on no-login system account",
			Severity:   model.SevHigh,
			AttackType: "ssh_authorized_keys",
			Target:     path,
			Detail:     "System account " + dispName + " (uid " + strconv.Itoa(u.uid) + ") carries " + strconv.Itoa(len(keys)) + " SSH key(s) despite having no interactive login",
			Evidence:   akKeysEvidence(keys),
			Entities:   map[string]string{"file": path, "user": dispName},
			Data:       map[string]any{"technique": "T1098.004", "uid": u.uid, "key_count": len(keys)},
		})
	}

	// Rule 2 [tamper]: the key file itself is world- or group-writable — anyone in
	// that class can append their own key. Reported once per file.
	if perm, ok := akRootedPerm(root, path, false); ok && (akWorldWritable(perm) || akGroupWritable(perm)) {
		findings = append(findings, Finding{
			ID:         "ssh_authkeys_writable",
			Category:   "sshkey",
			Title:      "Writable authorized_keys file",
			Severity:   model.SevHigh,
			AttackType: "ssh_authorized_keys_tamper",
			Target:     path,
			Detail:     "authorized_keys for " + dispName + " is writable by group/other; an attacker can append a key for persistence",
			Evidence:   akModeEvidence(perm),
			Entities:   map[string]string{"file": path, "user": dispName},
			Data:       map[string]any{"technique": "T1098.004", "mode": akModeString(perm)},
		})
	}

	// Rule 2b [tamper]: the enclosing .ssh directory is world- or group-writable —
	// an attacker can drop or replace the whole authorized_keys file.
	dir := filepath.Dir(path)
	if perm, ok := akRootedPerm(root, dir, true); ok && (akWorldWritable(perm) || akGroupWritable(perm)) {
		findings = append(findings, Finding{
			ID:         "ssh_sshdir_writable",
			Category:   "sshkey",
			Title:      "Writable .ssh directory",
			Severity:   model.SevHigh,
			AttackType: "ssh_authorized_keys_tamper",
			Target:     dir,
			Detail:     "The .ssh directory for " + dispName + " is writable by group/other; an attacker can plant or replace authorized_keys",
			Evidence:   akModeEvidence(perm),
			Entities:   map[string]string{"file": dir, "user": dispName},
			Data:       map[string]any{"technique": "T1098.004", "mode": akModeString(perm)},
		})
	}

	// Per-key rules, in file order.
	isRoot := u.name == "root" || u.uid == 0
	for _, k := range keys {
		// Rule 3: a forced command= that is really a shell or interpreter. A
		// legitimate forced command locks a key to one action; one that spawns a
		// shell defeats the restriction and is a common dropbear/backdoor pattern.
		if k.command != "" && akCommandInvokesShell(k.command) {
			findings = append(findings, Finding{
				ID:         "ssh_forced_command_shell",
				Category:   "sshkey",
				Title:      "authorized_keys forced command runs a shell",
				Severity:   model.SevHigh,
				AttackType: "ssh_forced_command",
				Target:     path + "#" + k.fingerprint,
				Detail:     "A forced command for " + dispName + " launches a shell/interpreter; inspect the local authorized_keys entry",
				Evidence:   akKeyEvidence(k) + " forced command classified as shell/interpreter",
				Entities:   map[string]string{"file": path, "user": dispName},
				Data:       map[string]any{"technique": "T1098.004", "key_type": akSafeKeyType(k.keyType), "fingerprint": k.fingerprint},
			})
			continue // one finding per key is enough; the forced-command shell is the headline
		}

		// Rule 4: an unrestricted key on root. A root key with no command=, from=
		// or restrict option is a wide-open, source-unconstrained root login.
		if isRoot && !k.restricted {
			findings = append(findings, Finding{
				ID:         "ssh_root_key_unrestricted",
				Category:   "sshkey",
				Title:      "Unrestricted SSH key for root",
				Severity:   model.SevMedium,
				AttackType: "ssh_authorized_keys",
				Target:     path + "#" + k.fingerprint,
				Detail:     "root carries an SSH key with no from=/command=/restrict option — an unconstrained remote root login",
				Evidence:   akKeyEvidence(k),
				Entities:   map[string]string{"file": path, "user": dispName},
				Data:       map[string]any{"technique": "T1098.004", "key_type": akSafeKeyType(k.keyType), "fingerprint": k.fingerprint},
			})
		}
	}

	return findings
}

// akKey is one redacted authorized_keys entry. The raw base64 blob is
// deliberately not retained on the struct so it cannot leak into a finding.
type akKey struct {
	keyType     string // algorithm token, e.g. "ssh-ed25519"
	comment     string // parsed for compatibility tests; never emitted
	fingerprint string // OpenSSH-style "SHA256:..." digest of the key
	command     string // value of a forced command= option, if any
	restricted  bool   // has a command=, from= or restrict access-limiting option
}

// akParseKeys parses authorized_keys content into redacted akKey entries in file
// order, skipping blank lines, comment lines and malformed lines. It never
// retains the raw key blob.
func akParseKeys(content string) []akKey {
	var out []akKey
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, ok := akParseKeyLine(line)
		if !ok {
			continue
		}
		out = append(out, k)
	}
	return out
}

// akSplitOptions separates an authorized_keys line into its (optional) options
// field and the rest (keytype blob [comment]). It mirrors OpenSSH's
// sshkey_advance_past_options: if the line begins with a keytype token there are
// no options; otherwise the options field runs up to the first UNQUOTED
// whitespace, honouring "…" quoting and the \" escape so a quoted option value
// containing spaces (command="a b c", environment="X=Y Z", from="a b") is not
// mistaken for the keytype boundary. Splitting on quoting — rather than
// strings.Fields, which is blind to quotes — is what stops an attacker-controlled
// word inside a quoted value (e.g. command="echo ecdsa-sha2-nistp256; /bin/bash")
// from being read as the keytype and truncating the options field.
func akSplitOptions(line string) (opts, rest string) {
	// Fast path: a line whose first whitespace-delimited token is already a
	// keytype has no options field at all.
	if f := strings.Fields(line); len(f) > 0 && akIsKeyType(f[0]) {
		return "", line
	}
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line) && line[i+1] == '"':
			i++ // skip an escaped quote; it never toggles quoting
		case c == '"':
			inQuote = !inQuote
		case !inQuote && (c == ' ' || c == '\t'):
			// First unquoted whitespace: end of the options field.
			return line[:i], strings.TrimLeft(line[i+1:], " \t")
		}
	}
	// No unquoted whitespace (unterminated quote / options-only line): treat the
	// whole line as options with nothing after it, so the caller rejects it.
	return line, ""
}

// akParseKeyLine splits one authorized_keys line into its redacted parts. The
// (optional) options field is separated first by akSplitOptions; what remains is
// "keytype blob [comment]", where the blob is immediately hashed and never
// stored. A line whose post-options remainder does not start with a recognizable
// keytype followed by a blob is malformed and rejected.
func akParseKeyLine(line string) (akKey, bool) {
	opts, rest := akSplitOptions(line)
	fields := strings.Fields(rest)
	if len(fields) < 2 || !akIsKeyType(fields[0]) {
		return akKey{}, false // no recognizable keytype+blob: malformed
	}
	blob := fields[1]
	comment := strings.Join(fields[2:], " ")

	command, restricted := akParseOptions(opts)
	return akKey{
		keyType:     fields[0],
		comment:     comment,
		fingerprint: akFingerprint(blob),
		command:     command,
		restricted:  restricted,
	}, true
}

// akIsKeyType reports whether a token is a public-key algorithm identifier. It
// accepts the exact known set plus the obvious algorithm-family prefixes so a
// future variant is still recognized rather than mistaken for an option.
func akIsKeyType(tok string) bool {
	if len(tok) > 128 {
		return false
	}
	if akKeyTypes[tok] {
		return true
	}
	// Family-prefix fallback for future variants, but only for a CLEAN token: an
	// attacker-supplied word carrying trailing punctuation (a quoted option value
	// such as ecdsa-sha2-nistp256; or ecdsa-sha2-nistp256") must never be read as
	// a keytype. A real algorithm identifier contains only [A-Za-z0-9._@-].
	if strings.HasPrefix(tok, "ecdsa-sha2-") ||
		strings.HasPrefix(tok, "sk-ssh-") || strings.HasPrefix(tok, "sk-ecdsa-") {
		return akIsCleanKeytypeToken(tok)
	}
	return false
}

// akSafeKeyType returns exact known algorithms and collapses future-family
// fallbacks so an attacker cannot smuggle arbitrary text through key_type.
func akSafeKeyType(keyType string) string {
	if akKeyTypes[keyType] {
		return keyType
	}
	switch {
	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		return "ecdsa-sha2-unknown"
	case strings.HasPrefix(keyType, "sk-ssh-"):
		return "sk-ssh-unknown"
	case strings.HasPrefix(keyType, "sk-ecdsa-"):
		return "sk-ecdsa-unknown"
	default:
		return "unknown"
	}
}

// akIsCleanKeytypeToken reports whether tok consists solely of the characters
// that appear in a real SSH public-key algorithm identifier: ASCII letters,
// digits, and the punctuation '.', '_', '@' and '-'. Anything else (';', '"',
// '/', whitespace, …) means the token is an option fragment, not a keytype.
func akIsCleanKeytypeToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '.', c == '_', c == '@', c == '-':
			// clean keytype character
		default:
			return false
		}
	}
	return true
}

// akParseOptions extracts, from an authorized_keys options field, the value of a
// forced command= (unquoted) and whether the key carries an access-limiting
// option (command=, from= or restrict). It is tolerant of the reconstructed
// single-spaced options string and of the \" escape used inside command values.
func akParseOptions(opts string) (command string, restricted bool) {
	if opts == "" {
		return "", false
	}
	// Scan option NAMES/structure only. akStripQuotedValues removes the CONTENT of
	// every quoted value first, so an access-limiting substring that merely appears
	// inside another option's value (environment="X=from=Y", environment="restrict")
	// can no longer masquerade as a real command=/from=/restrict option. A
	// quote-blind scan of the whole field would mark such a key restricted and
	// suppress the unrestricted-root finding — a detection evasion, since
	// authorized_keys is attacker-controlled once persistence is planted.
	names := strings.ToLower(akStripQuotedValues(opts))
	restricted = strings.Contains(names, "command=") ||
		strings.Contains(names, "from=") ||
		strings.Contains(names, "restrict")

	// Locate command=" case-insensitively but index into the ORIGINAL string.
	// strings.ToLower is not length-preserving (e.g. 'Ⱥ' U+023A is 2 bytes but
	// lower-cases to 'ⱥ' U+2C65, 3 bytes), so a byte offset taken from `low`
	// could point past the end of `opts` and panic the slice below — an
	// attacker-triggerable crash, since authorized_keys is parsed for every user.
	if idx := akIndexFold(opts, "command=\""); idx >= 0 {
		rest := opts[idx+len("command=\""):]
		command = akReadQuoted(rest)
	}
	return command, restricted
}

// akStripQuotedValues returns the options field with the CONTENT of every
// double-quoted value removed (each "…" collapses away, quotes included),
// honouring the \" escape exactly as akSplitOptions does. Option names, '=' and
// the unquoted comma structure survive, so a substring scan for an access-limiting
// option NAME (command=, from=, restrict) sees only real options and never text
// that appears inside another option's quoted VALUE. Example: command="/bin/id"
// -> "command=", environment="X=from=Y" -> "environment=". The \" handling matters:
// without it, environment="a\"from=\"b" would end the quote early and leak an
// apparent from= — so the escape is consumed as part of the value, never a toggle.
func akStripQuotedValues(opts string) string {
	var b strings.Builder
	b.Grow(len(opts))
	inQuote := false
	for i := 0; i < len(opts); i++ {
		c := opts[i]
		switch {
		case c == '\\' && i+1 < len(opts) && opts[i+1] == '"':
			i++ // escaped quote: part of the value, drop both, never a toggle
		case c == '"':
			inQuote = !inQuote // drop the delimiter itself
		case inQuote:
			// drop quoted value content
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// akIndexFold returns the byte offset of the first ASCII-case-insensitive
// occurrence of sub in s, or -1. sub must be lower-case ASCII. The returned
// offset is always valid for indexing s: unlike indexing into strings.ToLower(s)
// — whose length can differ from s when it contains non-ASCII runes — this scans
// s directly and never yields an out-of-range slice bound.
func akIndexFold(s, sub string) int {
	if len(sub) == 0 {
		return 0
	}
	last := len(s) - len(sub)
	for i := 0; i <= last; i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// akReadQuoted reads a double-quoted value up to the first unescaped closing
// quote, unescaping \" and \\ along the way. If no closing quote is present it
// returns the remainder verbatim.
func akReadQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		if c == '"' {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

// akShellExes are executable basenames whose invocation as a forced command is
// treated as "runs a shell/interpreter". Membership is tested through akExeIsShell
// (which also normalizes a version suffix, see below) both at the command's exe
// position (Pass 1, via akEffectiveExe, which sees a path-qualified exe like
// "/usr/bin/python3") and as a WHOLE bare token in any position (Pass 2, which
// catches an interpreter/netcat hidden behind a wrapper option that consumes a
// separate word-argument, e.g. "sudo -u nobody python3"). Pass 2 matches the whole
// token, never the basename, so a path argument that merely ends in a shell name
// ("/repos/csh", "/srv/www/php") does not false-positive.
//
// The distro-variant aliases (nodejs, nc.traditional, nc.openbsd) are the real
// basenames Debian/Ubuntu ship for node and the two netcat implementations; they
// are not version suffixes, so they are enumerated here rather than derived by
// akStripVersionSuffix.
var akShellExes = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"csh": true, "tcsh": true, "ash": true, "busybox": true,
	"python": true, "python2": true, "python3": true, "perl": true,
	"ruby": true, "php": true, "lua": true, "node": true, "nodejs": true, "expect": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "telnet": true,
	"nc.traditional": true, "nc.openbsd": true,
}

// akShellFamilies are interpreter/netcat family roots whose real binaries commonly
// ship under a version-suffixed basename: python3.11, python2.7, php7.4, ruby2.7,
// perl5.36, lua5.3. akExeIsShell strips such a suffix and re-checks membership here
// so a version-qualified interpreter is treated exactly like its bare name. Shells
// (bash/sh/…) are intentionally omitted: they are not distributed under versioned
// basenames in practice, and a tight family list avoids collapsing an unrelated
// program that merely begins with these letters onto a shell.
var akShellFamilies = map[string]bool{
	"python": true, "perl": true, "ruby": true, "php": true, "lua": true,
	"node": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
}

// akStripVersionSuffix removes a trailing version suffix — the maximal run of
// digits and dots at the end of exe, provided that run begins with a digit — e.g.
// "3.11" from "python3.11", "7.4" from "php7.4", "2.7" from "ruby2.7", "5.36" from
// "perl5.36". The input is returned unchanged when there is no such suffix, so a
// dev-tool suffix like "-config" ("python3-config") or a trailing "." is left
// intact and cannot collapse onto a family root, and a path token keeps its
// leading directories (whose slashes stop the stripped root from ever equalling a
// bare family name — this is what preserves Pass 2's path-collision safety).
func akStripVersionSuffix(exe string) string {
	i := len(exe)
	for i > 0 && (exe[i-1] == '.' || (exe[i-1] >= '0' && exe[i-1] <= '9')) {
		i--
	}
	// i is the start of the trailing [0-9.] run. Only strip a real, non-empty
	// suffix that begins with a digit (never a lone '.', never the whole token).
	if i == 0 || i == len(exe) || exe[i] < '0' || exe[i] > '9' {
		return exe
	}
	return exe[:i]
}

// akExeIsShell reports whether an executable basename (or whole token) names a
// shell/interpreter/netcat, seeing through a version suffix. It first checks the
// exact akShellExes set, then strips a trailing version suffix and checks the
// akShellFamilies roots, so "python3.11"/"php7.4"/"ruby2.7" are recognized as the
// interpreters they are. Because the family roots are bare names, a slash-bearing
// path token can never match after stripping, so this is safe to use on Pass 2's
// whole tokens without reintroducing the "/srv/www/php" path-collision FPs.
func akExeIsShell(exe string) bool {
	if akShellExes[exe] {
		return true
	}
	if root := akStripVersionSuffix(exe); root != exe && akShellFamilies[root] {
		return true
	}
	return false
}

// akCmdWrappers are launcher programs that run another command supplied as their
// trailing arguments. A shell or interpreter hidden behind one — "env python3",
// "setsid perl", "nohup socat", "timeout 60 php" — is exactly as dangerous as the
// bare interpreter, so akEffectiveExe skips a leading run of these (plus their
// option flags, numeric option-arguments and leading VAR=VALUE assignments) to find
// the executable that actually runs. Without this, a forced command only had its
// FIRST token checked, so any transparent wrapper prefix silently defeated the
// shell/interpreter/netcat detection — a real forced-command backdoor evasion.
var akCmdWrappers = map[string]bool{
	"env": true, "nohup": true, "setsid": true, "nice": true, "ionice": true,
	"stdbuf": true, "timeout": true, "time": true, "sudo": true, "doas": true,
	"exec": true, "command": true, "busybox": true, "flock": true, "chrt": true,
	"taskset": true,
}

// akCommandInvokesShell reports whether a forced command value launches a shell
// or interpreter (or an obvious reverse-shell primitive). It is token-aware, not
// substring-based, so a benign "command=\"/usr/bin/rrsync /backup\"" or an
// internal-sftp lock does not trip it, while "command=\"/bin/bash -i\"",
// "env python3 -c …", "true; perl -e …", "... | bash", a "$(…)" substitution and a
// /dev/tcp reverse shell do. The command is treated as a shell command line: it is
// split on the control operators (; | & && || newline) and each segment's effective
// executable — seen through any wrapper/assignment/subshell prefix — is tested, so
// neither a launcher prefix nor an operator-chained second stage can hide the
// interpreter.
//
// Scope: this is a triage heuristic for the common forced-command backdoor shapes
// (a direct shell/interpreter/netcat — bare, wrapped, chained, or reached via
// command substitution or a /dev/tcp|/inet/tcp reverse shell). It deliberately does
// NOT try to prove a command is safe: a forced command whose executable IS an
// interpreter or netcat (e.g. "python3 /jail.py", "socat STDIO TCP:…") is flagged on
// purpose — such a key warrants review, since the script or proxy it runs is opaque
// to us. Conversely it does not chase every Turing-complete GTFOBins launcher
// (awk/gawk-BEGIN system(), find -exec, tar --checkpoint-action, vim -c, ssh
// ProxyCommand, su/runuser -c, xargs, script -c, env -S) nor evasions that require
// evaluating the shell string itself (intra-token quoting "ba\"\"sh", "\\"-newline
// continuation, $VAR indirection): those belong to the process/behavioural layer.
func akCommandInvokesShell(cmd string) bool {
	low := strings.ToLower(cmd)

	// Command substitution runs whatever it wraps before the outer command even
	// executes. A locked forced command (rrsync, internal-sftp, borg serve,
	// git-shell) never needs "$(…)" or backticks, so their mere presence is both a
	// strong tell and a direct code-exec vector — flag outright.
	if strings.Contains(low, "$(") || strings.ContainsRune(low, '`') {
		return true
	}

	// Kernel /dev/tcp|/dev/udp pseudo-devices and gawk's /inet/tcp|/inet/udp special
	// files only ever appear in a reverse shell; no restricted forced command names
	// them. Matched as a substring (not a token prefix) so a redirection prefix like
	// "5<>/dev/tcp/…" or "0</dev/tcp/…" cannot hide the marker.
	if strings.Contains(low, "/dev/tcp/") || strings.Contains(low, "/dev/udp/") ||
		strings.Contains(low, "/inet/tcp/") || strings.Contains(low, "/inet/udp/") {
		return true
	}

	// Pass 1: per-segment executable check. Splitting on shell control operators
	// means a chained "true; python3 …" or "cat x | bash" exposes the shell in a
	// later segment, not just the first word of the whole line.
	for _, seg := range strings.FieldsFunc(low, akIsCmdOperator) {
		if exe, ok := akEffectiveExe(strings.Fields(seg)); ok && akExeIsShell(exe) {
			return true
		}
	}

	// Pass 2: a shell / interpreter / netcat WORD in any position, plus the mkfifo
	// reverse-shell primitive. akExeIsShell matches the WHOLE token — NOT its
	// basename — so a benign path argument whose final component collides with a
	// shell name ("/home/ash", "/srv/www/dash", an rsync mirror target "/pub/gnu/bash",
	// a "/srv/www/php" backup path, a "/data/python3.11" mirror) is never mistaken for
	// a shell invocation: the version-normalizing strip in akExeIsShell keeps the
	// leading directory, and a slash-bearing root never equals a bare family name.
	// Matching the full shell/interpreter set here (not just true shells), and
	// normalizing a version suffix, is what catches an interpreter or netcat hidden
	// behind a wrapper OPTION that consumes a separate word-argument — "sudo -u nobody
	// python3.11 …", "flock -n /tmp/.lock socat …", "timeout -s KILL 60 python3 …",
	// "env -u PATH perl …" — where the word-argument derails akEffectiveExe's
	// exe-position scan in Pass 1 (a true shell behind the same wrapper was already
	// rescued here; version-suffixed interpreters/netcat were not). A shell reached
	// through a pipe, an operator chain or by path ("| /bin/bash", "&& /bin/sh") is
	// already caught with correct position-awareness by Pass 1. A path-QUALIFIED
	// interpreter behind such a word-argument wrapper ("sudo -u nobody /usr/bin/python3
	// …") stays out of scope: catching it would need basename matching here, which
	// would reintroduce the "/repos/csh" path-collision false positives, so it is left
	// to the behavioural/process layer at exec time.
	for _, tok := range strings.Fields(low) {
		if akExeIsShell(tok) {
			return true
		}
		if filepath.Base(tok) == "mkfifo" {
			return true
		}
	}
	return false
}

// akIsCmdOperator reports whether r is a shell control operator that separates one
// command from the next. Splitting on these turns "a && b | c" into segments a, b, c
// (empty segments from adjacent operators like "&&" are dropped by FieldsFunc).
func akIsCmdOperator(r rune) bool {
	return r == ';' || r == '|' || r == '&' || r == '\n'
}

// akEffectiveExe returns the basename of the executable a command segment actually
// runs, seeing through a leading run of transparent wrappers (akCmdWrappers), their
// option flags and numeric option-arguments, leading VAR=VALUE environment
// assignments, and any subshell/brace-group "(" / "{" glue stuck to the front of a
// token (e.g. "(python3" in "(python3 -c …)"). ok is false when the segment is only
// wrappers/assignments/glue with no executable (e.g. a bare "env"). It intentionally
// inspects only the executable position — never argument tokens — so an
// interpreter-named path argument such as "/srv/php" is not mistaken for the php
// interpreter.
func akEffectiveExe(fields []string) (string, bool) {
	i := 0
	for i < len(fields) {
		// Strip subshell "(" and brace-group "{" openers glued to the token so a
		// grouped "(python3 …)" or "{ perl …; }" still exposes its executable.
		tok := strings.TrimLeft(fields[i], "({")
		if tok == "" {
			i++
			continue
		}
		if akIsEnvAssignment(tok) {
			i++
			continue
		}
		if akCmdWrappers[filepath.Base(tok)] {
			i++
			// Skip the wrapper's own option flags and numeric option-arguments
			// (e.g. "nice -n 10", "timeout 60") to reach the wrapped command.
			for i < len(fields) && (strings.HasPrefix(fields[i], "-") || akIsBareDuration(fields[i])) {
				i++
			}
			continue
		}
		return filepath.Base(tok), true
	}
	return "", false
}

// akIsEnvAssignment reports whether tok is a VAR=VALUE environment assignment of the
// kind a shell accepts before a command (e.g. LD_PRELOAD=/x /bin/sh). The name left
// of '=' must be a non-empty shell identifier.
func akIsEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		switch {
		case c == '_':
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case i > 0 && c >= '0' && c <= '9':
		default:
			return false
		}
	}
	return true
}

// akIsBareDuration reports whether tok is a small numeric option-argument such as
// the count in "nice -n 10" or the seconds in "timeout 60" / "timeout 5m" / the
// fractional "timeout 1.5" / "timeout 90.0s", so the wrapped executable that follows
// can be reached. Digits with at most one interior decimal point and a single
// trailing s/m/h/d unit are allowed. Skipping such a token can only ever let the scan
// REACH a later executable to test — it never itself produces a finding — so an
// over-skip cannot false-flag.
func akIsBareDuration(tok string) bool {
	if tok == "" {
		return false
	}
	digits, dots := 0, 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' && dots == 0 && digits > 0:
			// One decimal point, and only after at least one leading digit, so a
			// bare "." or "s.m" is rejected.
			dots++
		case (c == 's' || c == 'm' || c == 'h' || c == 'd') && i == len(tok)-1 && digits > 0:
			return true
		default:
			return false
		}
	}
	return digits > 0
}

// akFingerprint returns an OpenSSH-style SHA256 fingerprint of a base64 key
// blob. When the blob decodes cleanly the digest is taken over the raw key bytes
// (matching `ssh-keygen -lf`); otherwise it falls back to hashing the token so a
// malformed entry still yields a stable, non-reversible id. The blob itself is
// never returned.
func akFingerprint(blob string) string {
	const maxBlobBytes = 16 << 10
	if len(blob) <= base64.StdEncoding.EncodedLen(maxBlobBytes) {
		if decoded, err := base64.StdEncoding.DecodeString(blob); err == nil && len(decoded) <= maxBlobBytes {
			sum := sha256.Sum256(decoded)
			return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256([]byte(blob))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// akKeyEvidence renders a single redacted key as "keytype SHA256:…". Both the
// raw blob and attacker-controlled trailing comment are deliberately omitted.
func akKeyEvidence(k akKey) string {
	return akSafeKeyType(k.keyType) + " " + k.fingerprint
}

// akKeysEvidence renders a short redacted summary of up to the first few keys in
// a file for a file-level finding: whole "keytype SHA256:…" entries joined by
// "; ", plus a trailing "; …" when keys were left out. The summary must already
// fit maxEvidenceLen. Otherwise event() rune-caps it mid-entry and leaves a
// dangling fingerprint fragment, which the center ssh-residency evidence view
// rejects as malformed; three ECDSA or security-key entries alone exceed 200
// runes, so a no-login service account carrying such keys (a webshell planting
// keys for www-data, say) produced evidence that could never be read. Entries are
// dropped from the end until the summary fits; a single entry always fits.
func akKeysEvidence(keys []akKey) string {
	const max = 3
	listed := len(keys)
	if listed > max {
		listed = max
	}
	for {
		parts := make([]string, 0, listed+1)
		for _, k := range keys[:listed] {
			parts = append(parts, akKeyEvidence(k))
		}
		if listed < len(keys) {
			parts = append(parts, "…")
		}
		summary := strings.Join(parts, "; ")
		if listed <= 1 || utf8.RuneCountInString(summary) <= maxEvidenceLen {
			return summary
		}
		listed--
	}
}

// akParsePasswd parses <root>/etc/passwd into akUser entries in file order,
// tolerating comments, CRLF and malformed lines. Returns nil when the file is
// absent or unreadable.
func akParsePasswd(root string) []akUser {
	data, ok := akReadRootedFile(root, filepath.Join(root, "etc/passwd"))
	if !ok {
		return nil
	}
	var out []akUser
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue // not a well-formed 7-field passwd entry
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue // non-numeric uid: malformed
		}
		out = append(out, akUser{
			name:  fields[0],
			uid:   uid,
			home:  fields[5],
			shell: fields[6],
		})
	}
	return out
}

// akIsNoLogin reports whether a login shell denies interactive login: an empty
// shell, or one whose basename is a nologin/false/sync sentinel.
func akIsNoLogin(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return true
	}
	base := filepath.Base(s)
	switch base {
	case "nologin", "false", "true", "sync", "shutdown", "halt":
		return true
	}
	return strings.HasSuffix(base, "nologin")
}

// akKeyFilePatterns returns the AuthorizedKeysFile patterns to honour, taken
// from sshd_config if it sets an override, else the sshd defaults. Patterns use
// the sshd tokens %h (home), %u (user) and %% (percent) and may be absolute
// (rooted at root) or relative to the user's home.
func akKeyFilePatterns(root string) []string {
	defaults := []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	data, ok := akReadRootedFile(root, filepath.Join(root, "etc/ssh/sshd_config"))
	if !ok {
		return defaults
	}
	// First occurrence wins, matching sshd; comments and blanks are ignored. We
	// read only this one directive — the sshd hardening baseline is vulnscan's job.
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "AuthorizedKeysFile") {
			continue
		}
		return fields[1:]
	}
	return defaults
}

// akUserKeyFiles resolves the key-file patterns to concrete, root-joined,
// de-duplicated paths for one user. A relative pattern is anchored at the user's
// home; an absolute pattern is anchored at root. %h/%u/%% tokens are expanded.
func akUserKeyFiles(root string, u akUser, patterns []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, pat := range patterns {
		rel := akExpandTokens(pat, u)
		var abs string
		if strings.HasPrefix(rel, "/") {
			abs = filepath.Join(root, rel)
		} else {
			if u.home == "" {
				continue // no home to anchor a relative pattern
			}
			abs = filepath.Join(root, u.home, rel)
		}
		if _, ok := akRootRelative(root, abs); !ok {
			continue
		}
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	return out
}

// akExpandTokens expands the sshd AuthorizedKeysFile tokens in a pattern.
func akExpandTokens(pat string, u akUser) string {
	pat = strings.ReplaceAll(pat, "%%", "\x00") // protect literal %% first
	pat = strings.ReplaceAll(pat, "%h", u.home)
	pat = strings.ReplaceAll(pat, "%u", u.name)
	pat = strings.ReplaceAll(pat, "\x00", "%")
	return pat
}

// akWorldWritable reports whether the world-write bit (0002) is set.
func akWorldWritable(perm os.FileMode) bool { return perm&0002 != 0 }

// akGroupWritable reports whether the group-write bit (0020) is set.
func akGroupWritable(perm os.FileMode) bool { return perm&0020 != 0 }

// akModeString renders a permission mode as a 4-digit octal string.
func akModeString(perm os.FileMode) string {
	return fmt.Sprintf("%04o", perm)
}

// akModeEvidence renders a short evidence snippet for a permission mode.
func akModeEvidence(perm os.FileMode) string {
	return fmt.Sprintf("mode %04o", perm)
}
