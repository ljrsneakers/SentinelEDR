package persist

import (
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// acctMaxRead bounds how much of a credential file we read. Account files are
// tiny; capping avoids an unbounded read if root points at something huge or
// hostile (this is a read-only scanner that must not be a DoS on itself).
const acctMaxRead = 1 << 20

// acctMaxEvidence keeps a raw line a short snippet rather than a full dump.
const acctMaxEvidence = 160

// acctMaxUser rune-caps a passwd/shadow username before it enters a finding's
// Detail (Message) and Entities["user"]. A username is normally <=32 bytes, but
// /etc/passwd and /etc/shadow are flat files whose field 0 a root-level attacker
// (or a hostile scan root) can pad without limit up to acctMaxRead. Echoing that
// verbatim into the finding-bound Message and entity value — which the center
// read-caps at 65536 and 8192 bytes — would fail-close the tenant's entire
// findings list (the same poison the weblog collector was fixed for). Because
// these are Critical backdoor findings, the padding doubles as anti-forensics:
// blinding the console to the very account an attacker just planted. 256 runes
// stays far under the caps even for multibyte input (<=1 KiB) while preserving
// every real username.
const acctMaxUser = 256

// checkAccounts scans the read-only credential files under root for two
// high-signal, low-false-positive backdoor patterns: UID 0 accounts other than
// root, and accounts with an empty password field. Best-effort by contract:
// missing or unreadable files are silently skipped so the scanner never fails
// on a partial or non-Linux system. Findings come back in deterministic order
// (passwd order, then shadow order); nil when nothing is found.
func checkAccounts(root string) []Finding {
	var out []Finding
	out = append(out, acctCheckPasswd(root)...)
	out = append(out, acctCheckShadow(root)...)
	if len(out) == 0 {
		return nil
	}
	return out
}

// acctReadFile reads at most acctMaxRead bytes from path. A missing or
// unreadable file reports ok=false so the caller skips that check entirely —
// we never surface an error, panic, or log from a best-effort security probe.
func acctReadFile(path string) ([]byte, bool) {
	// Open through the FIFO-safe guard: a special file planted at /etc/passwd
	// or /etc/shadow must never block this synchronously-run collector.
	f, err := persistOpenRegularFile(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, acctMaxRead))
	if err != nil {
		return nil, false
	}
	return data, true
}

// acctTruncate caps evidence so a single long line cannot bloat a report.
func acctTruncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// acctTruncateUser rune-caps a username to acctMaxUser, appending an ellipsis
// when it was cut. Rune-based (unlike acctTruncate, which byte-slices evidence
// snippets) so a multibyte name can never be split into invalid UTF-8 that would
// itself break the center's text/JSON storage.
func acctTruncateUser(s string) string {
	r := []rune(s)
	if len(r) <= acctMaxUser {
		return s
	}
	return string(r[:acctMaxUser]) + "…"
}

// acctCheckPasswd implements Rule 1: flag every UID 0 account that is not
// "root" — a root-equivalent backdoor. Returns findings in passwd file order.
func acctCheckPasswd(root string) []Finding {
	path := filepath.Join(root, "etc/passwd")
	data, ok := acctReadFile(path)
	if !ok {
		return nil
	}
	var out []Finding
	for _, raw := range strings.Split(string(data), "\n") {
		// Tolerate CRLF fixtures without leaking a stray \r into evidence.
		line := strings.TrimSuffix(raw, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue // not a well-formed 7-field passwd entry
		}
		name := acctTruncateUser(fields[0])
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue // non-numeric uid: malformed, ignore
		}
		if uid != 0 || name == "root" {
			continue
		}
		f := Finding{
			ID:         "rogue_uid0",
			Category:   "account",
			Title:      "Root-equivalent account (UID 0)",
			Severity:   model.SevCritical,
			AttackType: "rogue_account",
			Target:     "account:" + name,
			Detail:     "Account " + name + " has UID 0 but is not root — a hidden root-privilege backdoor.",
			// Synthesize evidence from non-secret fields only, never the raw line:
			// a backdoor line may carry an inline crypt hash in field 2 (the password
			// field), and glibc/pam honor it, so echoing the raw passwd line would
			// leak a crackable credential into the center's stored Event.Data. Field 6
			// (shell) is the security-relevant, non-secret context for triage. This
			// mirrors acctCheckShadow, which deliberately never echoes field 1.
			Evidence: acctTruncate(name+": UID 0 (non-root), shell "+fields[6], acctMaxEvidence),
			Entities: map[string]string{"file": path, "user": name},
		}
		out = append(out, f)
	}
	return out
}

// acctCheckShadow implements Rule 2: flag accounts whose password field is the
// empty string (passwordless login). Locked accounts ("*", "!", "!!") and any
// hashed password are deliberately left alone. Evidence is synthesized, never
// built from field 1, so a hash can never be echoed. Returns findings in
// shadow file order.
func acctCheckShadow(root string) []Finding {
	path := filepath.Join(root, "etc/shadow")
	data, ok := acctReadFile(path)
	if !ok {
		return nil
	}
	var out []Finding
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue // need at least name and password fields
		}
		name := acctTruncateUser(fields[0])
		// Only a truly empty field means "no password". Anything else — a hash
		// or a lock token like "*"/"!"/"!!" — is credentialed or disabled.
		if fields[1] != "" {
			continue
		}
		f := Finding{
			ID:         "empty_password",
			Category:   "account",
			Title:      "Account with empty password",
			Severity:   model.SevCritical,
			AttackType: "empty_password_account",
			Target:     "account:" + name,
			Detail:     "Account " + name + " has an empty password field — anyone can log in as it without credentials.",
			Evidence:   name + ": <empty password field>",
			Entities:   map[string]string{"file": path, "user": name},
		}
		out = append(out, f)
	}
	return out
}
