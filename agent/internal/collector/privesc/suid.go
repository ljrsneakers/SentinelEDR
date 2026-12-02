package privesc

// suid.go implements the setuid/setgid audit: suidAudit turns the enumerated
// setuid/setgid files into Findings, classifying each against a baseline of
// known-good distribution binaries, the interpreter/shell "instant root shell"
// set, and attacker-favoured writable paths. It also holds the path- and
// mode-classification helpers shared with the capability audit (caps.go). All
// package-level identifiers here use the "su" prefix except suidAudit and the
// shared helpers modeString/suSuspiciousPath (referenced from caps.go).
//
// Ownership note: this audit is deliberately owner-agnostic and portable — it does
// not resolve the file's owning uid (that would need a build-tagged stat and would
// make the audit non-pure). In practice a setuid binary is root-owned; a setuid
// binary that is NOT on the known-good baseline is worth a finding regardless of
// owner, and a setuid *non-root* binary is itself unusual. Owner resolution can be
// layered on later without changing this contract.

import (
	"fmt"
	"io/fs"
	pathpkg "path"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// suidAllow is the baseline of basenames that are legitimately setuid-root on a
// stock Debian/Ubuntu/CentOS + BaoTa host. A setuid binary whose basename is on
// this list, in a standard location, produces no finding; anything else does.
var suidAllow = map[string]bool{
	// account / auth
	"su": true, "sudo": true, "sudoedit": true, "passwd": true,
	"chsh": true, "chfn": true, "newgrp": true, "gpasswd": true,
	"chage": true, "expiry": true, "unix_chkpwd": true, "pam_timestamp_check": true,
	// mount helpers
	"mount": true, "umount": true, "fusermount": true, "fusermount3": true,
	"mount.nfs": true, "mount.cifs": true, "ntfs-3g": true,
	// networking
	"ping": true, "ping6": true, "traceroute6.iputils": true,
	// desktop / polkit / dbus / X (present on some server images)
	"pkexec": true, "polkit-agent-helper-1": true,
	"dbus-daemon-launch-helper": true, "ssh-keysign": true,
	"Xorg": true, "Xorg.wrap": true,
	// scheduling
	"crontab": true, "at": true, "atq": true, "atrm": true, "batch": true,
	// misc distro helpers
	"staprun": true, "suexec": true,
}

// sgidAllow is the baseline of basenames legitimately setgid on a stock host
// (mail/utmp/crontab/locate helpers). A setgid binary on this list, in a standard
// location, produces no finding.
var sgidAllow = map[string]bool{
	"write": true, "wall": true, "bsd-write": true,
	"ssh-agent": true, "crontab": true, "at": true,
	"screen": true, "tmux": true, "expiry": true, "chage": true,
	"locate": true, "mlocate": true, "slocate": true, "updatedb.mlocate": true,
	"dotlockfile": true, "utempter": true,
	"postdrop": true, "postqueue": true, "mail": true, "mlock": true,
	"unix_chkpwd": true, "ssh-keysign": true,
}

// suStandardDirs are the canonical directories whose immediate children are
// legitimately setuid/setgid on a stock host. The allowlist only silences a binary
// that actually lives in one of these (or a helper subtree in suStandardTrees); an
// allowlisted basename found anywhere else (e.g. /opt/vendor/sudo) is treated as
// unexpected, closing a rename-and-relocate evasion that a basename-only match misses.
var suStandardDirs = map[string]bool{
	"/usr/bin": true, "/bin": true,
	"/usr/sbin": true, "/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

// suStandardTrees are directory subtrees (matched at any depth) that legitimately
// hold setuid/setgid helpers shipped under versioned or vendor subdirectories
// (polkit, openssh, dbus): e.g. /usr/lib/policykit-1/polkit-agent-helper-1.
var suStandardTrees = []string{
	"/usr/libexec", "/usr/lib", "/usr/lib64", "/lib", "/lib64",
}

// suShells is the set of interpreters/shells and classic GTFOBins escalators for
// which the setuid bit is never legitimate: with it set, the binary trivially
// spawns a shell (or reads/writes arbitrary files) with the owner's privileges. No
// distribution ships any of these setuid, so finding one is a near-certain
// backdoor and is rated critical. Versioned interpreter names (php8.1, perl5.36, ...)
// are matched by suHasVersionSuffix in suIsShell rather than enumerated here.
var suShells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"tcsh": true, "csh": true, "ash": true, "fish": true, "busybox": true,
	"perl": true, "ruby": true, "php": true, "lua": true, "tclsh": true,
	"node": true, "nodejs": true, "expect": true,
	"awk": true, "gawk": true, "mawk": true, "env": true,
	"find": true, "vi": true, "vim": true, "nvim": true, "nano": true,
	"emacs": true, "ed": true, "less": true, "more": true, "man": true,
	"cp": true, "mv": true, "dd": true, "tar": true, "cpio": true, "rsync": true,
	"tee": true, "gdb": true, "socat": true, "nc": true, "ncat": true, "netcat": true,
	"make": true,
}

// suSuspiciousPrefixes maps an attacker-favoured / anomalous path prefix to a human
// reason. A setuid or capability-bearing binary under any of these is far more
// likely to be a planted backdoor than a distribution file. Matching is
// segment-aware (see suSuspiciousPath) so "/tmp" does not match "/tmpfoo".
var suSuspiciousPrefixes = []struct {
	prefix string
	reason string
}{
	{"/tmp", "a world-writable temporary directory"},
	{"/var/tmp", "a world-writable temporary directory"},
	{"/dev/shm", "shared memory (tmpfs)"},
	{"/home", "a user home directory"},
	{"/root", "root's home directory"},
	{"/www", "a web root"},
	{"/var/www", "a web root"},
	{"/srv/www", "a web root"},
	{"/mnt", "a mounted filesystem"},
	{"/media", "removable media"},
}

// suidAudit classifies each enumerated setuid/setgid file. A file that is both
// setuid and setgid is judged by its (higher-risk) setuid bit only. The returned
// findings are unsorted; the owner file sorts the combined set.
func suidAudit(files []privFile) []Finding {
	var findings []Finding
	for _, f := range files {
		switch {
		case f.setuid():
			if fin, ok := suClassifySUID(f); ok {
				findings = append(findings, fin)
			}
		case f.setgid():
			if fin, ok := suClassifySGID(f); ok {
				findings = append(findings, fin)
			}
		}
	}
	return findings
}

// suClassifySUID judges a setuid file, most-severe rule first: a suspicious path or
// a setuid interpreter is a critical (near-certain) backdoor; a binary that is not
// allowlisted OR is allowlisted but sits outside a standard system location is a
// high-severity unexpected binary; an allowlisted binary in a standard location is
// silent (ok == false).
func suClassifySUID(f privFile) (Finding, bool) {
	base := suBasename(f.Path)
	reason, suspicious := suSuspiciousPath(f.Path)

	if suspicious {
		return Finding{
			ID:         "suid_suspicious_path",
			Category:   catSUID,
			Title:      "Setuid binary in a suspicious path",
			Detail:     "setuid binary located in " + reason + "; attacker-dropped setuid backdoors favour such paths",
			Evidence:   fmt.Sprintf("%s mode %s", f.Path, modeString(f.Mode)),
			Severity:   model.SevCritical,
			Target:     f.Path,
			AttackType: attackSUIDSuspicious,
			Data:       suData(f, reason),
		}, true
	}
	if suIsShell(base) {
		return Finding{
			ID:         "suid_shell",
			Category:   catSUID,
			Title:      "Setuid interpreter/shell",
			Detail:     "the setuid bit on interpreter/shell " + base + " yields a shell with the file owner's privileges; no distribution ships this setuid",
			Evidence:   fmt.Sprintf("%s mode %s", f.Path, modeString(f.Mode)),
			Severity:   model.SevCritical,
			Target:     f.Path,
			AttackType: attackSUIDSuspicious,
			Data:       suData(f, ""),
		}, true
	}
	if !suidAllow[base] || !suStandardLocation(f.Path) {
		return Finding{
			ID:         "suid_unexpected",
			Category:   catSUID,
			Title:      "Unexpected setuid binary",
			Detail:     "setuid binary not in the known-good baseline for this platform (unknown name, or an allowlisted name outside a standard system location)",
			Evidence:   fmt.Sprintf("%s mode %s", f.Path, modeString(f.Mode)),
			Severity:   model.SevHigh,
			Target:     f.Path,
			AttackType: attackSUIDUnexpected,
			Data:       suData(f, ""),
		}, true
	}
	return Finding{}, false
}

// suClassifySGID judges a setgid-only file. Setgid is generally lower risk than
// setuid-root, so an unexpected binary (not allowlisted, or allowlisted but outside
// a standard location) is medium and a suspicious path is high; an allowlisted binary
// in a standard location is silent.
func suClassifySGID(f privFile) (Finding, bool) {
	base := suBasename(f.Path)
	reason, suspicious := suSuspiciousPath(f.Path)

	if suspicious {
		return Finding{
			ID:         "sgid_suspicious_path",
			Category:   catSUID,
			Title:      "Setgid binary in a suspicious path",
			Detail:     "setgid binary located in " + reason,
			Evidence:   fmt.Sprintf("%s mode %s", f.Path, modeString(f.Mode)),
			Severity:   model.SevHigh,
			Target:     f.Path,
			AttackType: attackSGIDUnexpected,
			Data:       suData(f, reason),
		}, true
	}
	if !sgidAllow[base] || !suStandardLocation(f.Path) {
		return Finding{
			ID:         "sgid_unexpected",
			Category:   catSUID,
			Title:      "Unexpected setgid binary",
			Detail:     "setgid binary not in the known-good baseline for this platform (unknown name, or an allowlisted name outside a standard system location)",
			Evidence:   fmt.Sprintf("%s mode %s", f.Path, modeString(f.Mode)),
			Severity:   model.SevMedium,
			Target:     f.Path,
			AttackType: attackSGIDUnexpected,
			Data:       suData(f, ""),
		}, true
	}
	return Finding{}, false
}

// suData builds the structured Data map shared by the setuid/setgid findings.
func suData(f privFile, reason string) map[string]any {
	data := map[string]any{
		"mode":   modeString(f.Mode),
		"setuid": f.setuid(),
		"setgid": f.setgid(),
	}
	if reason != "" {
		data["path_reason"] = reason
	}
	if len(f.Caps) > 0 {
		data["caps"] = append([]string(nil), f.Caps...)
	}
	return data
}

// suVersionedInterpreters are interpreter basenames that stock distributions ship
// under a version-suffixed name: python3.11, perl5.36, php8.1, ruby3.0, lua5.4,
// tclsh8.6. The unversioned name is usually an alternatives symlink, which discovery
// skips (it never follows symlinks), so a setuid on the REAL interpreter is seen only
// under its versioned basename. Matching these here — not just the bare names in
// suShells — keeps a setuid /usr/bin/php8.1 in the critical suid_shell band instead of
// letting it fall through to the lower suid_unexpected finding.
var suVersionedInterpreters = []string{"python", "perl", "php", "ruby", "lua", "tclsh"}

// suIsShell reports whether base is an interpreter/shell/GTFOBins escalator for which
// setuid is never legitimate. It matches the bare names in suShells and the versioned
// interpreter families via suHasVersionSuffix, which requires everything after the
// family name to be digits and dots so an unrelated binary that merely shares the
// prefix (phpize, luatex, python3-config, php-fpm) does not qualify.
func suIsShell(base string) bool {
	if suShells[base] {
		return true
	}
	for _, fam := range suVersionedInterpreters {
		if suHasVersionSuffix(base, fam) {
			return true
		}
	}
	return false
}

// suHasVersionSuffix reports whether base is fam optionally followed by a version
// suffix composed solely of digits and dots (e.g. "php8.1" for fam "php", or bare
// "php" with an empty suffix). Anchoring the trailing run to [0-9.] keeps the match on
// genuine versioned interpreters and rejects names that only start with the family.
func suHasVersionSuffix(base, fam string) bool {
	if !strings.HasPrefix(base, fam) {
		return false
	}
	for i := len(fam); i < len(base); i++ {
		if c := base[i]; c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// suBasename returns the final path element, tolerating both '/' and '\' separators
// so the pure audits behave identically regardless of the host the tests run on.
func suBasename(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	return pathpkg.Base(p)
}

// suSuspiciousPath reports whether path lies in an attacker-favoured or anomalous
// location for a privileged binary, returning a human reason. It is OS-independent:
// backslashes are normalised to '/' and the path is cleaned with the slash-only
// path package, so a synthesised "/tmp/x" test input classifies the same on any
// host. Prefix matching is segment-aware ("/tmp" matches "/tmp/x" and "/tmp" but
// not "/tmpfoo"), and any hidden path segment (a component beginning with '.')
// independently marks the path suspicious.
func suSuspiciousPath(path string) (string, bool) {
	p := strings.ReplaceAll(path, "\\", "/")
	p = pathpkg.Clean(p)

	for _, sp := range suSuspiciousPrefixes {
		if p == sp.prefix || strings.HasPrefix(p, sp.prefix+"/") {
			return sp.reason, true
		}
	}
	// Any hidden directory/file component (".ssh", ".cache", ...) is anomalous for a
	// privileged binary and a common hiding spot.
	for _, seg := range strings.Split(p, "/") {
		if len(seg) > 1 && seg[0] == '.' && seg != ".." {
			return "a hidden directory", true
		}
	}
	return "", false
}

// suStandardLocation reports whether path sits in a canonical system binary
// location — a directory in suStandardDirs, or anywhere below a suStandardTrees
// helper subtree. The allowlists silence a privileged binary only when it lives
// here, so an allowlisted basename dropped elsewhere (e.g. /opt/vendor/sudo) still
// surfaces as unexpected. OS-independent (normalises separators, cleans with the
// slash-only path package), matching suSuspiciousPath so synthesised test inputs
// classify identically on any host.
func suStandardLocation(path string) bool {
	p := strings.ReplaceAll(path, "\\", "/")
	p = pathpkg.Clean(p)
	dir := pathpkg.Dir(p)
	if suStandardDirs[dir] {
		return true
	}
	for _, t := range suStandardTrees {
		if dir == t || strings.HasPrefix(dir, t+"/") {
			return true
		}
	}
	return false
}

// modeString renders a file mode as a 4-digit POSIX octal string including the
// setuid/setgid/sticky special bits, which fs.FileMode encodes as flags outside the
// low permission bits.
func modeString(mode fs.FileMode) string {
	perm := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		perm |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		perm |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		perm |= 0o1000
	}
	return fmt.Sprintf("%04o", perm)
}
