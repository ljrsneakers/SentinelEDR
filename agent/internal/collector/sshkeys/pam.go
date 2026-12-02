package sshkeys

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

// pamDir is the PAM service-config directory relative to root.
const pamDir = "etc/pam.d"

// pamStdModules is the set of well-known, distro-shipped PAM module basenames
// (without the trailing ".so"). A module outside this set is not necessarily
// malicious — third-party auth (MFA, LDAP, Kerberos) adds legitimate modules —
// but on a baseline host an unknown module wired into the auth stack is worth a
// look, so it is surfaced at a low severity. Kept intentionally broad to hold
// the false-positive rate down.
var pamStdModules = map[string]bool{
	"pam_unix": true, "pam_unix2": true, "pam_deny": true, "pam_permit": true,
	"pam_warn": true, "pam_debug": true, "pam_echo": true, "pam_faildelay": true,
	"pam_env": true, "pam_mail": true, "pam_motd": true, "pam_lastlog": true,
	"pam_lastlog2": true, "pam_limits": true, "pam_loginuid": true, "pam_nologin": true,
	"pam_securetty": true, "pam_selinux": true, "pam_rootok": true, "pam_wheel": true,
	"pam_succeed_if": true, "pam_access": true, "pam_time": true, "pam_group": true,
	"pam_keyinit": true, "pam_namespace": true, "pam_umask": true, "pam_mkhomedir": true,
	"pam_systemd": true, "pam_systemd_home": true, "pam_cracklib": true, "pam_pwquality": true,
	"pam_pwhistory": true, "pam_faillock": true, "pam_tally": true, "pam_tally2": true,
	"pam_shells": true, "pam_listfile": true, "pam_localuser": true, "pam_userdb": true,
	"pam_exec": true, "pam_xauth": true, "pam_ftp": true, "pam_issue": true,
	"pam_filter": true, "pam_ftpd": true, "pam_timestamp": true, "pam_sepermit": true,
	"pam_cap": true, "pam_capability": true, "pam_extrausers": true, "pam_usertype": true,
	// Common third-party but standard-path modules.
	"pam_sss": true, "pam_ldap": true, "pam_krb5": true, "pam_ccreds": true,
	"pam_ecryptfs": true, "pam_gnome_keyring": true, "pam_kwallet": true, "pam_kwallet5": true,
	"pam_fprintd": true, "pam_google_authenticator": true, "pam_yubico": true,
	"pam_u2f": true, "pam_oath": true, "pam_winbind": true, "pam_mount": true,
	"pam_apparmor": true, "pam_gdm": true, "pam_kwallet6": true,
}

// pamUntrustedPrefixes are absolute-path prefixes a legitimate PAM module never
// lives under. A module loaded from one of these is a strong T1556.003 signal.
var pamUntrustedPrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "/root/",
}

// checkPAM scans <root>/etc/pam.d for suspicious modules and returns one Finding
// per problem, in (file, line) order. Portable and best-effort: a missing pam.d
// directory or unreadable file simply contributes nothing, so a minimal host
// yields nil. It never errors and never panics on a malformed line.
func checkPAM(root string) []Finding {
	dir := filepath.Join(root, pamDir)
	names, ok := akReadRootedDirNames(root, dir)
	if !ok {
		return nil
	}
	var findings []Finding
	scanned := make(map[string]bool) // resolved real paths already scanned this pass
	for _, name := range names {
		path := filepath.Join(dir, name)
		// Follow a symlinked service file to its real target within root before
		// reading. RHEL/Fedora ship system-auth and password-auth as symlinks to the
		// real *-ac / authselect stack; without this their module lines are silently
		// skipped by the O_NOFOLLOW regular open (the intermediate directories are
		// still never followed). resolved == path for the common non-symlink case.
		resolved, ok := akResolveRootedFinalLink(root, path)
		if !ok {
			continue
		}
		if scanned[resolved] {
			// A sibling symlink whose target another entry already scanned directly
			// (or via an earlier link): do not double-report one stack under two names.
			continue
		}
		scanned[resolved] = true
		data, ok := akReadRootedFile(root, resolved)
		if !ok {
			continue
		}
		findings = append(findings, pamCheckFile(root, path, name, string(data))...)
	}
	if len(findings) == 0 {
		return nil
	}
	return findings
}

// pamCheckFile applies the module rules to one pam.d service file.
func pamCheckFile(root, path, service, content string) []Finding {
	var findings []Finding
	for _, raw := range strings.Split(content, "\n") {
		line := pamStripComment(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		mod, args, ok := pamParseLine(line)
		if !ok {
			continue
		}
		lowMod := strings.ToLower(mod)

		// Rule 1 [T1556.003]: pam_exec.so running an external program. pam_exec is
		// a legitimate module, but on an auth/session stack it is the canonical way
		// to shell out to a credential-stealer or persistence script on every login.
		if pamBase(lowMod) == "pam_exec" {
			fingerprint := pamDirectiveFingerprint(mod, args)
			findings = append(findings, Finding{
				ID:         "pam_exec_module",
				Category:   "pam",
				Title:      "pam_exec.so runs an external program",
				Severity:   model.SevHigh,
				AttackType: "pam_module_backdoor",
				Target:     path + "#pam_exec:" + fingerprint,
				Detail:     "PAM service " + service + " invokes an external program via pam_exec; inspect the local PAM configuration",
				Evidence:   pamEvidence(mod, args),
				Entities:   map[string]string{"file": path, "module": "pam_exec"},
				Data:       map[string]any{"technique": "T1556.003", "service": service, "directive_fingerprint": fingerprint},
			})
			continue
		}

		// Rule 2 [T1556.003]: a module loaded by absolute path from an untrusted or
		// world-writable location. Legit modules live under the loader's standard
		// module dir and are referenced by basename; a /tmp path is a red flag.
		if strings.HasPrefix(mod, "/") {
			if reason, bad := pamUntrustedPath(root, mod); bad {
				fingerprint := pamDirectiveFingerprint(mod, args)
				findings = append(findings, Finding{
					ID:         "pam_module_untrusted_path",
					Category:   "pam",
					Title:      "PAM module loaded from untrusted path",
					Severity:   model.SevHigh,
					AttackType: "pam_module_backdoor",
					Target:     path + "#untrusted:" + fingerprint,
					Detail:     "PAM service " + service + " loads a module from " + reason,
					Evidence:   "untrusted PAM module reference",
					Entities:   map[string]string{"file": path, "module": "untrusted_path"},
					Data:       map[string]any{"technique": "T1556.003", "service": service, "directive_fingerprint": fingerprint},
				})
				continue
			}
		}

		// Rule 3 [T1556.003]: an unknown, non-standard module basename wired into
		// the stack. Low severity — third-party auth is legitimate — but a novel
		// module name is exactly what a rogue pam_*.so implant looks like.
		if !pamStdModules[pamBase(lowMod)] {
			fingerprint := pamDirectiveFingerprint(mod, args)
			findings = append(findings, Finding{
				ID:         "pam_unknown_module",
				Category:   "pam",
				Title:      "Unknown PAM module in auth stack",
				Severity:   model.SevMedium,
				AttackType: "pam_module_backdoor",
				Target:     path + "#unknown:" + fingerprint,
				Detail:     "PAM service " + service + " references a non-standard module; inspect the local PAM configuration",
				Evidence:   "non-standard PAM module reference",
				Entities:   map[string]string{"file": path, "module": "non_standard"},
				Data:       map[string]any{"technique": "T1556.003", "service": service, "directive_fingerprint": fingerprint},
			})
		}
	}
	return findings
}

// pamStripComment drops a trailing '#' comment and surrounding whitespace,
// returning "" for a blank or comment-only line.
func pamStripComment(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

// pamParseLine parses one pam.d directive into its module path and argument
// string. A PAM line is `type control module-path [args...]`, where control may
// be a single token (e.g. "required") or a bracketed list (e.g.
// "[success=1 default=ignore]") that itself contains spaces. Lines that pull in
// another config file rather than invoking a module are skipped (ok=false): the
// Debian "@include"/"@substack" form, and the RHEL/Fedora/SUSE keyword form
// where the control token is "include"/"substack" and the third field is the
// included stack's file name, not a module path. Lines without a resolvable
// module token are skipped too.
func pamParseLine(line string) (module, args string, ok bool) {
	if strings.HasPrefix(line, "@") {
		return "", "", false // @include/@substack pulls in another file, no module here
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", false
	}
	// Skip the type token, then the control token(s). A bracketed control spans
	// from a "[" field to the field ending in "]".
	i := 1
	if strings.HasPrefix(fields[i], "[") {
		for i < len(fields) && !strings.HasSuffix(fields[i], "]") {
			i++
		}
		i++ // move past the closing "]" field
	} else {
		// The keyword-form control "include"/"substack" (RHEL/Fedora/Rocky/Alma/SUSE)
		// pulls in another pam.d config file; the field after it is that file's name
		// (e.g. "password-auth", "postlogin"), not a module path. Skip it exactly like
		// the Debian "@include" form so the included stack name is not misread as an
		// unknown/non-standard module. include/substack are always single-token
		// controls, so only the non-bracketed branch needs the guard.
		if strings.EqualFold(fields[i], "include") || strings.EqualFold(fields[i], "substack") {
			return "", "", false
		}
		i++ // single control token
	}
	if i >= len(fields) {
		return "", "", false // no module path after the control field
	}
	module = fields[i]
	args = strings.Join(fields[i+1:], " ")
	return module, args, true
}

// pamBase reduces a module reference to its basename without the ".so" suffix,
// so "/lib/security/pam_exec.so" and "pam_exec.so" both map to "pam_exec".
func pamBase(mod string) string {
	base := filepath.Base(mod)
	return strings.TrimSuffix(base, ".so")
}

// pamUntrustedPath reports whether an absolute module path is untrusted: it lies
// under a known volatile/user-writable prefix, or its directory is world- or
// group-writable on disk. Returns a short human reason on match.
func pamUntrustedPath(root, mod string) (reason string, bad bool) {
	for _, p := range pamUntrustedPrefixes {
		if strings.HasPrefix(mod, p) {
			return "an untrusted location (" + p + ")", true
		}
	}
	if perm, ok := akRootedPerm(root, filepath.Join(root, mod), false); ok {
		if akWorldWritable(perm) || akGroupWritable(perm) {
			return "a group/world-writable path (" + akModeString(perm) + ")", true
		}
	}
	// The module file's directory being writable is equally dangerous.
	if perm, ok := akRootedPerm(root, filepath.Join(root, filepath.Dir(mod)), true); ok {
		if akWorldWritable(perm) || akGroupWritable(perm) {
			return "a group/world-writable directory (" + akModeString(perm) + ")", true
		}
	}
	return "", false
}

// pamEvidence renders synthetic evidence for a module line. Arguments may
// contain credentials or tokens, so their values are never echoed.
func pamEvidence(module, args string) string {
	_ = module
	if args == "" {
		return "pam_exec module configured"
	}
	return "pam_exec module with arguments configured"
}

// pamDirectiveFingerprint gives an operator a stable correlation key without
// exposing attacker-controlled module or argument bytes.
func pamDirectiveFingerprint(module, args string) string {
	sum := sha256.Sum256([]byte(module + "\x00" + args))
	return hex.EncodeToString(sum[:])
}
