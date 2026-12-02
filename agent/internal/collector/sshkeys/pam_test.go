package sshkeys

import (
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestPAM_ExecModule(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/sshd",
		"auth       required     pam_unix.so\n"+
			"session    optional     pam_exec.so expose_authtok token=PAM_SECRET_3c4 /opt/scripts/notify.sh\n")

	f, ok := akFind(checkPAM(root), "pam_exec_module")
	if !ok {
		t.Fatalf("expected pam_exec_module, got %+v", checkPAM(root))
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.Category != "pam" {
		t.Errorf("category = %q, want pam", f.Category)
	}
	if f.Data["technique"] != "T1556.003" {
		t.Errorf("technique = %v, want T1556.003", f.Data["technique"])
	}
	if f.Data["service"] != "sshd" {
		t.Errorf("service = %v, want sshd", f.Data["service"])
	}
	if findingContains(f, "PAM_SECRET_3c4") || findingContains(f, "notify.sh") {
		t.Errorf("finding leaks PAM arguments: detail=%q evidence=%q", f.Detail, f.Evidence)
	}
}

func TestPAM_UnknownModule(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/common-auth",
		"auth    required    pam_unix.so\n"+
			"auth    optional    pam_backdoor_PAM_MODULE_SECRET.so token=PAM_ARG_SECRET\n")

	f, ok := akFind(checkPAM(root), "pam_unknown_module")
	if !ok {
		t.Fatalf("expected pam_unknown_module, got %+v", checkPAM(root))
	}
	if f.Severity != model.SevMedium {
		t.Errorf("severity = %q, want medium", f.Severity)
	}
	if findingContains(f, "PAM_MODULE_SECRET") || findingContains(f, "PAM_ARG_SECRET") {
		t.Errorf("finding leaks unknown module content: %+v", f)
	}
	// pam_unix.so is standard and must not be flagged unknown.
	for _, x := range checkPAM(root) {
		if x.ID == "pam_unknown_module" && strings.Contains(x.Evidence, "pam_unix") {
			t.Errorf("standard pam_unix wrongly flagged unknown")
		}
	}
}

func findingContains(f Finding, secret string) bool {
	if strings.Contains(f.Target, secret) || strings.Contains(f.Detail, secret) || strings.Contains(f.Evidence, secret) {
		return true
	}
	for _, value := range f.Entities {
		if strings.Contains(value, secret) {
			return true
		}
	}
	for _, value := range f.Data {
		if text, ok := value.(string); ok && strings.Contains(text, secret) {
			return true
		}
	}
	return false
}

func TestPAM_UntrustedPath(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/su",
		"auth    required    /tmp/pam_evil.so\n")

	f, ok := akFind(checkPAM(root), "pam_module_untrusted_path")
	if !ok {
		t.Fatalf("expected pam_module_untrusted_path, got %+v", checkPAM(root))
	}
	if f.Severity != model.SevHigh {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.Data["technique"] != "T1556.003" {
		t.Errorf("technique = %v, want T1556.003", f.Data["technique"])
	}
	// An absolute /tmp module must be reported as untrusted-path, not as an
	// unknown-basename module (the more specific rule wins via continue).
	if _, ok := akFind(checkPAM(root), "pam_unknown_module"); ok {
		t.Errorf("untrusted /tmp module should not also fire unknown-module")
	}
}

func TestPAM_StandardStackClean(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/common-auth",
		"# a normal Debian-ish auth stack\n"+
			"auth    [success=1 default=ignore]    pam_unix.so nullok_secure\n"+
			"auth    requisite                     pam_deny.so\n"+
			"auth    required                      pam_permit.so\n"+
			"-session optional                     pam_systemd.so\n"+
			"@include common-account\n")

	if findings := checkPAM(root); findings != nil {
		t.Fatalf("a standard stack should yield no findings, got %+v", findings)
	}
}

func TestPAM_MissingReturnsNil(t *testing.T) {
	root := t.TempDir()
	if got := checkPAM(root); got != nil {
		t.Fatalf("missing pam.d should return nil, got %+v", got)
	}
}

func TestPAM_MalformedNoPanic(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/broken",
		"\n"+
			"# comment only\n"+
			"auth\n"+ // too few fields
			"auth required\n"+ // no module
			"[unterminated control pam_unix.so\n"+
			"auth [success=1 default=ignore]\n") // bracket control, no module

	// Must not panic; malformed lines contribute nothing.
	if got := checkPAM(root); got != nil {
		t.Fatalf("malformed-only file should yield nil, got %+v", got)
	}
}

func TestParseLine_BracketedControl(t *testing.T) {
	mod, args, ok := pamParseLine("account [success=1 default=ignore] pam_localuser.so debug")
	if !ok {
		t.Fatal("expected a parsed line")
	}
	if mod != "pam_localuser.so" {
		t.Errorf("module = %q, want pam_localuser.so", mod)
	}
	if args != "debug" {
		t.Errorf("args = %q, want debug", args)
	}
}

func TestParseLine_IncludeSkipped(t *testing.T) {
	if _, _, ok := pamParseLine("@include common-auth"); ok {
		t.Error("@include lines carry no module and must be skipped")
	}
}

func TestParseLine_KeywordIncludeSubstackSkipped(t *testing.T) {
	// RHEL/Fedora/Rocky/Alma/SUSE spell stack composition with a bare "include" or
	// "substack" control token; the field after it is the pulled-in config file's
	// name (password-auth, postlogin, system-auth), not a module. None of these
	// carry a module and each must be skipped, exactly like the "@include" form.
	for _, line := range []string{
		"auth       substack     password-auth",
		"auth       include      postlogin",
		"account    include      password-auth",
		"session    substack     system-auth",
		"password   include      password-auth",
		"AUTH       INCLUDE      password-auth", // control token is case-insensitive
	} {
		if _, _, ok := pamParseLine(line); ok {
			t.Errorf("include/substack line carries no module and must be skipped: %q", line)
		}
	}
	// A real module control must still parse normally (the guard is narrow).
	if mod, _, ok := pamParseLine("auth required pam_unix.so"); !ok || mod != "pam_unix.so" {
		t.Errorf("normal module line mis-parsed: mod=%q ok=%v", mod, ok)
	}
	// A module whose basename happens to start with "include" is not the keyword
	// control (it sits in the module position, after a real control token).
	if mod, _, ok := pamParseLine("auth required pam_include_helper.so"); !ok || mod != "pam_include_helper.so" {
		t.Errorf("module named like the keyword mis-parsed: mod=%q ok=%v", mod, ok)
	}
}

func TestPAM_RHELIncludeSubstackClean(t *testing.T) {
	root := t.TempDir()
	// A stock RHEL/Rocky/Alma /etc/pam.d/sshd: a regular file that composes the
	// system stacks via the keyword-form include/substack. The pulled-in stack
	// names (password-auth, postlogin) are config files, not modules, so none may
	// be reported as an unknown module; the explicit modules are all standard.
	akWrite(t, root, "etc/pam.d/sshd",
		"#%PAM-1.0\n"+
			"auth       substack     password-auth\n"+
			"auth       include      postlogin\n"+
			"account    required     pam_sepermit.so\n"+
			"account    include      password-auth\n"+
			"password   include      password-auth\n"+
			"session    required     pam_selinux.so close\n"+
			"session    required     pam_loginuid.so\n"+
			"session    include      password-auth\n"+
			"session    required     pam_selinux.so open\n"+
			"session    include      postlogin\n")

	if findings := checkPAM(root); findings != nil {
		t.Fatalf("RHEL keyword include/substack stack must yield no findings, got %+v", findings)
	}
}

func TestPAM_RHELUsertypeClean(t *testing.T) {
	root := t.TempDir()
	// A stock CentOS/RHEL/Rocky/Alma 8/9 system-auth slice (authselect "sssd"
	// profile, the out-of-the-box default) uses pam_usertype.so with a bracketed
	// control. pam_usertype ships with pam on these named target distros, so it must
	// be recognized as standard — before the fix it fired pam_unknown_module (Medium)
	// on every scan of a default RHEL-family host, pure alert fatigue.
	akWrite(t, root, "etc/pam.d/system-auth",
		"auth        required      pam_env.so\n"+
			"auth        [default=1 ignore=ignore success=ok] pam_usertype.so isregular\n"+
			"auth        sufficient    pam_unix.so nullok\n"+
			"auth        sufficient    pam_sss.so forward_pass\n"+
			"auth        required      pam_deny.so\n")

	if findings := checkPAM(root); findings != nil {
		t.Fatalf("stock RHEL pam_usertype stack must yield no findings, got %+v", findings)
	}
}

func TestPAM_RHELStackStillCatchesRealModule(t *testing.T) {
	root := t.TempDir()
	// The include/substack skip must not blind the scanner to a genuine rogue
	// module planted alongside the legitimate keyword-form includes.
	akWrite(t, root, "etc/pam.d/sshd",
		"auth       substack     password-auth\n"+
			"auth       include      postlogin\n"+
			"auth       optional     pam_backdoor_PAM_SECRET.so\n"+
			"session    include      password-auth\n")

	f, ok := akFind(checkPAM(root), "pam_unknown_module")
	if !ok {
		t.Fatalf("rogue module beside include/substack lines must still fire, got %+v", checkPAM(root))
	}
	if f.Severity != model.SevMedium {
		t.Errorf("severity = %q, want medium", f.Severity)
	}
	if findingContains(f, "PAM_SECRET") {
		t.Errorf("finding leaks rogue module content: %+v", f)
	}
}

func TestPamBase(t *testing.T) {
	cases := map[string]string{
		"pam_exec.so":                      "pam_exec",
		"/lib/x86_64/security/pam_unix.so": "pam_unix",
		"pam_backdoor.so":                  "pam_backdoor",
	}
	for in, want := range cases {
		if got := pamBase(in); got != want {
			t.Errorf("pamBase(%q) = %q, want %q", in, got, want)
		}
	}
}
