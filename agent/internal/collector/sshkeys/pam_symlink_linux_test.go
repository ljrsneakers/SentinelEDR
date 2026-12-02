//go:build linux

package sshkeys

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// pamExecLine is a pam_exec.so directive carrying a secret-looking token. The
// pam_exec rule must fire on it wherever it is scanned, and must never echo the
// token — the symlink-follow path is checked for the same redaction guarantee.
const pamExecLine = "session optional pam_exec.so expose_authtok token=PAM_LINK_SECRET_9f /opt/x.sh\n"

// mkSymlink creates a symbolic link at root-relative rel pointing at target
// (verbatim), creating the parent directory. It fails the test on error.
func mkSymlink(t *testing.T, root, rel, target string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatalf("symlink %s -> %s: %v", p, target, err)
	}
}

// TestPAM_FollowsSymlinkedStackAcrossDir models the RHEL/Fedora authselect layout:
// /etc/pam.d/password-auth is an ABSOLUTE symlink to a stack file in another
// directory. The real stack's module lines must be scanned (finding produced) and
// its secret token must not leak.
func TestPAM_FollowsSymlinkedStackAcrossDir(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/authselect/password-auth", "auth required pam_unix.so\n"+pamExecLine)
	// pam.d holds only the symlink; the real target lives outside pam.d.
	mkSymlink(t, root, "etc/pam.d/password-auth", "/etc/authselect/password-auth")

	findings := checkPAM(root)
	f, ok := akFind(findings, "pam_exec_module")
	if !ok {
		t.Fatalf("symlinked stack was not followed: %+v", findings)
	}
	if f.Data["service"] != "password-auth" {
		t.Errorf("service = %v, want password-auth", f.Data["service"])
	}
	if findingContains(f, "PAM_LINK_SECRET_9f") || findingContains(f, "x.sh") {
		t.Errorf("follow path leaked pam_exec args: %+v", f)
	}
	if n := akCount(findings, "pam_exec_module"); n != 1 {
		t.Errorf("pam_exec_module count = %d, want 1", n)
	}
}

// TestPAM_SiblingSymlinkNotDoubleReported models the RHEL7 same-directory layout:
// password-auth -> password-auth-ac (a relative sibling). Both names are
// enumerated, but the shared stack must be reported exactly once.
func TestPAM_SiblingSymlinkNotDoubleReported(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/pam.d/password-auth-ac", "auth required pam_unix.so\n"+pamExecLine)
	mkSymlink(t, root, "etc/pam.d/password-auth", "password-auth-ac")

	findings := checkPAM(root)
	if n := akCount(findings, "pam_exec_module"); n != 1 {
		t.Fatalf("pam_exec_module count = %d, want 1 (sibling symlink double-reported)", n)
	}
	// The symlink name sorts before the real file, so the single finding is
	// labelled with the symlink's service name.
	f, _ := akFind(findings, "pam_exec_module")
	if f.Data["service"] != "password-auth" {
		t.Errorf("service = %v, want password-auth", f.Data["service"])
	}
}

// TestPAM_SymlinkChainWithinBound follows a two-hop chain (link1 -> link2 ->
// real, the last hop crossing into another directory) and still reports the stack
// exactly once.
func TestPAM_SymlinkChainWithinBound(t *testing.T) {
	root := t.TempDir()
	akWrite(t, root, "etc/authselect/real-auth", pamExecLine)
	mkSymlink(t, root, "etc/pam.d/link2", "/etc/authselect/real-auth")
	mkSymlink(t, root, "etc/pam.d/link1", "link2")

	findings := checkPAM(root)
	if n := akCount(findings, "pam_exec_module"); n != 1 {
		t.Fatalf("chain follow count = %d, want 1: %+v", n, findings)
	}
}

// TestPAM_SymlinkEscapeRefused refuses a final-component symlink whose target
// climbs out of root. The out-of-root stack must never be scanned.
func TestPAM_SymlinkEscapeRefused(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(filepath.Join(root, "etc/pam.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A real pam_exec stack sitting OUTSIDE root.
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "evil-auth"),
		[]byte("session optional pam_exec.so token=OUTSIDE_SECRET /evil.sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// password-auth -> ../../../outside/evil-auth, which resolves above root.
	if err := os.Symlink("../../../outside/evil-auth", filepath.Join(root, "etc/pam.d/password-auth")); err != nil {
		t.Fatal(err)
	}
	if findings := checkPAM(root); len(findings) != 0 {
		t.Fatalf("escaping symlink was scanned: %+v", findings)
	}
}

// TestPAM_SymlinkToFIFORefused refuses a final-component symlink pointing at a
// FIFO inside root: the follow resolves to the FIFO path, but the bounded open is
// O_NONBLOCK and regular-file gated, so it neither hangs nor reports.
func TestPAM_SymlinkToFIFORefused(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/pam.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "realfifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("realfifo", filepath.Join(dir, "password-auth")); err != nil {
		t.Fatal(err)
	}
	done := make(chan []Finding, 1)
	go func() { done <- checkPAM(root) }()
	select {
	case findings := <-done:
		if len(findings) != 0 {
			t.Fatalf("symlink-to-FIFO produced findings: %+v", findings)
		}
	case <-time.After(time.Second):
		t.Fatal("PAM scan blocked on a symlink to a FIFO")
	}
}

// TestPAM_SymlinkCycleTerminates ensures a mutual symlink cycle is bounded by the
// depth limit rather than looping forever.
func TestPAM_SymlinkCycleTerminates(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/pam.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("system-auth", filepath.Join(dir, "password-auth")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("password-auth", filepath.Join(dir, "system-auth")); err != nil {
		t.Fatal(err)
	}
	done := make(chan []Finding, 1)
	go func() { done <- checkPAM(root) }()
	select {
	case findings := <-done:
		if len(findings) != 0 {
			t.Fatalf("symlink cycle produced findings: %+v", findings)
		}
	case <-time.After(time.Second):
		t.Fatal("PAM scan looped on a symlink cycle")
	}
}
