package siteguard

// audit_test.go unit-tests the six isolation checks in audit.go. Inputs are
// hand-constructed []Site (ownership is set directly, so ownership checks do not
// depend on real filesystem ownership), and the filesystem-based checks use
// t.TempDir + chmod/symlink. Every test is prefixed TestAudit_ and every helper
// is prefixed aud so this file never collides with sibling test files. The frozen
// signature takes a *slog.Logger, which the checks never use, so nil is passed.

import (
	"os"
	"path/filepath"
	"testing"
)

// audHasFinding reports whether any finding carries the given ID.
func audHasFinding(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

// audFindingByID returns the first finding carrying the given ID, failing the
// test if none is present.
func audFindingByID(t *testing.T, fs []Finding, id string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("no finding with id %q in %+v", id, fs)
	return Finding{}
}

// audCountFinding counts findings carrying the given ID.
func audCountFinding(fs []Finding, id string) int {
	n := 0
	for _, f := range fs {
		if f.ID == id {
			n++
		}
	}
	return n
}

// audIsWorldWritable reports whether the OS actually recorded the other-write bit
// on dir. On platforms that do not honor POSIX permission bits (e.g. Windows),
// chmod(0o777) leaves the bit clear, letting the permission tests skip cleanly.
func audIsWorldWritable(t *testing.T, dir string) bool {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat %s: %v", dir, err)
	}
	return info.Mode().Perm()&0o002 != 0
}

func TestAudit_SharedDocRoot(t *testing.T) {
	// Two DISTINCT domains on one doc root => exactly one shared_docroot finding.
	shared := []Site{
		{Domain: "a.example", DocRoot: "/x"},
		{Domain: "b.example", DocRoot: "/x"},
	}
	if c := audCountFinding(auditIsolation(shared, nil), "shared_docroot"); c != 1 {
		t.Fatalf("distinct domains on one root: want 1 shared_docroot, got %d", c)
	}

	// The SAME domain twice on one root is an alias, not a cross-tenant share.
	same := []Site{
		{Domain: "a.example", DocRoot: "/x"},
		{Domain: "a.example", DocRoot: "/x"},
	}
	if audHasFinding(auditIsolation(same, nil), "shared_docroot") {
		t.Fatalf("identical domains on one root must not fire shared_docroot")
	}
}

func TestAudit_NestedDocRoot(t *testing.T) {
	// /www/a/sub lies inside /www/a => one nested finding, targeting the child.
	nested := []Site{
		{Domain: "outer", DocRoot: "/www/a"},
		{Domain: "inner", DocRoot: "/www/a/sub"},
	}
	got := auditIsolation(nested, nil)
	if c := audCountFinding(got, "nested_docroot"); c != 1 {
		t.Fatalf("nested roots: want 1 nested_docroot, got %d", c)
	}
	for _, f := range got {
		if f.ID == "nested_docroot" && f.Target != "/www/a/sub" {
			t.Fatalf("nested_docroot target = %q, want /www/a/sub", f.Target)
		}
	}

	// Unrelated sibling roots must not fire.
	unrelated := []Site{
		{Domain: "a", DocRoot: "/www/a"},
		{Domain: "b", DocRoot: "/www/b"},
	}
	if audHasFinding(auditIsolation(unrelated, nil), "nested_docroot") {
		t.Fatalf("unrelated roots must not fire nested_docroot")
	}
}

func TestAudit_NestedSameDomainNotFlagged(t *testing.T) {
	// One tenant serving a run-directory: the site home and its /public child both
	// carry the SAME domain. Same-domain nesting is intra-tenant, never a
	// cross-tenant exposure, so nested_docroot must NOT fire.
	sameTenant := []Site{
		{Domain: "shop.com", DocRoot: "/www/wwwroot/shop.com"},
		{Domain: "shop.com", DocRoot: "/www/wwwroot/shop.com/public"},
	}
	if audHasFinding(auditIsolation(sameTenant, nil), "nested_docroot") {
		t.Fatalf("same-domain nested roots (one tenant) must not fire nested_docroot")
	}

	// Two DISTINCT domains nested the same way IS a real cross-tenant exposure and
	// must still fire exactly once, targeting the child.
	crossTenant := []Site{
		{Domain: "outer.com", DocRoot: "/www/wwwroot/outer.com"},
		{Domain: "inner.com", DocRoot: "/www/wwwroot/outer.com/inner"},
	}
	got := auditIsolation(crossTenant, nil)
	if c := audCountFinding(got, "nested_docroot"); c != 1 {
		t.Fatalf("distinct-domain nested roots: want 1 nested_docroot, got %d", c)
	}
	for _, f := range got {
		if f.ID == "nested_docroot" && f.Target != "/www/wwwroot/outer.com/inner" {
			t.Fatalf("nested_docroot target = %q, want /www/wwwroot/outer.com/inner", f.Target)
		}
	}
}

func TestAudit_WorldWritable(t *testing.T) {
	// 0o777 (no sticky) => world-writable finding.
	openDir := t.TempDir()
	_ = os.Chmod(openDir, 0o777)
	if !audIsWorldWritable(t, openDir) {
		t.Skip("OS does not honor the POSIX world-writable bit (e.g. Windows)")
	}
	if !audHasFinding(auditIsolation([]Site{{Domain: "w", DocRoot: openDir}}, nil), "world_writable_docroot") {
		t.Fatalf("0o777 dir: want world_writable_docroot finding")
	}

	// 0o755 => not world-writable => no finding.
	safeDir := t.TempDir()
	_ = os.Chmod(safeDir, 0o755)
	if audHasFinding(auditIsolation([]Site{{Domain: "s", DocRoot: safeDir}}, nil), "world_writable_docroot") {
		t.Fatalf("0o755 dir: unexpected world_writable_docroot finding")
	}

	// 0o1777 (sticky) => world-writable but the sticky bit mitigates => no finding.
	stickyDir := t.TempDir()
	_ = os.Chmod(stickyDir, os.ModeSticky|0o777)
	if audHasFinding(auditIsolation([]Site{{Domain: "t", DocRoot: stickyDir}}, nil), "world_writable_docroot") {
		t.Fatalf("sticky 0o1777 dir: unexpected world_writable_docroot finding")
	}
}

func TestAudit_DocRootOwnerRoot(t *testing.T) {
	// SystemUser "root" => finding.
	if !audHasFinding(auditIsolation([]Site{{Domain: "r", DocRoot: "/www/r", SystemUser: "root"}}, nil), "docroot_owner_root") {
		t.Fatalf("root-owned doc root: want docroot_owner_root finding")
	}
	// A named tenant user => no finding.
	if audHasFinding(auditIsolation([]Site{{Domain: "w", DocRoot: "/www/w", SystemUser: "www"}}, nil), "docroot_owner_root") {
		t.Fatalf("www-owned doc root must not fire docroot_owner_root")
	}
	// Unresolved owner => no finding (keeps non-Linux builds quiet).
	if audHasFinding(auditIsolation([]Site{{Domain: "u", DocRoot: "/www/u", SystemUser: ""}}, nil), "docroot_owner_root") {
		t.Fatalf("unresolved owner must not fire docroot_owner_root")
	}
}

func TestAudit_NoUserSeparation(t *testing.T) {
	// Three non-root sites all as "www" => one host-level finding.
	three := []Site{
		{Domain: "a", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "b", DocRoot: "/www/b", SystemUser: "www"},
		{Domain: "c", DocRoot: "/www/c", SystemUser: "www"},
	}
	if !audHasFinding(auditIsolation(three, nil), "no_user_separation") {
		t.Fatalf("three sites sharing one user: want no_user_separation")
	}

	// Two distinct users, one site each => separation exists => no finding.
	twoUsers := []Site{
		{Domain: "a", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "b", DocRoot: "/www/b", SystemUser: "web2"},
	}
	if audHasFinding(auditIsolation(twoUsers, nil), "no_user_separation") {
		t.Fatalf("distinct users must not fire no_user_separation")
	}

	// Subset case: three sites share "www" and ONE site is isolated as
	// "www_secure". The old `len(users) == 1` gate saw two distinct users and went
	// fully silent, missing the three-tenant shared cluster. The finding must fire,
	// and the worst-offender data must name "www" with its three sites.
	mixed := []Site{
		{Domain: "a", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "b", DocRoot: "/www/b", SystemUser: "www"},
		{Domain: "c", DocRoot: "/www/c", SystemUser: "www"},
		{Domain: "secure", DocRoot: "/www/secure", SystemUser: "www_secure"},
	}
	mixedFindings := auditIsolation(mixed, nil)
	if !audHasFinding(mixedFindings, "no_user_separation") {
		t.Fatalf("three sites on www with one isolated site: want no_user_separation for the shared cluster")
	}
	f := audFindingByID(t, mixedFindings, "no_user_separation")
	if f.SystemUser != "www" {
		t.Fatalf("worst-offender SystemUser = %q, want \"www\"", f.SystemUser)
	}
	if got, _ := f.Data["site_count"].(int); got != 3 {
		t.Fatalf("worst-offender site_count = %v, want 3", f.Data["site_count"])
	}

	// Same-domain multi-docroot under one user is ONE tenant (e.g. an http/https or
	// nginx+apache split), not a cross-tenant exposure. Tenants are keyed by domain,
	// so this must not self-trigger — parity with audNested's same-domain skip.
	sameDomain := []Site{
		{Domain: "a", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "a", DocRoot: "/www/a-ssl", SystemUser: "www"},
	}
	if audHasFinding(auditIsolation(sameDomain, nil), "no_user_separation") {
		t.Fatalf("same-domain multi-docroot under one user is one tenant; must not fire no_user_separation")
	}

	// A single site cannot fail separation.
	single := []Site{{Domain: "a", DocRoot: "/www/a", SystemUser: "www"}}
	if audHasFinding(auditIsolation(single, nil), "no_user_separation") {
		t.Fatalf("single site must not fire no_user_separation")
	}

	// All-root sites are handled by the owner_root check, not this one.
	roots := []Site{
		{Domain: "a", DocRoot: "/www/a", SystemUser: "root"},
		{Domain: "b", DocRoot: "/www/b", SystemUser: "root"},
	}
	got := auditIsolation(roots, nil)
	if audHasFinding(got, "no_user_separation") {
		t.Fatalf("all-root sites must not fire no_user_separation")
	}
	if !audHasFinding(got, "docroot_owner_root") {
		t.Fatalf("all-root sites: expected docroot_owner_root findings")
	}
}

func TestAudit_CrossSiteSymlink(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	// A symlink inside A pointing into peer B => one cross_site_symlink finding.
	targetInB := filepath.Join(dirB, "secret.txt")
	if err := os.WriteFile(targetInB, []byte("x"), 0o644); err != nil {
		t.Fatalf("write target in B: %v", err)
	}
	linkAtoB := filepath.Join(dirA, "peeklink")
	if err := os.Symlink(targetInB, linkAtoB); err != nil {
		// Symlink creation is unprivileged only on some OSes; skip elsewhere.
		t.Skipf("symlink unsupported on this OS: %v", err)
	}

	sites := []Site{
		{Domain: "a", DocRoot: dirA},
		{Domain: "b", DocRoot: dirB},
	}
	got := auditIsolation(sites, nil)
	if c := audCountFinding(got, "cross_site_symlink"); c != 1 {
		t.Fatalf("A->B link: want 1 cross_site_symlink, got %d", c)
	}

	// Add an internal link (A->A) and an external link (A->/etc/passwd). Neither
	// points into a peer, so the cross-site count stays at exactly 1.
	internal := filepath.Join(dirA, "selflink")
	if err := os.Symlink(filepath.Join(dirA, "self.txt"), internal); err != nil {
		t.Skipf("symlink unsupported on this OS: %v", err)
	}
	external := filepath.Join(dirA, "extlink")
	if err := os.Symlink("/etc/passwd", external); err != nil {
		t.Skipf("symlink unsupported on this OS: %v", err)
	}
	got = auditIsolation(sites, nil)
	if c := audCountFinding(got, "cross_site_symlink"); c != 1 {
		t.Fatalf("internal/external links must not add findings: want 1, got %d", c)
	}
}
