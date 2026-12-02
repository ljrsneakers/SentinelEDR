package siteguard

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestNoUserSeparationEventKeepsFixedDetailShape pins the event the center
// site-isolation evidence view (migration 0066) accepts for no_user_separation:
// exactly nine detail keys, a single user entity, and shared_user/site_count
// naming the worst offender.
func TestNoUserSeparationEventKeepsFixedDetailShape(t *testing.T) {
	sites := []Site{
		{Domain: "a.example", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "b.example", DocRoot: "/www/b", SystemUser: "www"},
		{Domain: "c.example", DocRoot: "/www/c", SystemUser: "www"},
		{Domain: "d.example", DocRoot: "/www/d", SystemUser: "web2"},
		{Domain: "e.example", DocRoot: "/www/e", SystemUser: "web2"},
	}
	f := audFindingByID(t, auditIsolation(sites, nil), "no_user_separation")
	e := New(Config{}, nil).event(f)

	keys := make([]string, 0, len(e.Data))
	for k := range e.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"attack_type", "category", "detail", "evidence", "rule", "shared_user", "site_count", "system_user", "target"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("detail keys = %v, want exactly %v", keys, want)
	}
	if len(e.Entities) != 1 || e.Entities["user"] != "www" {
		t.Fatalf("entities = %v, want only user=www", e.Entities)
	}
	if e.Data["shared_user"] != "www" || e.Data["system_user"] != "www" || e.Data["site_count"] != 3 {
		t.Fatalf("worst offender = %v/%v/%v, want www/www/3", e.Data["shared_user"], e.Data["system_user"], e.Data["site_count"])
	}
	if e.Data["target"] != "" || e.TraceKey != "site:ownership:no_user_separation" {
		t.Fatalf("host-level target/trace = %q/%q", e.Data["target"], e.TraceKey)
	}
	// Every over-shared user is still named in the human-readable detail.
	detail, _ := e.Data["detail"].(string)
	if !strings.Contains(detail, `"www" (3 sites)`) || !strings.Contains(detail, `"web2" (2 sites)`) {
		t.Fatalf("detail %q no longer names every shared user", detail)
	}
}

// TestCrossSiteSymlinkIgnoresSameTenantDocRoots covers one tenant served from two
// doc roots under the same domain (nginx run directory + apache project root):
// Laravel's public/storage link between them is not cross-tenant, while a
// distinct-domain peer that also contains the target must still be reported.
func TestCrossSiteSymlinkIgnoresSameTenantDocRoots(t *testing.T) {
	project := filepath.Join(t.TempDir(), "h.example")
	public := filepath.Join(project, "public")
	if err := os.MkdirAll(filepath.Join(project, "storage", "app", "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "storage", "app", "public"), filepath.Join(public, "storage")); err != nil {
		t.Skipf("symlink unsupported on this OS: %v", err)
	}
	sameTenant := []Site{
		{Domain: "h.example", DocRoot: project},
		{Domain: "h.example", DocRoot: public},
	}
	if c := audCountFinding(auditIsolation(sameTenant, nil), "cross_site_symlink"); c != 0 {
		t.Fatalf("same-domain doc roots: want 0 cross_site_symlink, got %d", c)
	}

	withPeer := append(sameTenant, Site{Domain: "x.example", DocRoot: filepath.Join(project, "storage")})
	var links []Finding
	for _, f := range auditIsolation(withPeer, nil) {
		if f.ID == "cross_site_symlink" {
			links = append(links, f)
		}
	}
	if len(links) != 1 {
		t.Fatalf("distinct-domain peer: want 1 cross_site_symlink, got %d (%+v)", len(links), links)
	}
	if links[0].Domain != "h.example" || links[0].Peer != "x.example" {
		t.Fatalf("cross_site_symlink domain/peer = %q/%q, want h.example/x.example", links[0].Domain, links[0].Peer)
	}
}

// TestCrossSiteFindingsNeverPairATenantWithItself checks the invariant the
// center view enforces for every cross-site and nested finding: site != peer.
func TestCrossSiteFindingsNeverPairATenantWithItself(t *testing.T) {
	base := t.TempDir()
	a := filepath.Join(base, "a")
	b := filepath.Join(base, "b")
	for _, d := range []string{a, b, filepath.Join(a, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(b, "t.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(b, "t.txt"), filepath.Join(a, "sub", "l")); err != nil {
		t.Skipf("symlink unsupported on this OS: %v", err)
	}
	sites := []Site{
		{Domain: "a.example", DocRoot: a},
		{Domain: "a.example", DocRoot: filepath.Join(a, "sub")},
		{Domain: "a.example", DocRoot: b},
		{Domain: "b.example", DocRoot: b},
	}
	for _, f := range auditIsolation(sites, nil) {
		if (f.ID == "cross_site_symlink" || f.ID == "nested_docroot") && f.Domain == f.Peer {
			t.Fatalf("%s pairs tenant %q with itself (target %s)", f.ID, f.Domain, f.Target)
		}
	}
}
