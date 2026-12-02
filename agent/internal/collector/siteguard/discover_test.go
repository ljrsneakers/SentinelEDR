package siteguard

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// disTestWriteFile writes content into dir/name, failing the test on error.
func disTestWriteFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// disTestMkdir creates base/name (and parents) and returns its path.
func disTestMkdir(t *testing.T, base, name string) string {
	t.Helper()
	p := filepath.Join(base, name)
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	return p
}

// disTestNginxBlock builds a minimal but realistic nginx server{} block.
func disTestNginxBlock(serverName, listen, root string) string {
	return "server {\n" +
		"    listen " + listen + ";\n" +
		"    server_name " + serverName + ";\n" +
		"    root " + root + ";\n" +
		"    index index.php index.html;\n" +
		"}\n"
}

// disTestFind returns the first site matching domain and docRoot, or nil.
func disTestFind(sites []Site, domain, docRoot string) *Site {
	for i := range sites {
		if sites[i].Domain == domain && sites[i].DocRoot == docRoot {
			return &sites[i]
		}
	}
	return nil
}

// TestDiscover_NginxSingleSite: one nginx vhost with server_name + root yields
// exactly one Site with the expected domain, docroot and source.
func TestDiscover_NginxSingleSite(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	root := "/www/wwwroot/shop.example.com"
	disTestWriteFile(t, nginxDir, "shop.conf", disTestNginxBlock("shop.example.com", "80", root))

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 1 {
		t.Fatalf("want 1 site, got %d: %+v", len(sites), sites)
	}
	s := sites[0]
	if s.Domain != "shop.example.com" {
		t.Errorf("domain = %q, want shop.example.com", s.Domain)
	}
	if want := filepath.Clean(root); s.DocRoot != want {
		t.Errorf("docroot = %q, want %q", s.DocRoot, want)
	}
	if s.Source != "nginx" {
		t.Errorf("source = %q, want nginx", s.Source)
	}
}

// TestDiscover_TwoDomainsSameDocRootNotCollapsed: two different domains that
// point at the same docroot are two genuine tenants and must NOT be collapsed.
func TestDiscover_TwoDomainsSameDocRootNotCollapsed(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	shared := "/www/wwwroot/shared"
	disTestWriteFile(t, nginxDir, "one.conf", disTestNginxBlock("one.com", "80", shared))
	disTestWriteFile(t, nginxDir, "two.conf", disTestNginxBlock("two.com", "80", shared))

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 2 {
		t.Fatalf("want 2 sites (distinct tenants sharing a root), got %d: %+v", len(sites), sites)
	}
	got := []string{sites[0].Domain, sites[1].Domain}
	sort.Strings(got)
	if want := []string{"one.com", "two.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("domains = %v, want %v", got, want)
	}
	want := filepath.Clean(shared)
	for _, s := range sites {
		if s.DocRoot != want {
			t.Errorf("docroot = %q, want %q", s.DocRoot, want)
		}
	}
}

// TestDiscover_HttpHttpsSameSiteCollapsed: two server blocks with the same
// domain + docroot (the http and https halves of one site) collapse into one
// Site whose listen ports are the union, in first-seen order.
func TestDiscover_HttpHttpsSameSiteCollapsed(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	root := "/www/wwwroot/dup.com"
	content := disTestNginxBlock("dup.com", "80", root) +
		disTestNginxBlock("dup.com", "443", root)
	disTestWriteFile(t, nginxDir, "dup.conf", content)

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 1 {
		t.Fatalf("want 1 collapsed site, got %d: %+v", len(sites), sites)
	}
	s := sites[0]
	if s.Domain != "dup.com" {
		t.Errorf("domain = %q, want dup.com", s.Domain)
	}
	if want := []int{80, 443}; !reflect.DeepEqual(s.ListenPorts, want) {
		t.Errorf("ports = %v, want %v", s.ListenPorts, want)
	}
}

// TestDiscover_FallbackRoots: a web root with two visible subdirectories and no
// vhosts produces two "root" sites.
func TestDiscover_FallbackRoots(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	disTestMkdir(t, rootsDir, "a.com")
	disTestMkdir(t, rootsDir, "b.com")

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 2 {
		t.Fatalf("want 2 root sites, got %d: %+v", len(sites), sites)
	}
	for _, s := range sites {
		if s.Source != "root" {
			t.Errorf("source = %q, want root", s.Source)
		}
	}
	got := []string{sites[0].Domain, sites[1].Domain}
	sort.Strings(got)
	if want := []string{"a.com", "b.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("domains = %v, want %v", got, want)
	}
}

// TestDiscover_FallbackSkipsVhostTwin: when a web-root subdir's path is exactly
// the docroot of an existing vhost, the fallback must not add a "root" twin.
func TestDiscover_FallbackSkipsVhostTwin(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	aRoot := disTestMkdir(t, rootsDir, "a.com")
	disTestMkdir(t, rootsDir, "b.com")

	// nginx vhost whose docroot is precisely the a.com subdir under the root.
	disTestWriteFile(t, nginxDir, "a.conf",
		disTestNginxBlock("a.com", "80", filepath.ToSlash(aRoot)))

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 2 {
		t.Fatalf("want 2 sites (a via nginx, b via root), got %d: %+v", len(sites), sites)
	}
	a := disTestFind(sites, "a.com", aRoot)
	if a == nil {
		t.Fatalf("a.com not found; sites=%+v", sites)
	}
	if a.Source != "nginx" {
		t.Errorf("a.com source = %q, want nginx (must not be a root twin)", a.Source)
	}
	b := disTestFind(sites, "b.com", filepath.Join(rootsDir, "b.com"))
	if b == nil {
		t.Fatalf("b.com not found; sites=%+v", sites)
	}
	if b.Source != "root" {
		t.Errorf("b.com source = %q, want root", b.Source)
	}
}

// TestDiscover_FallbackSkipsRunDirectoryParent: with the BaoTa "运行目录"/run-
// directory layout the site home (/www/wwwroot/<domain>) exists on disk but the
// vhost roots one level deeper at .../<domain>/public. The intermediate site dir
// must NOT be synthesized as a phantom "root" twin of the tenant already served
// by the vhost — otherwise the audit reports the single tenant as nested under
// itself (spurious HIGH nested_docroot) plus a false no_user_separation.
func TestDiscover_FallbackSkipsRunDirectoryParent(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	_ = disTestMkdir(t, rootsDir, "shop.com")
	publicDir := disTestMkdir(t, rootsDir, filepath.Join("shop.com", "public"))
	disTestWriteFile(t, nginxDir, "shop.conf",
		disTestNginxBlock("shop.com", "80", filepath.ToSlash(publicDir)))

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	// Exactly one tenant: the nginx vhost at .../public.
	if len(sites) != 1 {
		t.Fatalf("want 1 site (no phantom run-directory parent), got %d: %+v", len(sites), sites)
	}
	s := sites[0]
	if s.Source != "nginx" {
		t.Errorf("source = %q, want nginx", s.Source)
	}
	if want := filepath.Clean(publicDir); s.DocRoot != want {
		t.Errorf("docroot = %q, want %q", s.DocRoot, want)
	}
	// The intermediate site dir must not appear as a "root" twin.
	if twin := disTestFind(sites, "shop.com", filepath.Clean(filepath.Join(rootsDir, "shop.com"))); twin != nil {
		t.Errorf("phantom run-directory parent leaked into discovery: %+v", twin)
	}
	// And the isolation audit must stay silent for a correctly-isolated tenant.
	for _, f := range auditIsolation(sites, nil) {
		if f.ID == "nested_docroot" || f.ID == "no_user_separation" {
			t.Errorf("single-tenant run-directory layout fired %s: %+v", f.ID, f)
		}
	}
}

// TestDiscover_CatchAllDefaultVhostRejected: a BaoTa/aaPanel default catch-all
// server block (server_name "_") pointing at the root-owned nginx install tree is
// host infrastructure, not a tenant. It must be dropped so it never raises a
// spurious docroot_owner_root or pollutes the site census; genuine named vhosts in
// the same directory are unaffected.
func TestDiscover_CatchAllDefaultVhostRejected(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	disTestWriteFile(t, nginxDir, "0.default.conf",
		disTestNginxBlock("_", "80", "/www/server/nginx/html"))
	disTestWriteFile(t, nginxDir, "shop.conf",
		disTestNginxBlock("shop.com", "80", "/www/wwwroot/shop.com"))

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 1 {
		t.Fatalf("want 1 site (catch-all dropped, named kept), got %d: %+v", len(sites), sites)
	}
	if sites[0].Domain != "shop.com" {
		t.Errorf("domain = %q, want shop.com", sites[0].Domain)
	}
	// No empty-domain (catch-all) site may survive discovery.
	for _, s := range sites {
		if s.Domain == "" {
			t.Errorf("a catch-all/empty-domain vhost leaked into discovery: %+v", s)
		}
	}
}

// TestDiscover_HiddenDirIgnored: a hidden subdirectory (starting with ".") in a
// web root is not turned into a site.
func TestDiscover_HiddenDirIgnored(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	disTestMkdir(t, rootsDir, "visible.com")
	disTestMkdir(t, rootsDir, ".hidden")

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 1 {
		t.Fatalf("want 1 site (hidden dir ignored), got %d: %+v", len(sites), sites)
	}
	if sites[0].Domain != "visible.com" {
		t.Errorf("domain = %q, want visible.com", sites[0].Domain)
	}
}

// TestDiscover_SortedByDocRoot: results are deterministically ordered by
// docroot.
func TestDiscover_SortedByDocRoot(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	rootsDir := t.TempDir()

	disTestMkdir(t, rootsDir, "a.com")
	disTestMkdir(t, rootsDir, "z.com")
	disTestMkdir(t, rootsDir, "m.com")

	sites := discoverSites(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{rootsDir},
		MaxSites:        128,
	}, nil)

	if len(sites) != 3 {
		t.Fatalf("want 3 sites, got %d: %+v", len(sites), sites)
	}
	for i := 1; i < len(sites); i++ {
		if sites[i-1].DocRoot > sites[i].DocRoot {
			t.Errorf("not sorted by docroot: %q before %q",
				sites[i-1].DocRoot, sites[i].DocRoot)
		}
	}
}

// TestDiscover_PHPFromSocket exercises the cosmetic PHP-version extractor.
func TestDiscover_PHPFromSocket(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/tmp/php-cgi-74.sock", "7.4"},
		{"php-fpm-80.sock", "8.0"},
		{"/run/php/php7.4-fpm.sock", "7.4"},
		{"/tmp/php-cgi-56.sock", "5.6"},
		{"unix:/dev/shm/foo.sock", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := disPHPFromSocket(c.in); got != c.want {
			t.Errorf("disPHPFromSocket(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
