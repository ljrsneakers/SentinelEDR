package scan

import (
	"sync"
	"testing"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/storage"
)

// TestSiteResolverLongestPrefix asserts the most specific (longest) doc_root wins
// and that a path under no known root resolves to "".
func TestSiteResolverLongestPrefix(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{
		{siteID: "site-a", docRoot: "/www/a"},
		{siteID: "site-sub", docRoot: "/www/a/sub"},
	})
	cases := []struct{ path, want string }{
		{"/www/a/sub/x.php", "site-sub"},
		{"/www/a/y.php", "site-a"},
		{"/www/other/z", ""},
	}
	for _, c := range cases {
		if got := r.Resolve("srv1", c.path); got != c.want {
			t.Errorf("Resolve(srv1, %q) = %q, want %q", c.path, got, c.want)
		}
	}
}

// TestSiteResolverBoundarySibling asserts a doc_root never matches a sibling that
// merely shares a textual prefix (/www/a must not swallow /www/ab).
func TestSiteResolverBoundarySibling(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
	if got := r.Resolve("srv1", "/www/ab/x"); got != "" {
		t.Errorf("sibling path must not match: got %q, want %q", got, "")
	}
}

// TestSiteResolverExactRoot asserts a path exactly equal to a doc_root resolves.
func TestSiteResolverExactRoot(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
	if got := r.Resolve("srv1", "/www/a"); got != "site-a" {
		t.Errorf("exact-root Resolve = %q, want site-a", got)
	}
}

// TestSiteResolverUnknownAndEmpty asserts an unknown server and an empty/whitespace
// path both resolve to "".
func TestSiteResolverUnknownAndEmpty(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
	if got := r.Resolve("unknown-srv", "/www/a"); got != "" {
		t.Errorf("unknown server Resolve = %q, want %q", got, "")
	}
	if got := r.Resolve("srv1", ""); got != "" {
		t.Errorf("empty path Resolve = %q, want %q", got, "")
	}
	if got := r.Resolve("srv1", "   "); got != "" {
		t.Errorf("whitespace path Resolve = %q, want %q", got, "")
	}
}

// TestSiteResolverDedupFirstWins asserts Set de-dups by doc_root keeping the first
// occurrence's siteID.
func TestSiteResolverDedupFirstWins(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{
		{siteID: "first", docRoot: "/www/a"},
		{siteID: "second", docRoot: "/www/a"},
	})
	if got := r.Resolve("srv1", "/www/a"); got != "first" {
		t.Errorf("dedup first-wins Resolve = %q, want first", got)
	}
}

// TestSiteResolverDropsJunk asserts entries with an empty siteID or empty/"."
// docRoot are dropped, while a valid entry alongside them still resolves.
func TestSiteResolverDropsJunk(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{
		{siteID: "", docRoot: "/www/a"},        // empty id -> dropped
		{siteID: "ok", docRoot: ""},            // empty root -> dropped
		{siteID: "dot", docRoot: "."},          // "." root -> dropped
		{siteID: "good", docRoot: "/www/good"}, // valid -> kept
	})
	if got := r.Resolve("srv1", "/www/a/x"); got != "" {
		t.Errorf("empty-id entry must be dropped: Resolve = %q, want %q", got, "")
	}
	if got := r.Resolve("srv1", "/www/good/index.php"); got != "good" {
		t.Errorf("valid entry must survive: Resolve = %q, want good", got)
	}
}

// TestSiteResolverReplaceAndRemove asserts a second Set replaces the table and that
// Set with an empty slice removes the server entirely.
func TestSiteResolverReplaceAndRemove(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
	if got := r.Resolve("srv1", "/www/a"); got != "site-a" {
		t.Fatalf("precondition Resolve = %q, want site-a", got)
	}
	r.Set("srv1", []srRoot{}) // empty slice removes the server entry
	if got := r.Resolve("srv1", "/www/a"); got != "" {
		t.Errorf("after removal Resolve = %q, want %q", got, "")
	}
}

// TestSiteResolverConcurrentAccess exercises the RWMutex under `go test -race` by
// racing Set (Lock) against Resolve (RLock). It asserts no panic/race, not a value.
func TestSiteResolverConcurrentAccess(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		if i%2 == 0 {
			go func() {
				defer wg.Done()
				r.Set("srv1", []srRoot{{siteID: "site-a", docRoot: "/www/a"}})
			}()
		} else {
			go func() {
				defer wg.Done()
				_ = r.Resolve("srv1", "/www/a/x")
			}()
		}
	}
	wg.Wait()
}

// TestSrWithin exercises the boundary-aware prefix test directly.
func TestSrWithin(t *testing.T) {
	cases := []struct {
		root, target string
		want         bool
	}{
		{"/www/a", "/www/a", true},   // exact
		{"/www/a", "/www/a/b", true}, // nested
		{"/www/a", "/www/ab", false}, // sibling sharing a textual prefix
		{"/www/a", "/www/", false},   // shorter path
		{"/", "/anything", true},     // root of everything
	}
	for _, c := range cases {
		if got := srWithin(c.root, c.target); got != c.want {
			t.Errorf("srWithin(%q, %q) = %v, want %v", c.root, c.target, got, c.want)
		}
	}
}

// TestParseSiteCensusValid asserts a well-formed inventory event yields the mapped
// SiteInput records and ok=true.
func TestParseSiteCensusValid(t *testing.T) {
	e := model.Event{Data: map[string]any{
		"category": "inventory",
		"site_records": []any{
			map[string]any{
				"doc_root":    "/www/a",
				"domain":      "a.com",
				"system_user": "www",
				"php_version": "8.1",
			},
		},
	}}
	got, ok := parseSiteCensus(e)
	if !ok {
		t.Fatal("parseSiteCensus ok = false, want true for inventory event")
	}
	if len(got) != 1 {
		t.Fatalf("records = %d, want 1", len(got))
	}
	want := storage.SiteInput{Domain: "a.com", DocRoot: "/www/a", SystemUser: "www", PHPVersion: "8.1"}
	if got[0] != want {
		t.Errorf("record = %+v, want %+v", got[0], want)
	}
}

// TestParseSiteCensusRejectsEmptyDocRoot asserts a replacement snapshot is
// all-or-nothing: one bad record cannot be skipped while a sibling is applied.
func TestParseSiteCensusRejectsEmptyDocRoot(t *testing.T) {
	e := model.Event{Data: map[string]any{
		"category": "inventory",
		"site_records": []any{
			map[string]any{"doc_root": "   ", "domain": "blank.com"}, // trims to empty -> skipped
			map[string]any{"doc_root": "/www/b", "domain": "b.com"},
		},
	}}
	if got, ok := parseSiteCensus(e); ok || got != nil {
		t.Fatalf("records = (%+v,%v), want whole snapshot rejected", got, ok)
	}
}

// TestParseSiteCensusWrongCategory asserts a non-inventory event yields (nil,false).
func TestParseSiteCensusWrongCategory(t *testing.T) {
	e := model.Event{Data: map[string]any{
		"category":     "weakness",
		"site_records": []any{map[string]any{"doc_root": "/www/a"}},
	}}
	if got, ok := parseSiteCensus(e); ok || got != nil {
		t.Fatalf("non-inventory = (%+v, %v), want (nil, false)", got, ok)
	}
}

// TestParseSiteCensusMissingRecordsAndNilData asserts a missing site_records field
// and nil Data both yield (nil,false).
func TestParseSiteCensusMissingRecordsAndNilData(t *testing.T) {
	missing := model.Event{Data: map[string]any{"category": "inventory"}}
	if got, ok := parseSiteCensus(missing); ok || got != nil {
		t.Fatalf("missing site_records = (%+v, %v), want (nil, false)", got, ok)
	}
	if got, ok := parseSiteCensus(model.Event{}); ok || got != nil {
		t.Fatalf("nil Data = (%+v, %v), want (nil, false)", got, ok)
	}
}

// TestParseSiteCensusRejectsNonStringDocRoot asserts type confusion invalidates
// the whole replacement snapshot instead of deleting the skipped site's row.
func TestParseSiteCensusRejectsNonStringDocRoot(t *testing.T) {
	e := model.Event{Data: map[string]any{
		"category": "inventory",
		"site_records": []any{
			map[string]any{"doc_root": 123, "domain": "num.com"}, // non-string -> skipped
			map[string]any{"doc_root": "/www/c", "domain": "c.com"},
		},
	}}
	if got, ok := parseSiteCensus(e); ok || got != nil {
		t.Fatalf("records = (%+v,%v), want whole snapshot rejected", got, ok)
	}
}

func TestParseSiteCensusRejectsOversizedBeforeAllocation(t *testing.T) {
	records := make([]any, storage.MaxSiteCensusRecords+1)
	for i := range records {
		records[i] = map[string]any{"doc_root": "/www/a"}
	}
	e := model.Event{Data: map[string]any{"category": "inventory", "site_records": records}}
	if got, ok := parseSiteCensus(e); ok || got != nil {
		t.Fatalf("oversized census = (%+v,%v), want rejected", got, ok)
	}
}

// TestSrRootsFromStorage asserts the storage projection is adapted field-for-field
// and that the adapted roots resolve as expected once loaded.
func TestSrRootsFromStorage(t *testing.T) {
	in := []storage.SiteRoot{
		{SiteID: "s1", DocRoot: "/www/a", Domain: "A.Example"},
		{SiteID: "s2", DocRoot: "/www/b", Domain: "b.example"},
	}
	roots := srRootsFromStorage(in)
	if len(roots) != 2 {
		t.Fatalf("roots = %d, want 2", len(roots))
	}
	// Same-package access to the unexported fields.
	if roots[0].siteID != "s1" || roots[0].docRoot != "/www/a" || roots[0].domain != "A.Example" {
		t.Errorf("roots[0] = %+v, want {siteID:s1 docRoot:/www/a}", roots[0])
	}
	if roots[1].siteID != "s2" || roots[1].docRoot != "/www/b" {
		t.Errorf("roots[1] = %+v, want {siteID:s2 docRoot:/www/b}", roots[1])
	}
	// And end-to-end through the resolver.
	r := newSiteResolver()
	r.Set("srv1", roots)
	if got := r.Resolve("srv1", "/www/a/x.php"); got != "s1" {
		t.Errorf("Resolve(/www/a/x.php) = %q, want s1", got)
	}
	if got := r.Resolve("srv1", "/www/b/y.php"); got != "s2" {
		t.Errorf("Resolve(/www/b/y.php) = %q, want s2", got)
	}
	if got := r.ResolveReference("srv1", " A.EXAMPLE "); got != "s1" {
		t.Errorf("ResolveReference(A.EXAMPLE) = %q, want s1", got)
	}
	if got := r.ResolveStamp("srv1", "/www/a/x.php"); got != (siteStamp{siteID: "s1", kind: storage.EventSiteMatchPath, value: "/www/a"}) {
		t.Errorf("ResolveStamp = %+v, want path proof", got)
	}
	if got := r.ResolveReferenceStamp("srv1", " A.EXAMPLE "); got != (siteStamp{siteID: "s1", kind: storage.EventSiteMatchDomain, value: "a.example"}) {
		t.Errorf("ResolveReferenceStamp(domain) = %+v", got)
	}
	if got := r.ResolveReferenceStamp("srv1", "S1"); got != (siteStamp{siteID: "s1", kind: storage.EventSiteMatchID}) {
		t.Errorf("ResolveReferenceStamp(id) = %+v", got)
	}
}

func TestSiteResolverRejectsAmbiguousOrCrossServerReference(t *testing.T) {
	r := newSiteResolver()
	r.Set("srv1", []srRoot{
		{siteID: "s1", docRoot: "/www/a", domain: "shared.example"},
		{siteID: "s2", docRoot: "/www/b", domain: "shared.example"},
	})
	r.Set("srv2", []srRoot{{siteID: "s3", docRoot: "/www/c", domain: "only.example"}})
	if got := r.ResolveReference("srv1", "shared.example"); got != "" {
		t.Fatalf("ambiguous domain resolved to %q, want empty", got)
	}
	if got := r.ResolveReference("srv1", "s3"); got != "" {
		t.Fatalf("cross-server ID resolved to %q, want empty", got)
	}
	if got := r.ResolveReference("srv1", "S2"); got != "s2" {
		t.Fatalf("canonical ID resolved to %q, want s2", got)
	}
}
