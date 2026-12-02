package wordpress

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

// TestChecksumFindingTruncatesOversizedTarget proves a pathologically long core
// path — one corecheck's fd-relative walk can build without hitting PATH_MAX, or
// one produced by joining a normal relative path onto a very long site.Root —
// cannot poison the tenant's findings list. checksumFinding must bound the Target
// and Entities["file"] well under the center's 8192-byte finding-entity cap while
// still reporting the unexpected file at SevHigh, and must keep the site.Root
// prefix so the finding still points into the right installation.
//
// Falsification: revert checksum.go's `target := truncate(...)` to the bare
// filepath.Join and the emitted entity is ~20 KB, so the <=8192-byte assertion
// fails; restoring the truncate makes it pass.
func TestChecksumFindingTruncatesOversizedTarget(t *testing.T) {
	site := Site{Root: "/www/wwwroot/site", Version: "6.8.1"}
	huge := strings.Repeat("a", 20000)
	f := checksumFinding(site, corecheck.Issue{Kind: corecheck.IssueUnexpected, Path: huge}, false)

	if f.Severity != model.SevHigh {
		t.Fatalf("severity = %v, want SevHigh — finding must still fire", f.Severity)
	}
	if f.ID != "core_checksum_unexpected" {
		t.Fatalf("id = %q, want core_checksum_unexpected", f.ID)
	}
	if got := utf8.RuneCountInString(f.Target); got > checksumMaxTargetLen+1 {
		t.Fatalf("Target = %d runes, want <= %d (cap + ellipsis)", got, checksumMaxTargetLen+1)
	}
	if got := len(f.Target); got > 8192 {
		t.Fatalf("Target = %d bytes, exceeds center finding-entity cap 8192", got)
	}
	if f.Entities["file"] != f.Target {
		t.Fatalf("Entities[file]=%q != Target=%q", f.Entities["file"], f.Target)
	}
	if !strings.HasPrefix(f.Target, site.Root) {
		t.Fatalf("Target %q lost site.Root prefix %q", f.Target, site.Root)
	}
}

// TestChecksumFindingKeepsShortTargetVerbatim guards the common path: a normal
// core path is emitted unchanged (no ellipsis, no perturbation) so the truncation
// only ever affects pathological input.
func TestChecksumFindingKeepsShortTargetVerbatim(t *testing.T) {
	site := Site{Root: "/www/wwwroot/site", Version: "6.8.1"}
	f := checksumFinding(site, corecheck.Issue{Kind: corecheck.IssueUnexpected, Path: "wp-includes/dropper.php"}, false)
	want := "/www/wwwroot/site/wp-includes/dropper.php"
	if f.Target != want {
		t.Fatalf("Target = %q, want %q (short path must pass through untouched)", f.Target, want)
	}
}
