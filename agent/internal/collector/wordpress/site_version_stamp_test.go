package wordpress

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

// wpStampEventText renders every field of an emitted event (title, message,
// trace key, entities and the whole Data bag, values unquoted) so a test can
// assert that site-controlled text reached none of them.
func wpStampEventText(e model.Event) string {
	return fmt.Sprintf("%v", e)
}

// TestStampSiteVersionMatchesCenterContract pins stampSite to the center's read
// contract for wp_version: an optional key that, when present, is 1..64 bytes of
// [A-Za-z0-9._+-] other than "." or "..". A well-formed version is stamped
// verbatim; anything else leaves the key absent (never an empty string, never
// the "<invalid>" log label, never a truncated fragment), and the shaped event
// carries none of the rejected text in any field.
//
// Falsification: restore the old `site.Version != ""` guard and every invalid
// case below stamps the raw value and fails.
func TestStampSiteVersionMatchesCenterContract(t *testing.T) {
	cases := []struct {
		version string
		stamp   bool
	}{
		{"6.8.1", true},
		{"6.8-RC1", true},
		{"6.6-alpha-58000", true},
		{"1.0+build_2-rc.1", true},
		{strings.Repeat("9", 64), true},
		{"", false},
		{".", false},
		{"..", false},
		{strings.Repeat("9", 65), false},
		{" 6.8.1", false},
		{"6.8.1 ", false},
		{"6.8.1\nforged=1", false},
		{"6.8\x001", false},
		{"6.8.1…", false},
		{"版本6.8", false},
		{"\xff", false},
		{"6.8/../1", false},
		{checksumInvalidVersion, false},
		{"7-" + strings.Repeat("Q", 60000) + "\nforged=1 <script>", false},
	}
	c := New(Config{}, nil)
	for _, tc := range cases {
		f := uplPHPFinding("/www/wwwroot/site/wp-content/uploads/a.php")
		stampSite(&f, Site{Root: "/www/wwwroot/site", Version: tc.version})
		got, present := f.Data["wp_version"]
		if tc.stamp {
			if !present || got != tc.version {
				t.Errorf("version %q: wp_version = %v (present %v), want it stamped verbatim", tc.version, got, present)
			}
		} else if present {
			t.Errorf("version %d bytes: wp_version stamped (%d bytes), want the key absent", len(tc.version), len(fmt.Sprint(got)))
		}
		if f.Data["site"] != "/www/wwwroot/site" {
			t.Errorf("version %q: site = %v, want the install root", tc.version, f.Data["site"])
		}
		event := c.event(f)
		if _, ok := event.Data["wp_version"]; ok != tc.stamp {
			t.Errorf("version %d bytes: event wp_version present = %v, want %v", len(tc.version), ok, tc.stamp)
		}
		// Values of one or two bytes ("." / "..") occur naturally in paths, so
		// only distinctive rejected text is searched for.
		if !tc.stamp && len(tc.version) > 2 && strings.Contains(wpStampEventText(event), tc.version) {
			t.Errorf("version %d bytes: rejected site text reached the event", len(tc.version))
		}
	}
}

// TestStampSiteKeepsCheckerSetVersion preserves the existing "never override a
// checker" rule: a wp_version a checker set explicitly survives stamping.
func TestStampSiteKeepsCheckerSetVersion(t *testing.T) {
	f := Finding{Data: map[string]any{"wp_version": "checker-set"}}
	stampSite(&f, Site{Root: "/www/wwwroot/site", Version: "6.8.1"})
	if f.Data["wp_version"] != "checker-set" {
		t.Fatalf("wp_version = %v, want the checker's value kept", f.Data["wp_version"])
	}
	nilData := Finding{}
	stampSite(&nilData, Site{Root: "/www/wwwroot/site", Version: "6.8.1"})
	if nilData.Data["wp_version"] != "6.8.1" || nilData.Data["site"] != "/www/wwwroot/site" {
		t.Fatalf("nil Data stamp = %v", nilData.Data)
	}
}

// TestScanFindingsOmitHostileWPVersion runs the real collector over a site whose
// writable version.php yields a ~60 KiB, newline-carrying version capture and
// whose uploads directory holds a dropped PHP file. The uploads_php finding must
// still be emitted unchanged in every other respect, with wp_version absent and
// the detail bag at the center's no-version shape (7 keys); no emitted event may
// carry any of the hostile text.
//
// Falsification: restore the old guard and the finding carries the 60 KiB value
// as wp_version, failing the absence, key-count and leak checks.
func TestScanFindingsOmitHostileWPVersion(t *testing.T) {
	webRoot := t.TempDir()
	site := filepath.Join(webRoot, "site")
	marker := strings.Repeat("Q", 60000)
	wpWriteVersionSite(t, site, "7-"+marker+"\nforged=1 <script>")
	coreTestWriteFile(t, filepath.Join(site, "wp-content", "uploads", "2026", "a.php"), "<?php echo 1;\n")

	sites, _ := DiscoverSites([]string{webRoot}, 0)
	if len(sites) != 1 || len(sites[0].Version) < 60000 || !strings.Contains(sites[0].Version, "\n") {
		t.Fatalf("fixture did not yield the hostile version capture: %d sites", len(sites))
	}

	var events []model.Event
	c := New(Config{Roots: []string{webRoot}}, nil)
	c.scan(func(e model.Event) error { events = append(events, e); return nil })

	uploads := 0
	for _, e := range events {
		// Only findings are in scope: the version inventory snapshot is a separate
		// channel whose version field is bounded by cmsinventory.ValidComponent
		// (<= 512 bytes, no NUL/CR/LF) and re-validated by the center's matcher.
		if e.Type != model.EventIntegrity {
			continue
		}
		text := wpStampEventText(e)
		for _, needle := range []string{"QQQQQQQQ", "forged=1", "<script>"} {
			if strings.Contains(text, needle) {
				t.Fatalf("finding %q carries hostile version text %q", e.Title, needle)
			}
		}
		if _, ok := e.Data["wp_version"]; ok {
			t.Fatalf("event %q carries wp_version for an invalid site version", e.Title)
		}
		if e.Data["rule"] == "uploads_php" {
			uploads++
			if e.Data["site"] != site || e.Data["basis"] != "location" || e.Severity != model.SevCritical {
				t.Fatalf("uploads_php finding changed: severity=%s data=%v", e.Severity, e.Data)
			}
			if len(e.Data) != 7 {
				t.Fatalf("uploads_php detail has %d keys, want 7 (center no-version shape): %v", len(e.Data), e.Data)
			}
		}
	}
	if uploads != 1 {
		t.Fatalf("uploads_php events = %d, want 1 (detection must not depend on the version)", uploads)
	}
}

// TestScanFindingsStampValidWPVersionVerbatim covers the legitimate path: with a
// well-formed version the structural finding carries it verbatim (center shape 7
// + wp_version = 8 keys), and an exact-verification finding still carries a
// wp_version equal to checksum_version inside the center's fixed 13-key detail.
func TestScanFindingsStampValidWPVersionVerbatim(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	const version = "6.8.1"
	wpWriteVersionSite(t, site, version)
	coreTestWriteFile(t, filepath.Join(site, "wp-admin", "admin.php"), "tampered-admin")
	coreTestWriteFile(t, filepath.Join(site, "wp-content", "uploads", "a.php"), "<?php echo 1;\n")
	wpWriteVersionedManifest(t, manifestDir, version, []corecheck.FileDigest{
		{Path: "wp-admin/admin.php", SHA256: wpChecksumDigest("official-admin")},
		{Path: "wp-includes/version.php", SHA256: wpChecksumDigest(wpVersionFile(version))},
	})

	var events []model.Event
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, nil)
	c.scan(func(e model.Event) error { events = append(events, e); return nil })

	uploads, modified := 0, 0
	for _, e := range events {
		switch e.Data["rule"] {
		case "uploads_php":
			uploads++
			if e.Data["wp_version"] != version || len(e.Data) != 8 {
				t.Fatalf("uploads_php: wp_version=%v keys=%d, want %q verbatim and 8 keys", e.Data["wp_version"], len(e.Data), version)
			}
		case "core_checksum_modified":
			modified++
			if e.Data["wp_version"] != version || e.Data["checksum_version"] != version || len(e.Data) != 13 {
				t.Fatalf("core_checksum_modified: wp_version=%v checksum_version=%v keys=%d, want both %q and 13 keys",
					e.Data["wp_version"], e.Data["checksum_version"], len(e.Data), version)
			}
		}
	}
	if uploads != 1 || modified != 1 {
		t.Fatalf("uploads_php=%d core_checksum_modified=%d, want 1 each", uploads, modified)
	}
}
