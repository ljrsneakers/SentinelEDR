package eyoucms

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

// eyStampEventText renders every field of an emitted event (title, message,
// trace key, entities and the whole Data bag, values unquoted) so a test can
// assert that site-controlled text reached none of them.
func eyStampEventText(e model.Event) string {
	return fmt.Sprintf("%v", e)
}

// eyStampUploadsFinding is the ey_uploads_php finding for a fixed path, built by
// the real checker helper so the test exercises a production finding shape.
func eyStampUploadsFinding() Finding {
	return uplScanPHP("/www/wwwroot/site/uploads/a.php", "uploads")
}

// TestStampSiteVersionMatchesCenterContract pins stampSite to the center's read
// contract for eyou_version: an optional key that, when present, is 1..64 bytes
// of [A-Za-z0-9._+-] other than "." or "..". A well-formed version is stamped
// verbatim; anything else leaves the key absent (never an empty string, never
// the "<invalid>" log label, never the reader's 32-rune truncated fragment), and
// the shaped event carries none of the rejected text in any field. The 60 KiB
// newline case bypasses readEyouVersion's cap so the bound does not depend on
// the reader.
//
// Falsification: restore the old `site.Version != ""` guard and every invalid
// case below stamps the raw value and fails.
func TestStampSiteVersionMatchesCenterContract(t *testing.T) {
	cases := []struct {
		version string
		stamp   bool
	}{
		{"v1.6.8", true},
		{"1.6.7", true},
		{"V1.5.9-beta_2", true},
		{"1.0+build_2-rc.1", true},
		{strings.Repeat("9", 64), true},
		{"", false},
		{".", false},
		{"..", false},
		{strings.Repeat("9", 65), false},
		{"v1.6.8 build 20260101", false},
		{"v1.6.8\nforged=1", false},
		{"v1.6\x008", false},
		{"版本v1.6.8", false},
		{"\xff", false},
		{"v1/../8", false},
		{checksumInvalidVersion, false},
		{"99版本" + strings.Repeat("Q", 28) + "…", false},
		{"7-" + strings.Repeat("Q", 60000) + "\nforged=1 <script>", false},
	}
	c := New(Config{}, nil)
	for _, tc := range cases {
		f := eyStampUploadsFinding()
		stampSite(&f, Site{Root: "/www/wwwroot/site", Version: tc.version})
		got, present := f.Data["eyou_version"]
		if tc.stamp {
			if !present || got != tc.version {
				t.Errorf("version %q: eyou_version = %v (present %v), want it stamped verbatim", tc.version, got, present)
			}
		} else if present {
			t.Errorf("version %d bytes: eyou_version stamped (%d bytes), want the key absent", len(tc.version), len(fmt.Sprint(got)))
		}
		if f.Data["site"] != "/www/wwwroot/site" {
			t.Errorf("version %q: site = %v, want the install root", tc.version, f.Data["site"])
		}
		event := c.event(f)
		if _, ok := event.Data["eyou_version"]; ok != tc.stamp {
			t.Errorf("version %d bytes: event eyou_version present = %v, want %v", len(tc.version), ok, tc.stamp)
		}
		// Values of one or two bytes ("." / "..") occur naturally in paths, so
		// only distinctive rejected text is searched for.
		if !tc.stamp && len(tc.version) > 2 && strings.Contains(eyStampEventText(event), tc.version) {
			t.Errorf("version %d bytes: rejected site text reached the event", len(tc.version))
		}
	}
}

// TestStampSiteKeepsCheckerSetVersion preserves the existing "never override a
// checker" rule: an eyou_version a checker set explicitly survives stamping.
func TestStampSiteKeepsCheckerSetVersion(t *testing.T) {
	f := Finding{Data: map[string]any{"eyou_version": "checker-set"}}
	stampSite(&f, Site{Root: "/www/wwwroot/site", Version: "v1.6.8"})
	if f.Data["eyou_version"] != "checker-set" {
		t.Fatalf("eyou_version = %v, want the checker's value kept", f.Data["eyou_version"])
	}
	nilData := Finding{}
	stampSite(&nilData, Site{Root: "/www/wwwroot/site", Version: "v1.6.8"})
	if nilData.Data["eyou_version"] != "v1.6.8" || nilData.Data["site"] != "/www/wwwroot/site" {
		t.Fatalf("nil Data stamp = %v", nilData.Data)
	}
}

// TestScanFindingsOmitHostileEyouVersion runs the real collector over a site
// whose writable version.txt first line is non-ASCII and longer than the reader's
// 32-rune cap, and whose uploads directory holds a dropped PHP file. The
// ey_uploads_php finding must still be emitted unchanged in every other respect,
// with eyou_version absent and the detail bag at the center's no-version shape
// (7 keys); no emitted event may carry any of the hostile text.
//
// Falsification: restore the old guard and the finding carries the truncated
// fragment as eyou_version, failing the absence, key-count and leak checks.
func TestScanFindingsOmitHostileEyouVersion(t *testing.T) {
	webRoot := t.TempDir()
	site := filepath.Join(webRoot, "site")
	eyMissingWriteSite(t, site, "99版本"+strings.Repeat("Q", 4000)+" forged=1")
	coreWriteFile(t, filepath.Join(site, "uploads", "2026", "a.php"), "<?php echo 1;\n")

	sites, _ := DiscoverSites([]string{webRoot}, 0)
	if len(sites) != 1 || !strings.Contains(sites[0].Version, "版本QQQQ") {
		t.Fatalf("fixture did not yield the hostile version line: %d sites", len(sites))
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
		text := eyStampEventText(e)
		for _, needle := range []string{"版本", "QQQQ", "forged=1"} {
			if strings.Contains(text, needle) {
				t.Fatalf("finding %q carries hostile version text %q", e.Title, needle)
			}
		}
		if _, ok := e.Data["eyou_version"]; ok {
			t.Fatalf("event %q carries eyou_version for an invalid site version", e.Title)
		}
		if e.Data["rule"] == "ey_uploads_php" {
			uploads++
			if e.Data["site"] != site || e.Severity != model.SevCritical {
				t.Fatalf("ey_uploads_php finding changed: severity=%s data=%v", e.Severity, e.Data)
			}
			if len(e.Data) != 7 {
				t.Fatalf("ey_uploads_php detail has %d keys, want 7 (center no-version shape): %v", len(e.Data), e.Data)
			}
		}
	}
	if uploads != 1 {
		t.Fatalf("ey_uploads_php events = %d, want 1 (detection must not depend on the version)", uploads)
	}
}

// TestScanFindingsStampValidEyouVersionVerbatim covers the legitimate path: with
// a well-formed version the structural finding carries it verbatim (center shape
// 7 + eyou_version = 8 keys), and an exact-verification finding still carries an
// eyou_version equal to checksum_version inside the center's fixed 13-key detail.
func TestScanFindingsStampValidEyouVersionVerbatim(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	const version = "v1.6.8"
	eyMissingWriteSite(t, site, version)
	coreWriteFile(t, filepath.Join(site, "core", "base.php"), "tampered-core")
	coreWriteFile(t, filepath.Join(site, "uploads", "a.php"), "<?php echo 1;\n")
	eyMissingWriteManifest(t, manifestDir, version, []corecheck.FileDigest{
		{Path: "core/base.php", SHA256: eyChecksumDigest("official-core")},
	})

	var events []model.Event
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, nil)
	c.scan(func(e model.Event) error { events = append(events, e); return nil })

	uploads, modified := 0, 0
	for _, e := range events {
		switch e.Data["rule"] {
		case "ey_uploads_php":
			uploads++
			if e.Data["eyou_version"] != version || len(e.Data) != 8 {
				t.Fatalf("ey_uploads_php: eyou_version=%v keys=%d, want %q verbatim and 8 keys", e.Data["eyou_version"], len(e.Data), version)
			}
		case "ey_core_checksum_modified":
			modified++
			if e.Data["eyou_version"] != version || e.Data["checksum_version"] != version || len(e.Data) != 13 {
				t.Fatalf("ey_core_checksum_modified: eyou_version=%v checksum_version=%v keys=%d, want both %q and 13 keys",
					e.Data["eyou_version"], e.Data["checksum_version"], len(e.Data), version)
			}
		}
	}
	if uploads != 1 || modified != 1 {
		t.Fatalf("ey_uploads_php=%d ey_core_checksum_modified=%d, want 1 each", uploads, modified)
	}
}
