package wordpress

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sentineledr/agent/internal/collector/corecheck"
	"github.com/sentineledr/agent/internal/model"
)

const (
	wpMsgCoverageUnavailable = "wordpress core checksum coverage unavailable"
	wpMsgManifestRejected    = "wordpress core checksum manifest rejected"
)

// wpLogRecord is one captured log call: its message and every attribute value
// rendered as text, so assertions can scan everything a real handler would write.
type wpLogRecord struct {
	message string
	attrs   map[string]string
}

// wpLogCapture collects records from wpCaptureHandler.
type wpLogCapture struct {
	mu      sync.Mutex
	records []wpLogRecord
}

func (c *wpLogCapture) all() []wpLogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]wpLogRecord(nil), c.records...)
}

func (c *wpLogCapture) count(message string) int {
	n := 0
	for _, record := range c.all() {
		if record.message == message {
			n++
		}
	}
	return n
}

// assertNoneContain fails when any captured message or attribute value carries
// one of the forbidden substrings.
func (c *wpLogCapture) assertNoneContain(t *testing.T, forbidden ...string) {
	t.Helper()
	for _, record := range c.all() {
		values := []string{record.message}
		for _, value := range record.attrs {
			values = append(values, value)
		}
		for _, value := range values {
			for _, needle := range forbidden {
				if strings.Contains(value, needle) {
					t.Fatalf("log record %q leaked site-controlled text %q (value %d bytes)", record.message, needle, len(value))
				}
			}
		}
	}
}

// wpCaptureHandler is a capturing slog.Handler.
type wpCaptureHandler struct {
	sink  *wpLogCapture
	attrs []slog.Attr
}

func newWPCaptureLogger() (*slog.Logger, *wpLogCapture) {
	sink := &wpLogCapture{}
	return slog.New(wpCaptureHandler{sink: sink}), sink
}

func (h wpCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h wpCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	record := wpLogRecord{message: r.Message, attrs: map[string]string{}}
	for _, attr := range h.attrs {
		record.attrs[attr.Key] = attr.Value.String()
	}
	r.Attrs(func(attr slog.Attr) bool {
		record.attrs[attr.Key] = attr.Value.String()
		return true
	})
	h.sink.mu.Lock()
	h.sink.records = append(h.sink.records, record)
	h.sink.mu.Unlock()
	return nil
}

func (h wpCaptureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return wpCaptureHandler{sink: h.sink, attrs: append(append([]slog.Attr(nil), h.attrs...), attrs...)}
}

func (h wpCaptureHandler) WithGroup(string) slog.Handler { return h }

// wpVersionFile is the version.php body the discovery reader parses.
func wpVersionFile(version string) string {
	return "<?php\n$wp_version = '" + version + "';\n"
}

// wpWriteVersionSite (re)writes a minimal discoverable install whose
// wp-includes/version.php reports version.
func wpWriteVersionSite(t *testing.T, siteRoot, version string) {
	t.Helper()
	coreTestWriteFile(t, filepath.Join(siteRoot, "wp-includes", "version.php"), wpVersionFile(version))
}

func wpWriteVersionedManifest(t *testing.T, dir, version string, files []corecheck.FileDigest) {
	t.Helper()
	data, err := json.Marshal(corecheck.Manifest{
		Schema: corecheck.SchemaV1, Product: "wordpress", Version: version, Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	coreTestWriteFile(t, filepath.Join(dir, "wordpress", version+".json"), string(data))
}

func wpNoEmit(model.Event) error { return nil }

// TestMissingChecksumTableBoundedUnderVersionChurn rewrites one site's
// version.php with a new, well-formed but manifest-less version every round. Each
// new version is still reported exactly once, but the dedup table must stay at
// one entry per discovered site instead of accumulating every version ever seen.
//
// Falsification: drop the c.pruneMissingChecksums(sites) call from gatherSites
// and the table reaches 50 entries, failing the per-round bound.
func TestMissingChecksumTableBoundedUnderVersionChurn(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newWPCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)

	const rounds = 50
	for i := 0; i < rounds; i++ {
		wpWriteVersionSite(t, site, fmt.Sprintf("9.%d.0", i))
		c.scan(wpNoEmit)
		if got := len(c.missingChecksums); got > 1 {
			t.Fatalf("round %d: missingChecksums has %d entries, want <= 1 (one site)", i, got)
		}
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != rounds {
		t.Fatalf("coverage notices = %d, want %d (one per distinct missing version)", got, rounds)
	}
}

// TestMissingChecksumHostileVersionNeverLoggedOrKeyedRaw plants a ~60 KiB,
// newline-carrying version capture that changes every round — the shape an
// attacker who can write version.php controls. The raw capture must reach
// neither the log nor the dedup table; one fixed "<invalid>" notice is logged
// once and the table holds only that bounded label.
//
// Falsification: make checksumVersionLabel return its input unchanged and the
// raw 60 KiB value appears in the log and as a table key, failing both checks.
func TestMissingChecksumHostileVersionNeverLoggedOrKeyedRaw(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newWPCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)

	marker := strings.Repeat("Q", 60000)
	const rounds = 50
	for i := 0; i < rounds; i++ {
		wpWriteVersionSite(t, site, fmt.Sprintf("%d-%s\nforged=1 <script>", i, marker))
		if i == 0 {
			sites, _ := DiscoverSites([]string{webRoot}, 0)
			if len(sites) != 1 || len(sites[0].Version) < 60000 || !strings.Contains(sites[0].Version, "\n") {
				t.Fatalf("fixture did not yield the hostile version capture: %d sites", len(sites))
			}
		}
		c.scan(wpNoEmit)
		if got := len(c.missingChecksums); got > 1 {
			t.Fatalf("round %d: missingChecksums has %d entries, want <= 1", i, got)
		}
		for key := range c.missingChecksums {
			if key != checksumInvalidVersion || len(key) > checksumMaxVersionBytes {
				t.Fatalf("round %d: table key is %d bytes of site text, want the fixed %q", i, len(key), checksumInvalidVersion)
			}
		}
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != 1 {
		t.Fatalf("coverage notices = %d, want exactly 1 fixed invalid-version notice", got)
	}
	for _, record := range capture.all() {
		if record.message == wpMsgCoverageUnavailable && record.attrs["version"] != checksumInvalidVersion {
			t.Fatalf("coverage notice version attr = %d bytes, want %q", len(record.attrs["version"]), checksumInvalidVersion)
		}
	}
	capture.assertNoneContain(t, "QQQQQQQQ", "forged=1", "<script>", "\n")
}

// TestMissingChecksumLoggedOncePerVersionThenClearedByManifest pins the
// operator-facing contract: a standing gap is logged once (not every scan), a
// version change is logged once more, and once a trusted manifest for the
// current version appears its entry is deleted and exact verification runs and
// reports tamper exactly as before.
func TestMissingChecksumLoggedOncePerVersionThenClearedByManifest(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newWPCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)
	coreTestWriteFile(t, filepath.Join(site, "wp-admin", "admin.php"), "official-admin")

	wpWriteVersionSite(t, site, "9.0.0")
	for i := 0; i < 5; i++ {
		c.scan(wpNoEmit)
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != 1 {
		t.Fatalf("standing gap logged %d times over 5 scans, want 1", got)
	}
	if len(c.missingChecksums) != 1 || !c.missingChecksums["9.0.0"] {
		t.Fatalf("missingChecksums = %v, want only 9.0.0", c.missingChecksums)
	}

	wpWriteVersionSite(t, site, "9.0.1")
	for i := 0; i < 3; i++ {
		c.scan(wpNoEmit)
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != 2 {
		t.Fatalf("version change logged %d notices in total, want 2", got)
	}
	if len(c.missingChecksums) != 1 || !c.missingChecksums["9.0.1"] {
		t.Fatalf("missingChecksums = %v, want only 9.0.1 (old version pruned)", c.missingChecksums)
	}

	wpWriteVersionedManifest(t, manifestDir, "9.0.1", []corecheck.FileDigest{
		{Path: "wp-admin/admin.php", SHA256: wpChecksumDigest("official-admin")},
		{Path: "wp-includes/version.php", SHA256: wpChecksumDigest(wpVersionFile("9.0.1"))},
	})
	coreTestWriteFile(t, filepath.Join(site, "wp-admin", "admin.php"), "tampered-admin")
	var events []model.Event
	for i := 0; i < 2; i++ {
		c.scan(func(e model.Event) error { events = append(events, e); return nil })
	}
	if len(c.missingChecksums) != 0 {
		t.Fatalf("missingChecksums = %v, want empty once the manifest exists", c.missingChecksums)
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != 2 {
		t.Fatalf("coverage notices = %d after manifest arrived, want still 2", got)
	}
	modified := 0
	for _, e := range events {
		if e.Data["rule"] == "core_checksum_modified" {
			modified++
			if e.Data["checksum_version"] != "9.0.1" {
				t.Fatalf("checksum_version = %v, want 9.0.1", e.Data["checksum_version"])
			}
		}
	}
	if modified != 1 {
		t.Fatalf("core_checksum_modified events = %d, want 1 (exact verification still runs, dedup holds)", modified)
	}
}

// TestMissingChecksumPrunedWhenSiteDisappears proves the "site no longer
// present" half of the prune, and that a surviving site's standing gap is not
// re-logged by the prune.
func TestMissingChecksumPrunedWhenSiteDisappears(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	siteA, siteB := filepath.Join(webRoot, "a"), filepath.Join(webRoot, "b")
	log, capture := newWPCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)
	wpWriteVersionSite(t, siteA, "9.1.0")
	wpWriteVersionSite(t, siteB, "9.2.0")

	c.scan(wpNoEmit)
	if len(c.missingChecksums) != 2 {
		t.Fatalf("missingChecksums = %v, want both versions", c.missingChecksums)
	}
	if err := os.RemoveAll(siteB); err != nil {
		t.Fatal(err)
	}
	c.scan(wpNoEmit)
	c.scan(wpNoEmit)
	if len(c.missingChecksums) != 1 || !c.missingChecksums["9.1.0"] {
		t.Fatalf("missingChecksums = %v, want only the surviving site's 9.1.0", c.missingChecksums)
	}
	if got := capture.count(wpMsgCoverageUnavailable); got != 2 {
		t.Fatalf("coverage notices = %d, want 2 (surviving gap not re-logged)", got)
	}
}

// TestChecksumManifestRejectedLogOmitsRawVersion covers the other log site that
// carried the version: a Verify error (here a misconfigured relative manifest
// directory, which corecheck rejects before validating the version token).
func TestChecksumManifestRejectedLogOmitsRawVersion(t *testing.T) {
	log, capture := newWPCaptureLogger()
	c := New(Config{ChecksumManifestDir: "relative-manifests"}, log)
	hostile := strings.Repeat("Q", 65000) + "\nforged=1"
	if findings := c.checkCoreChecksums(Site{Root: t.TempDir(), Version: hostile}); len(findings) != 0 {
		t.Fatalf("findings = %+v", findings)
	}
	if got := capture.count(wpMsgManifestRejected); got != 1 {
		t.Fatalf("manifest-rejected notices = %d, want 1", got)
	}
	if len(c.missingChecksums) != 0 {
		t.Fatalf("a Verify error must not touch the missing table: %v", c.missingChecksums)
	}
	capture.assertNoneContain(t, "QQQQQQQQ", "forged=1")
}

func TestChecksumVersionLabel(t *testing.T) {
	cases := []struct {
		version string
		valid   bool
	}{
		{"6.8.1", true},
		{"6.8-RC1", true},
		{"1.0+build_2-rc.1", true},
		{"...", true},
		{strings.Repeat("9", 64), true},
		{strings.Repeat("9", 65), false},
		{"", false},
		{".", false},
		{"..", false},
		{"6.8.1 ", false},
		{" 6.8.1", false},
		{"6.8.1\nforged", false},
		{"6.8/../1", false},
		{"6.8\x001", false},
		{"6.8.1…", false},
		{"版本6.8", false},
		{"\xff", false},
		{checksumInvalidVersion, false},
	}
	for _, tc := range cases {
		if got := validChecksumVersion(tc.version); got != tc.valid {
			t.Errorf("validChecksumVersion(%q) = %v, want %v", tc.version, got, tc.valid)
		}
		want := checksumInvalidVersion
		if tc.valid {
			want = tc.version
		}
		if got := checksumVersionLabel(tc.version); got != want {
			t.Errorf("checksumVersionLabel(%q) = %q, want %q", tc.version, got, want)
		}
	}
}

// TestValidChecksumVersionMatchesCorecheck pins the hand-synced copy to
// corecheck's private token rule through Verify itself: a manifest file is
// planted wherever the filesystem allows, so a version corecheck accepts as a
// token is observable as found=true, while a rejected token stays found=false
// without touching the filesystem.
func TestValidChecksumVersionMatchesCorecheck(t *testing.T) {
	manifestDir, installRoot := t.TempDir(), t.TempDir()
	verifier := corecheck.New(manifestDir)
	candidates := []string{
		"", ".", "..", "...", "6.8.1", "6.8-RC1", "1.0+build_2-rc.1",
		strings.Repeat("9", 64), strings.Repeat("9", 65),
		"6.8.1 ", "6.8.1\nforged", "6.8/../1", "6.8.1…", "版本6.8", checksumInvalidVersion,
	}
	for b := 0; b < 256; b++ {
		candidates = append(candidates, "1"+string([]byte{byte(b)})+"2")
	}
	for _, version := range candidates {
		filename := filepath.Join(manifestDir, checksumScope.Product, version+".json")
		_ = os.MkdirAll(filepath.Dir(filename), 0o755)
		_ = os.WriteFile(filename, []byte("{"), 0o600)
		_, found, err := verifier.Verify(checksumScope, version, installRoot)
		if validChecksumVersion(version) {
			if !found {
				t.Errorf("version %q: local rule accepts but corecheck did not address a manifest (err=%v)", version, err)
			}
			continue
		}
		if found || err != nil {
			t.Errorf("version %q: local rule rejects but corecheck found=%v err=%v", version, found, err)
		}
	}
}
