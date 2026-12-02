package eyoucms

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
	eyMissingMsgCoverage = "eyoucms core checksum coverage unavailable"
	eyMissingMsgRejected = "eyoucms core checksum manifest rejected"
)

// eyMissingLogRecord is one captured log call: its message and every attribute
// value rendered as text, so assertions scan everything a real handler writes.
type eyMissingLogRecord struct {
	message string
	attrs   map[string]string
}

// eyMissingLogCapture collects records from eyMissingCaptureHandler.
type eyMissingLogCapture struct {
	mu      sync.Mutex
	records []eyMissingLogRecord
}

func (c *eyMissingLogCapture) all() []eyMissingLogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]eyMissingLogRecord(nil), c.records...)
}

func (c *eyMissingLogCapture) count(message string) int {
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
func (c *eyMissingLogCapture) assertNoneContain(t *testing.T, forbidden ...string) {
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

// eyMissingCaptureHandler is a capturing slog.Handler.
type eyMissingCaptureHandler struct {
	sink  *eyMissingLogCapture
	attrs []slog.Attr
}

func newEyMissingCaptureLogger() (*slog.Logger, *eyMissingLogCapture) {
	sink := &eyMissingLogCapture{}
	return slog.New(eyMissingCaptureHandler{sink: sink}), sink
}

func (h eyMissingCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h eyMissingCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	record := eyMissingLogRecord{message: r.Message, attrs: map[string]string{}}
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

func (h eyMissingCaptureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return eyMissingCaptureHandler{sink: h.sink, attrs: append(append([]slog.Attr(nil), h.attrs...), attrs...)}
}

func (h eyMissingCaptureHandler) WithGroup(string) slog.Handler { return h }

// eyMissingWriteSite (re)writes a minimal discoverable install (core/ +
// application/ + data/conf/version.txt) whose version file's first line is line.
func eyMissingWriteSite(t *testing.T, siteRoot, line string) {
	t.Helper()
	coreWriteFile(t, filepath.Join(siteRoot, "data", "conf", "version.txt"), line+"\n")
	if err := os.MkdirAll(filepath.Join(siteRoot, "application"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(siteRoot, "core", "base.php")); os.IsNotExist(err) {
		coreWriteFile(t, filepath.Join(siteRoot, "core", "base.php"), "official-core")
	}
}

func eyMissingWriteManifest(t *testing.T, dir, version string, files []corecheck.FileDigest) {
	t.Helper()
	data, err := json.Marshal(corecheck.Manifest{
		Schema: corecheck.SchemaV1, Product: "eyoucms", Version: version, Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	coreWriteFile(t, filepath.Join(dir, "eyoucms", version+".json"), string(data))
}

func eyMissingNoEmit(model.Event) error { return nil }

// TestMissingChecksumTableBoundedUnderVersionChurn rewrites one site's
// version.txt with a new, well-formed but manifest-less version every round. Each
// new version is still reported exactly once, but the dedup table must stay at
// one entry per discovered site instead of accumulating every version ever seen.
//
// Falsification: drop the c.pruneMissingChecksums(sites) call from gatherSites
// and the table reaches 50 entries, failing the per-round bound.
func TestMissingChecksumTableBoundedUnderVersionChurn(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)

	const rounds = 50
	for i := 0; i < rounds; i++ {
		eyMissingWriteSite(t, site, fmt.Sprintf("v9.%d.0", i))
		c.scan(eyMissingNoEmit)
		if got := len(c.missingChecksums); got > 1 {
			t.Fatalf("round %d: missingChecksums has %d entries, want <= 1 (one site)", i, got)
		}
	}
	if got := capture.count(eyMissingMsgCoverage); got != rounds {
		t.Fatalf("coverage notices = %d, want %d (one per distinct missing version)", got, rounds)
	}
}

// TestMissingChecksumHostileVersionNeverLoggedOrKeyedRaw plants a version line
// that corecheck rejects (non-ASCII, longer than the 32-rune read cap) and that
// changes every round. The raw text must reach neither the log nor the dedup
// table; one fixed "<invalid>" notice is logged once and the table holds only
// that bounded label.
//
// Falsification: make checksumVersionLabel return its input unchanged and the
// site text appears in the log and the table grows to one key per round.
func TestMissingChecksumHostileVersionNeverLoggedOrKeyedRaw(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)

	const rounds = 50
	for i := 0; i < rounds; i++ {
		eyMissingWriteSite(t, site, fmt.Sprintf("%02d版本%s", i, strings.Repeat("Q", 4000)))
		if i == 0 {
			sites, _ := DiscoverSites([]string{webRoot}, 0)
			if len(sites) != 1 || !strings.Contains(sites[0].Version, "版本QQQQ") {
				t.Fatalf("fixture did not yield the hostile version line: %d sites", len(sites))
			}
		}
		c.scan(eyMissingNoEmit)
		if got := len(c.missingChecksums); got > 1 {
			t.Fatalf("round %d: missingChecksums has %d entries, want <= 1", i, got)
		}
		for key := range c.missingChecksums {
			if key != checksumInvalidVersion {
				t.Fatalf("round %d: table key %d bytes of site text, want the fixed %q", i, len(key), checksumInvalidVersion)
			}
		}
	}
	if got := capture.count(eyMissingMsgCoverage); got != 1 {
		t.Fatalf("coverage notices = %d, want exactly 1 fixed invalid-version notice", got)
	}
	for _, record := range capture.all() {
		if record.message == eyMissingMsgCoverage && record.attrs["version"] != checksumInvalidVersion {
			t.Fatalf("coverage notice version attr = %d bytes, want %q", len(record.attrs["version"]), checksumInvalidVersion)
		}
	}
	capture.assertNoneContain(t, "版本", "QQQQ")
}

// TestMissingChecksumOversizedVersionNotKeyedRaw drives the dedup path directly
// with a 64 KiB version (bypassing the 32-rune discovery cap) so the table bound
// does not depend on the reader's truncation.
func TestMissingChecksumOversizedVersionNotKeyedRaw(t *testing.T) {
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{ChecksumManifestDir: t.TempDir()}, log)
	root := t.TempDir()
	for i := 0; i < 10; i++ {
		version := fmt.Sprintf("%d%s", i, strings.Repeat("9", 64<<10))
		if findings := c.checkCoreChecksums(Site{Root: root, Version: version}); len(findings) != 0 {
			t.Fatalf("findings = %+v", findings)
		}
	}
	if len(c.missingChecksums) != 1 || !c.missingChecksums[checksumInvalidVersion] {
		t.Fatalf("missingChecksums has %d keys, want only %q", len(c.missingChecksums), checksumInvalidVersion)
	}
	if got := capture.count(eyMissingMsgCoverage); got != 1 {
		t.Fatalf("coverage notices = %d, want 1", got)
	}
	capture.assertNoneContain(t, strings.Repeat("9", 65))
}

// TestMissingChecksumLoggedOncePerVersionThenClearedByManifest pins the
// operator-facing contract: a standing gap is logged once (not every scan), a
// version change is logged once more, and once a trusted manifest for the
// current version appears its entry is deleted and exact verification runs and
// reports tamper exactly as before.
func TestMissingChecksumLoggedOncePerVersionThenClearedByManifest(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	site := filepath.Join(webRoot, "site")
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)

	eyMissingWriteSite(t, site, "v1.6.7")
	for i := 0; i < 5; i++ {
		c.scan(eyMissingNoEmit)
	}
	if got := capture.count(eyMissingMsgCoverage); got != 1 {
		t.Fatalf("standing gap logged %d times over 5 scans, want 1", got)
	}
	if len(c.missingChecksums) != 1 || !c.missingChecksums["v1.6.7"] {
		t.Fatalf("missingChecksums = %v, want only v1.6.7", c.missingChecksums)
	}

	eyMissingWriteSite(t, site, "v1.6.8")
	for i := 0; i < 3; i++ {
		c.scan(eyMissingNoEmit)
	}
	if got := capture.count(eyMissingMsgCoverage); got != 2 {
		t.Fatalf("version change logged %d notices in total, want 2", got)
	}
	if len(c.missingChecksums) != 1 || !c.missingChecksums["v1.6.8"] {
		t.Fatalf("missingChecksums = %v, want only v1.6.8 (old version pruned)", c.missingChecksums)
	}

	eyMissingWriteManifest(t, manifestDir, "v1.6.8", []corecheck.FileDigest{
		{Path: "core/base.php", SHA256: eyChecksumDigest("official-core")},
	})
	coreWriteFile(t, filepath.Join(site, "core", "base.php"), "tampered-core")
	var events []model.Event
	for i := 0; i < 2; i++ {
		c.scan(func(e model.Event) error { events = append(events, e); return nil })
	}
	if len(c.missingChecksums) != 0 {
		t.Fatalf("missingChecksums = %v, want empty once the manifest exists", c.missingChecksums)
	}
	if got := capture.count(eyMissingMsgCoverage); got != 2 {
		t.Fatalf("coverage notices = %d after manifest arrived, want still 2", got)
	}
	modified := 0
	for _, e := range events {
		if e.Data["rule"] == "ey_core_checksum_modified" {
			modified++
			if e.Data["checksum_version"] != "v1.6.8" {
				t.Fatalf("checksum_version = %v, want v1.6.8", e.Data["checksum_version"])
			}
		}
	}
	if modified != 1 {
		t.Fatalf("ey_core_checksum_modified events = %d, want 1 (exact verification still runs, dedup holds)", modified)
	}
}

// TestMissingChecksumPrunedWhenSiteDisappears proves the "site no longer
// present" half of the prune, and that a surviving site's standing gap is not
// re-logged by the prune.
func TestMissingChecksumPrunedWhenSiteDisappears(t *testing.T) {
	webRoot, manifestDir := t.TempDir(), t.TempDir()
	siteA, siteB := filepath.Join(webRoot, "a"), filepath.Join(webRoot, "b")
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{Roots: []string{webRoot}, ChecksumManifestDir: manifestDir}, log)
	eyMissingWriteSite(t, siteA, "v1.5.0")
	eyMissingWriteSite(t, siteB, "v1.6.0")

	c.scan(eyMissingNoEmit)
	if len(c.missingChecksums) != 2 {
		t.Fatalf("missingChecksums = %v, want both versions", c.missingChecksums)
	}
	if err := os.RemoveAll(siteB); err != nil {
		t.Fatal(err)
	}
	c.scan(eyMissingNoEmit)
	c.scan(eyMissingNoEmit)
	if len(c.missingChecksums) != 1 || !c.missingChecksums["v1.5.0"] {
		t.Fatalf("missingChecksums = %v, want only the surviving site's v1.5.0", c.missingChecksums)
	}
	if got := capture.count(eyMissingMsgCoverage); got != 2 {
		t.Fatalf("coverage notices = %d, want 2 (surviving gap not re-logged)", got)
	}
}

// TestChecksumManifestRejectedLogOmitsRawVersion covers the other log site that
// carried the version: a Verify error (here a misconfigured relative manifest
// directory, which corecheck rejects before validating the version token).
func TestChecksumManifestRejectedLogOmitsRawVersion(t *testing.T) {
	log, capture := newEyMissingCaptureLogger()
	c := New(Config{ChecksumManifestDir: "relative-manifests"}, log)
	hostile := "版本" + strings.Repeat("Q", 30)
	if findings := c.checkCoreChecksums(Site{Root: t.TempDir(), Version: hostile}); len(findings) != 0 {
		t.Fatalf("findings = %+v", findings)
	}
	if got := capture.count(eyMissingMsgRejected); got != 1 {
		t.Fatalf("manifest-rejected notices = %d, want 1", got)
	}
	if len(c.missingChecksums) != 0 {
		t.Fatalf("a Verify error must not touch the missing table: %v", c.missingChecksums)
	}
	capture.assertNoneContain(t, "版本", "QQQQ")
}

func TestChecksumVersionLabel(t *testing.T) {
	cases := []struct {
		version string
		valid   bool
	}{
		{"v1.6.7", true},
		{"1.6.7", true},
		{"1.0+build_2-rc.1", true},
		{"...", true},
		{strings.Repeat("9", 64), true},
		{strings.Repeat("9", 65), false},
		{"", false},
		{".", false},
		{"..", false},
		{"v1.6.7 ", false},
		{"v1.6.7\tx", false},
		{"1/../2", false},
		{"1\x002", false},
		{"v1.6.7…", false},
		{"版本1.6", false},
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
		"", ".", "..", "...", "v1.6.7", "1.6.7", "1.0+build_2-rc.1",
		strings.Repeat("9", 64), strings.Repeat("9", 65),
		"v1.6.7 ", "v1.6.7\tx", "1/../2", "v1.6.7…", "版本1.6", checksumInvalidVersion,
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
