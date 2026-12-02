package eyoucms

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector/corecheck"
)

func eyChecksumDigest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func eyWriteChecksumManifest(t *testing.T, dir string, files []corecheck.FileDigest) {
	t.Helper()
	manifest := corecheck.Manifest{
		Schema: corecheck.SchemaV1, Product: "eyoucms", Version: "1.6.7", Files: files,
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "eyoucms", "1.6.7.json")
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCoreChecksumsDetectEyouTamperWithoutReadingDatabaseConfig(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	coreWriteFile(t, filepath.Join(root, "core", "base.php"), "official-core")
	coreWriteFile(t, filepath.Join(root, "application", "database.php"), "live-db-password")
	eyWriteChecksumManifest(t, manifestDir, []corecheck.FileDigest{
		{Path: "core/base.php", SHA256: eyChecksumDigest("official-core")},
	})
	coreWriteFile(t, filepath.Join(root, "core", "base.php"), "tampered-secret")

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	collector := New(Config{ChecksumManifestDir: manifestDir}, log)
	findings := collector.checkCoreChecksums(Site{Root: root, Version: "1.6.7"})
	if len(findings) != 1 || findings[0].ID != "ey_core_checksum_modified" {
		t.Fatalf("findings = %+v", findings)
	}
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"live-db-password", "tampered-secret", eyChecksumDigest("official-core")} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("finding leaked source bytes or digest: %s", encoded)
		}
	}
}

func TestCoreChecksumsRejectManifestOutsideEyouCore(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	coreWriteFile(t, filepath.Join(root, "core", "base.php"), "official-core")
	coreWriteFile(t, filepath.Join(root, "application", "database.php"), "live-db-password")
	eyWriteChecksumManifest(t, manifestDir, []corecheck.FileDigest{
		{Path: "core/base.php", SHA256: eyChecksumDigest("official-core")},
		{Path: "application/database.php", SHA256: eyChecksumDigest("live-db-password")},
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	collector := New(Config{ChecksumManifestDir: manifestDir}, log)
	if findings := collector.checkCoreChecksums(Site{Root: root, Version: "1.6.7"}); len(findings) != 0 {
		t.Fatalf("out-of-scope credential file produced findings: %+v", findings)
	}
}

func TestMergeCoreFindingsPrefersEyouStructuralSignal(t *testing.T) {
	structural := []Finding{{ID: "ey_core_injection", Target: "/site/core/base.php"}}
	checksums := []Finding{
		{ID: "ey_core_checksum_modified", Target: "/site/core/base.php"},
		{ID: "ey_core_checksum_missing", Target: "/site/core/missing.php"},
	}
	merged := mergeCoreFindings(structural, checksums)
	if len(merged) != 2 || merged[0].ID != "ey_core_injection" || merged[1].ID != "ey_core_checksum_missing" {
		t.Fatalf("merged = %+v", merged)
	}
}
