package wordpress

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

func wpChecksumDigest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func wpWriteChecksumManifest(t *testing.T, dir string, files []corecheck.FileDigest) {
	t.Helper()
	manifest := corecheck.Manifest{
		Schema: corecheck.SchemaV1, Product: "wordpress", Version: "6.8.1", Files: files,
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "wordpress", "6.8.1.json")
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCoreChecksumsDetectTamperWithoutLeakingContent(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	coreTestWriteFile(t, filepath.Join(root, "wp-admin", "admin.php"), "official-admin")
	coreTestWriteFile(t, filepath.Join(root, "wp-includes", "load.php"), "official-load")
	wpWriteChecksumManifest(t, manifestDir, []corecheck.FileDigest{
		{Path: "wp-admin/admin.php", SHA256: wpChecksumDigest("official-admin")},
		{Path: "wp-includes/load.php", SHA256: wpChecksumDigest("official-load")},
	})
	coreTestWriteFile(t, filepath.Join(root, "wp-admin", "admin.php"), "modified-db-secret")
	coreTestWriteFile(t, filepath.Join(root, "wp-includes", "dropper.php"), "unexpected-secret")

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	collector := New(Config{ChecksumManifestDir: manifestDir}, log)
	findings := collector.checkCoreChecksums(Site{Root: root, Version: "6.8.1"})
	if len(findings) != 2 {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].ID != "core_checksum_modified" || findings[1].ID != "core_checksum_unexpected" {
		t.Fatalf("finding ids = %q, %q", findings[0].ID, findings[1].ID)
	}
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"modified-db-secret", "unexpected-secret", wpChecksumDigest("official-admin")} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("finding leaked source bytes or digest: %s", encoded)
		}
	}
}

func TestCoreChecksumsCleanAndMissingManifestAreSilent(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	coreTestWriteFile(t, filepath.Join(root, "wp-admin", "admin.php"), "official-admin")
	coreTestWriteFile(t, filepath.Join(root, "wp-includes", "load.php"), "official-load")
	wpWriteChecksumManifest(t, manifestDir, []corecheck.FileDigest{
		{Path: "wp-admin/admin.php", SHA256: wpChecksumDigest("official-admin")},
		{Path: "wp-includes/load.php", SHA256: wpChecksumDigest("official-load")},
	})
	collector := New(Config{ChecksumManifestDir: manifestDir}, nil)
	if findings := collector.checkCoreChecksums(Site{Root: root, Version: "6.8.1"}); len(findings) != 0 {
		t.Fatalf("clean release produced findings: %+v", findings)
	}
	if findings := collector.checkCoreChecksums(Site{Root: root, Version: "6.8.2"}); len(findings) != 0 {
		t.Fatalf("missing manifest produced findings: %+v", findings)
	}
}

func TestCoreChecksumManifestCannotReadWPConfig(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	coreTestWriteFile(t, filepath.Join(root, "wp-admin", "admin.php"), "official-admin")
	coreTestWriteFile(t, filepath.Join(root, "wp-includes", "load.php"), "official-load")
	coreTestWriteFile(t, filepath.Join(root, "wp-config.php"), "live-db-secret")
	wpWriteChecksumManifest(t, manifestDir, []corecheck.FileDigest{
		{Path: "wp-admin/admin.php", SHA256: wpChecksumDigest("official-admin")},
		{Path: "wp-includes/load.php", SHA256: wpChecksumDigest("official-load")},
		{Path: "wp-config.php", SHA256: wpChecksumDigest("live-db-secret")},
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	collector := New(Config{ChecksumManifestDir: manifestDir}, log)
	if findings := collector.checkCoreChecksums(Site{Root: root, Version: "6.8.1"}); len(findings) != 0 {
		t.Fatalf("out-of-scope credential file produced findings: %+v", findings)
	}
}

func TestMergeCoreFindingsPrefersStructuralSignal(t *testing.T) {
	structural := []Finding{{ID: "core_injection", Target: "/site/wp-includes/load.php"}}
	checksums := []Finding{
		{ID: "core_checksum_modified", Target: "/site/wp-includes/load.php"},
		{ID: "core_checksum_missing", Target: "/site/wp-admin/missing.php"},
	}
	merged := mergeCoreFindings(structural, checksums)
	if len(merged) != 2 || merged[0].ID != "core_injection" || merged[1].ID != "core_checksum_missing" {
		t.Fatalf("merged = %+v", merged)
	}
}
