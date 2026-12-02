package corecheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

var testScope = Scope{Product: "eyoucms", ExactRoots: []string{"core"}}

func digest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func writeFile(t *testing.T, filename, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeManifest(t *testing.T, dir string, manifest Manifest) string {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, manifest.Product, manifest.Version+".json")
	writeFile(t, filename, string(data))
	return filename
}

func manifest(files ...FileDigest) Manifest {
	return Manifest{Schema: SchemaV1, Product: "eyoucms", Version: "1.6.7", Files: files}
}

func TestVerifyCleanRelease(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(root, "core", "a.php"), "alpha")
	writeFile(t, filepath.Join(root, "core", "lib", "b.php"), "beta")
	writeManifest(t, manifestDir, manifest(
		FileDigest{Path: "core/a.php", SHA256: digest("alpha")},
		FileDigest{Path: "core/lib/b.php", SHA256: digest("beta")},
	))

	result, found, err := New(manifestDir).Verify(testScope, "1.6.7", root)
	if err != nil || !found {
		t.Fatalf("Verify() found=%v err=%v", found, err)
	}
	if len(result.Issues) != 0 || result.Checked != 2 || result.Truncated {
		t.Fatalf("result = %+v", result)
	}
}

func TestVerifyReportsMetadataOnlyForEveryTamperClass(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(root, "core", "modified.php"), "changed-secret-content")
	if err := os.MkdirAll(filepath.Join(root, "core", "nonregular.php"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "core", "unexpected.php"), "unexpected-secret-content")
	writeManifest(t, manifestDir, manifest(
		FileDigest{Path: "core/missing.php", SHA256: digest("official")},
		FileDigest{Path: "core/modified.php", SHA256: digest("official")},
		FileDigest{Path: "core/nonregular.php", SHA256: digest("official")},
	))

	result, found, err := New(manifestDir).Verify(testScope, "1.6.7", root)
	if err != nil || !found {
		t.Fatalf("Verify() found=%v err=%v", found, err)
	}
	want := []Issue{
		{Kind: IssueMissing, Path: "core/missing.php"},
		{Kind: IssueModified, Path: "core/modified.php"},
		{Kind: IssueNonRegular, Path: "core/nonregular.php"},
		{Kind: IssueUnexpected, Path: "core/unexpected.php"},
	}
	if len(result.Issues) != len(want) {
		t.Fatalf("issues = %+v", result.Issues)
	}
	for i := range want {
		if result.Issues[i] != want[i] {
			t.Fatalf("issue[%d] = %+v, want %+v", i, result.Issues[i], want[i])
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) == "" || containsAny(string(encoded), "changed-secret-content", "unexpected-secret-content", digest("official")) {
		t.Fatalf("result leaked content or hashes: %s", encoded)
	}
}

func TestVerifyNoManifestIsCoverageMissNotFinding(t *testing.T) {
	result, found, err := New(t.TempDir()).Verify(testScope, "1.6.7", t.TempDir())
	if err != nil || found || len(result.Issues) != 0 {
		t.Fatalf("result=%+v found=%v err=%v", result, found, err)
	}
	result, found, err = New(t.TempDir()).Verify(testScope, "../../etc/passwd", t.TempDir())
	if err != nil || found || len(result.Issues) != 0 {
		t.Fatalf("unsafe version must not resolve a path: result=%+v found=%v err=%v", result, found, err)
	}
}

func TestVerifyRejectsUntrustedManifestShapes(t *testing.T) {
	tests := []struct {
		name     string
		manifest Manifest
		scope    Scope
	}{
		{"identity mismatch", Manifest{Schema: SchemaV1, Product: "wordpress", Version: "1.6.7", Files: []FileDigest{{Path: "core/a.php", SHA256: digest("a")}}}, testScope},
		{"path traversal", manifest(FileDigest{Path: "core/../database.php", SHA256: digest("a")}), testScope},
		{"backslash path", manifest(FileDigest{Path: `core\a.php`, SHA256: digest("a")}), testScope},
		{"outside compiled scope", manifest(FileDigest{Path: "application/database.php", SHA256: digest("a")}), testScope},
		{"duplicate", manifest(FileDigest{Path: "core/a.php", SHA256: digest("a")}, FileDigest{Path: "core/a.php", SHA256: digest("a")}), testScope},
		{"bad digest", manifest(FileDigest{Path: "core/a.php", SHA256: "not-a-digest"}), testScope},
		{"exact root uncovered", manifest(FileDigest{Path: "index.php", SHA256: digest("a")}), Scope{Product: "eyoucms", ExactRoots: []string{"core"}, RootFiles: []string{"index.php"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "eyoucms", "1.6.7.json"), string(mustJSON(t, tt.manifest)))
			_, found, err := New(dir).Verify(tt.scope, "1.6.7", t.TempDir())
			if err == nil || !found {
				t.Fatalf("found=%v err=%v", found, err)
			}
		})
	}
}

func TestVerifyRejectsUnknownFieldsAndManifestSymlink(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "eyoucms", "1.6.7.json")
	writeFile(t, filename, `{"schema":"sentineledr-core-checksum-v1","product":"eyoucms","version":"1.6.7","files":[],"secret":"x"}`)
	if _, found, err := New(dir).Verify(testScope, "1.6.7", t.TempDir()); err == nil || !found {
		t.Fatalf("unknown field found=%v err=%v", found, err)
	}

	dir = t.TempDir()
	target := filepath.Join(dir, "target.json")
	writeFile(t, target, string(mustJSON(t, manifest(FileDigest{Path: "core/a.php", SHA256: digest("a")}))))
	link := filepath.Join(dir, "eyoucms", "1.6.7.json")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err := New(dir).Verify(testScope, "1.6.7", t.TempDir()); err == nil {
		t.Fatal("symlink manifest must be rejected")
	}
}

func TestVerifyCapsIssuesAndWalkWork(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(root, "core", "expected.php"), "expected")
	for _, name := range []string{"a.php", "b.php", "c.php", "d.php"} {
		writeFile(t, filepath.Join(root, "core", name), name)
	}
	writeManifest(t, manifestDir, manifest(FileDigest{Path: "core/expected.php", SHA256: digest("expected")}))
	v := New(manifestDir)
	v.maxIssues = 2
	v.maxFiles = 3
	result, _, err := v.Verify(testScope, "1.6.7", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Issues) != 2 || !result.Truncated {
		t.Fatalf("result = %+v", result)
	}
}

func TestVerifyNeverFollowsAnExactRootSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret.php"), "outside-secret")
	if err := os.Symlink(outside, filepath.Join(root, "core")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	writeManifest(t, manifestDir, manifest(
		FileDigest{Path: "core/secret.php", SHA256: digest("outside-secret")},
	))

	result, found, err := New(manifestDir).Verify(testScope, "1.6.7", root)
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if result.Checked != 0 || len(result.Issues) != 1 || result.Issues[0] != (Issue{Kind: IssueNonRegular, Path: "core"}) {
		t.Fatalf("result = %+v", result)
	}
}

func TestVerifyNeverFollowsAnIntermediateDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(root, "core", "keep.php"), "keep")
	writeFile(t, filepath.Join(outside, "secret.php"), "outside-secret")
	if err := os.Symlink(outside, filepath.Join(root, "core", "library")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	writeManifest(t, manifestDir, manifest(
		FileDigest{Path: "core/keep.php", SHA256: digest("keep")},
		FileDigest{Path: "core/library/secret.php", SHA256: digest("outside-secret")},
	))

	result, found, err := New(manifestDir).Verify(testScope, "1.6.7", root)
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if result.Checked != 1 {
		t.Fatalf("checked=%d; an outside file must never be hashed", result.Checked)
	}
	want := Issue{Kind: IssueNonRegular, Path: "core/library/secret.php"}
	foundIssue := false
	for _, issue := range result.Issues {
		if issue == want {
			foundIssue = true
			break
		}
	}
	if !foundIssue {
		t.Fatalf("missing intermediate-symlink issue in %+v", result.Issues)
	}
}

func TestBuildManifestUsesCompiledScopeAndRoundTrips(t *testing.T) {
	source := t.TempDir()
	manifestDir := t.TempDir()
	writeFile(t, filepath.Join(source, "wp-admin", "admin.php"), "admin")
	writeFile(t, filepath.Join(source, "wp-includes", "load.php"), "load")
	writeFile(t, filepath.Join(source, "index.php"), "index")
	writeFile(t, filepath.Join(source, "wp-config.php"), "live-database-secret")
	writeFile(t, filepath.Join(source, "wp-content", "uploads", "photo.jpg"), "mutable")

	scope := WordPressScope()
	built, err := BuildManifest(scope, "6.8.1", source)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(built.Files))
	for _, file := range built.Files {
		paths = append(paths, file.Path)
	}
	want := []string{"index.php", "wp-admin/admin.php", "wp-includes/load.php"}
	if len(paths) != len(want) {
		t.Fatalf("paths = %v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("paths = %v, want %v", paths, want)
		}
	}
	writeManifest(t, manifestDir, built)
	result, found, err := New(manifestDir).Verify(scope, "6.8.1", source)
	if err != nil || !found || len(result.Issues) != 0 {
		t.Fatalf("round trip result=%+v found=%v err=%v", result, found, err)
	}
}

func TestBuildManifestRejectsSymlinkedReleaseRoots(t *testing.T) {
	source := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "base.php"), "outside")
	if err := os.Symlink(outside, filepath.Join(source, "core")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := BuildManifest(EyouCMSScope(), "1.6.7", source); err == nil {
		t.Fatal("symlinked core release root must be rejected")
	}
}

func TestBuildManifestRequiresAbsoluteReleaseRoot(t *testing.T) {
	if _, err := BuildManifest(EyouCMSScope(), "1.6.7", "relative-release"); err == nil {
		t.Fatal("relative release root must be rejected")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if len(needle) > 0 && len(value) >= len(needle) {
			for i := 0; i+len(needle) <= len(value); i++ {
				if value[i:i+len(needle)] == needle {
					return true
				}
			}
		}
	}
	return false
}
