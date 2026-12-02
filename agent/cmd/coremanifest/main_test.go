package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector/corecheck"
)

func TestRunWritesCompleteImmutableManifest(t *testing.T) {
	source := filepath.Join(t.TempDir(), "release")
	writeFixture(t, filepath.Join(source, "core", "main.php"), "official")
	output := filepath.Join(t.TempDir(), "1.6.7.json")
	var stdout bytes.Buffer

	err := run([]string{
		"-product", "eyoucms", "-version", "1.6.7",
		"-source", source, "-output", output,
	}, &stdout)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("manifest is empty or lacks final newline")
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest permissions = %o, want no group/other access", info.Mode().Perm())
	}
	if strings.Contains(stdout.String(), output) || !strings.Contains(stdout.String(), "1 files") {
		t.Fatalf("status = %q, want count without output path", stdout.String())
	}

	original := append([]byte(nil), data...)
	if err := run([]string{
		"-product", "eyoucms", "-version", "1.6.7",
		"-source", source, "-output", output,
	}, io.Discard); !errors.Is(err, errManifestOutput) {
		t.Fatalf("second run error = %v, want immutable output failure", err)
	}
	data, err = os.ReadFile(output)
	if err != nil || !bytes.Equal(data, original) {
		t.Fatalf("existing manifest changed: error=%v", err)
	}
	wantEntries := map[string]bool{"1.6.7.json": true}
	entries, err := os.ReadDir(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !wantEntries[entry.Name()] {
			t.Fatalf("unexpected temporary output %q", entry.Name())
		}
	}
}

func TestRunErrorsAreFixedAndDoNotEchoPaths(t *testing.T) {
	secretRoot := filepath.Join(t.TempDir(), "sensitive-release-name")
	secretOutput := filepath.Join(t.TempDir(), "sensitive-output-name", "manifest.json")
	tests := []struct {
		name string
		args []string
		want error
	}{
		{name: "usage", args: []string{"-product", "invalid-secret"}, want: errUsage},
		{name: "build", args: []string{"-product", "eyoucms", "-version", "1.6.7", "-source", secretRoot, "-output", "unused"}, want: errManifestBuild},
	}
	validSource := filepath.Join(t.TempDir(), "release")
	writeFixture(t, filepath.Join(validSource, "core", "main.php"), "official")
	tests = append(tests, struct {
		name string
		args []string
		want error
	}{name: "output", args: []string{"-product", "eyoucms", "-version", "1.6.7", "-source", validSource, "-output", secretOutput}, want: errManifestOutput})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.args, io.Discard)
			if !errors.Is(err, tt.want) || strings.Contains(err.Error(), "sensitive-") {
				t.Fatalf("run() error = %q, want fixed %q", err, tt.want)
			}
		})
	}
}

func TestRunStatusFailureDoesNotRemoveCommittedManifest(t *testing.T) {
	source := filepath.Join(t.TempDir(), "release")
	writeFixture(t, filepath.Join(source, "core", "main.php"), "official")
	output := filepath.Join(t.TempDir(), "manifest.json")
	err := run([]string{
		"-product", "eyoucms", "-version", "1.6.7",
		"-source", source, "-output", output,
	}, failingWriter{})
	if !errors.Is(err, errStatusOutput) {
		t.Fatalf("run() error = %v, want fixed status error", err)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatalf("committed manifest missing after status failure: %v", err)
	}
}

func TestWriteAllHandlesShortWrites(t *testing.T) {
	var dst chunkWriter
	if err := writeAll(&dst, []byte("complete")); err != nil || dst.String() != "complete" {
		t.Fatalf("writeAll() error=%v output=%q", err, dst.String())
	}
	if err := writeAll(zeroWriter{}, []byte("x")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeAll(zero) error=%v, want short write", err)
	}
}

func TestEncodeManifestRejectsRuntimeOversize(t *testing.T) {
	files := make([]corecheck.FileDigest, 20_000)
	for i := range files {
		files[i] = corecheck.FileDigest{Path: "core/" + strings.Repeat("x", 400) + string(rune(i%26+'a')), SHA256: strings.Repeat("0", 64)}
	}
	_, err := corecheck.EncodeManifest(corecheck.Manifest{
		Schema: corecheck.SchemaV1, Product: "eyoucms", Version: "1.6.7", Files: files,
	})
	if err == nil {
		t.Fatal("oversized manifest encoding succeeded")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("sensitive stdout failure") }

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

type chunkWriter struct{ bytes.Buffer }

func (w *chunkWriter) Write(p []byte) (int, error) {
	if len(p) > 2 {
		p = p[:2]
	}
	return w.Buffer.Write(p)
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
