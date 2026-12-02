//go:build linux

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestDigestFileStreamsRegularFileAndKeepsLinkSemantics pins the unchanged
// result contract: a regular file yields the digest of every byte, including
// a size that is not read-chunk aligned, and a hard-linked file is still
// digested exactly as before because rollback decisions depend on it.
func TestDigestFileStreamsRegularFileAndKeepsLinkSemantics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security-agent")
	want := writePatternFile(t, path, 3<<20+777)
	if got := digestFile(path); got != want {
		t.Fatalf("digest = %q, want %q", got, want)
	}
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if got := digestFile(path); got != want {
		t.Fatalf("hard-linked digest = %q, want %q", got, want)
	}
}

// TestDigestFileRejectsSymlinkInAnyComponent covers the final entry and an
// intermediate directory: the helper must never hash a binary reached through
// a redirected component and then swap or roll back on that digest.
func TestDigestFileRejectsSymlinkInAnyComponent(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "update-real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "staged")
	want := writePatternFile(t, target, 4096)
	if got := digestFile(target); got != want {
		t.Fatalf("control digest = %q, want %q", got, want)
	}
	finalLink := filepath.Join(base, "staged")
	if err := os.Symlink(target, finalLink); err != nil {
		t.Fatal(err)
	}
	if got := digestFile(finalLink); got != "" {
		t.Fatalf("symlinked file was digested: %q", got)
	}
	dirLink := filepath.Join(base, "update")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if got := digestFile(filepath.Join(dirLink, "staged")); got != "" {
		t.Fatalf("file behind a symlinked directory was digested: %q", got)
	}
}

func TestDigestFileRejectsNonRegularWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "previous")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	runWithWatchdog(t, "digestFile", func() {
		if got := digestFile(fifo); got != "" {
			t.Errorf("FIFO was digested: %q", got)
		}
	})
	if got := digestFile(dir); got != "" {
		t.Fatalf("directory was digested: %q", got)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := digestFile(empty); got != "" {
		t.Fatalf("empty file was digested: %q", got)
	}
	oversize := filepath.Join(dir, "oversize")
	if err := os.WriteFile(oversize, []byte{1}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(oversize, MaxReleaseBytes+1); err != nil {
		t.Fatal(err)
	}
	if got := digestFile(oversize); got != "" {
		t.Fatalf("file above MaxReleaseBytes was digested: %q", got)
	}
	if got := digestFile(filepath.Join(dir, "absent")); got != "" {
		t.Fatalf("missing file was digested: %q", got)
	}
}

// TestReadStateKeepsMissingCategoryAndParsesState proves the error categories
// callers branch on are unchanged: a missing state file is os.ErrNotExist (so
// a host without a transaction still starts), and a written state round-trips.
func TestReadStateKeepsMissingCategoryAndParsesState(t *testing.T) {
	root := secureUpdateRoot(t)
	if _, err := readState(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing state error = %v, want os.ErrNotExist", err)
	}
	binary := filepath.Join(t.TempDir(), "security-agent")
	key := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := Prepare(root, binary, key); err != nil {
		t.Fatalf("Prepare without state: %v", err)
	}
	if err := Commit(root, binary, key); err != nil {
		t.Fatalf("Commit without state: %v", err)
	}
	want := testState()
	if err := writeState(root, want); err != nil {
		t.Fatal(err)
	}
	got, err := readState(root)
	if err != nil || !sameRelease(got.Release, want.Release) || got.JobID != want.JobID ||
		got.Status != want.Status || got.ClaimEpoch != want.ClaimEpoch {
		t.Fatalf("state round trip = %+v err=%v", got, err)
	}
}

// TestReadStateRejectsSymlinkInAnyComponent proves the state is never read
// through a redirected entry. A dangling symlink is a failure rather than
// "no state", and the pre-start helper refuses to act on a redirected state.
func TestReadStateRejectsSymlinkInAnyComponent(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "update-real")
	if err := os.Mkdir(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeState(realRoot, testState()); err != nil {
		t.Fatal(err)
	}
	if _, err := readState(realRoot); err != nil {
		t.Fatalf("control state rejected: %v", err)
	}

	root := secureUpdateRoot(t)
	if err := os.Symlink(filepath.Join(realRoot, stateFile), filepath.Join(root, stateFile)); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, root, "symlinked state file")
	binary := filepath.Join(t.TempDir(), "security-agent")
	key := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := Prepare(root, binary, key); err == nil {
		t.Fatal("Prepare acted on a symlinked state file")
	}

	dangling := secureUpdateRoot(t)
	if err := os.Symlink(filepath.Join(base, "absent.json"), filepath.Join(dangling, stateFile)); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, dangling, "dangling state symlink")

	dirLink := filepath.Join(base, "update")
	if err := os.Symlink(realRoot, dirLink); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, dirLink, "state behind a symlinked directory")
}

func TestReadStateRejectsNonRegularWithoutBlocking(t *testing.T) {
	root := secureUpdateRoot(t)
	if err := syscall.Mkfifo(filepath.Join(root, stateFile), 0o600); err != nil {
		t.Fatal(err)
	}
	runWithWatchdog(t, "readState", func() {
		if _, err := readState(root); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("FIFO state error = %v, want a non-missing failure", err)
		}
	})
	dirRoot := secureUpdateRoot(t)
	if err := os.Mkdir(filepath.Join(dirRoot, stateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, dirRoot, "directory state entry")
	emptyRoot := secureUpdateRoot(t)
	if err := os.WriteFile(filepath.Join(emptyRoot, stateFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, emptyRoot, "empty state file")
}

// TestReadStateEnforcesSizeBoundWithoutBufferingOversize pins the exact 8 KiB
// boundary and proves an oversized state is rejected from its fstat size
// instead of being read into memory first.
func TestReadStateEnforcesSizeBoundWithoutBufferingOversize(t *testing.T) {
	encoded, err := json.Marshal(testState())
	if err != nil {
		t.Fatal(err)
	}
	padded := append(encoded, bytes.Repeat([]byte{' '}, maxStateBytes-len(encoded))...)
	root := secureUpdateRoot(t)
	path := filepath.Join(root, stateFile)
	if err := os.WriteFile(path, padded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readState(root); err != nil {
		t.Fatalf("%d-byte state rejected: %v", len(padded), err)
	}
	if err := os.WriteFile(path, append(padded, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	assertStateFailure(t, root, "state one byte above the bound")

	if err := os.Truncate(path, 64<<20); err != nil {
		t.Fatal(err)
	}
	allocated := allocatedDuring(func() { _, err = readState(root) })
	if err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("64 MiB state error = %v, want a non-missing failure", err)
	}
	if allocated > 1<<20 {
		t.Fatalf("rejecting a 64 MiB state allocated %d bytes", allocated)
	}
}

func assertStateFailure(t *testing.T, root, what string) {
	t.Helper()
	if _, err := readState(root); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: error = %v, want a non-missing failure", what, err)
	}
}

func secureUpdateRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func testState() State {
	release := Release{ID: "release", Version: "v2", Architecture: "amd64",
		SHA256: hexDigest([]byte("candidate")), Size: 9,
		Signature: base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}
	return State{Schema: StateSchemaV2, JobID: testJobID, ClaimEpoch: testClaimEpoch,
		Release: release, FromVersion: "v1", Status: "succeeded"}
}
