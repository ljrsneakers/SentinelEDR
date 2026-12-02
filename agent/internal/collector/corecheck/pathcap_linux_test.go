//go:build linux

package corecheck

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// mkDeepChainFD builds `depth` nested directories, each named `name`, starting at
// root/exactRoot, then drops `leaf` at the bottom — all via fd-relative Mkdirat so
// the chain's RELATIVE path can exceed PATH_MAX. A full-path os.MkdirAll would
// fail ENAMETOOLONG long before that, which is precisely why corecheck's
// fd-relative walk is the only collector traversal that can build such a path and
// therefore the only one that needs an explicit path-byte cap.
func mkDeepChainFD(t *testing.T, root, exactRoot, name string, depth int, leaf string) {
	t.Helper()
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	if err := syscall.Mkdirat(rootFD, exactRoot, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
		_ = syscall.Close(rootFD)
		t.Fatalf("mkdir exactRoot: %v", err)
	}
	cur, err := syscall.Openat(rootFD, exactRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	_ = syscall.Close(rootFD)
	if err != nil {
		t.Fatalf("openat exactRoot: %v", err)
	}
	for i := 0; i < depth; i++ {
		if err := syscall.Mkdirat(cur, name, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
			_ = syscall.Close(cur)
			t.Fatalf("mkdirat level %d: %v", i, err)
		}
		next, err := syscall.Openat(cur, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(cur)
		if err != nil {
			t.Fatalf("openat level %d: %v", i, err)
		}
		cur = next
	}
	fd, err := syscall.Openat(cur, leaf, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_CLOEXEC, 0o600)
	_ = syscall.Close(cur)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	_ = syscall.Close(fd)
}

// TestWalkDirectoryFDCapsPathologicalPath proves the fd-relative walk refuses to
// visit or descend past maxWalkPathBytes. An attacker with write access to a core
// scope can plant a deep directory chain whose relative path exceeds PATH_MAX;
// without the cap the walk would emit that path into a checksum finding whose
// entity value overflows the center's 8192-byte cap (fail-closing the tenant's
// findings page) and would build the path in an O(depth^2) allocation storm. The
// walk must still visit the shallow, in-budget file and flag the scan truncated.
//
// Falsification: delete the `len(relative) > maxWalkPathBytes` guard in
// walkDirectoryFD and the leaf below the cap is visited at a >maxWalkPathBytes
// relative path (and truncated stays false), so this test fails; restoring the
// guard makes it pass. Anchored on walkExactFiles so the revert still compiles.
func TestWalkDirectoryFDCapsPathologicalPath(t *testing.T) {
	root := t.TempDir()
	// A shallow, in-budget file that must still be visited. It is named to sort
	// before the deep chain ('0' < 'a'): once any subtree trips the cap the walk
	// unwinds immediately (pre-existing truncation semantics, shared with the
	// budget cap), so a sibling ordered after the chain would never be reached —
	// that is by design, not what this test is exercising.
	writeFile(t, filepath.Join(root, "deep", "0keep.php"), "keep")
	// Long per-level names so a modest depth clears maxWalkPathBytes: each level
	// adds len(name)+1 bytes, and 24 * (250+1) far exceeds the 4096-byte cap while
	// every individual Mkdirat/Openat component stays well under NAME_MAX (255).
	levelName := strings.Repeat("a", 250)
	mkDeepChainFD(t, root, "deep", levelName, 24, "payload.php")

	var visited []string
	_, truncated := walkExactFiles(root, "deep", defaultMaxFiles, func(rel string) {
		visited = append(visited, rel)
	})

	if !truncated {
		t.Fatalf("expected truncated=true once a path exceeded the %d-byte cap", maxWalkPathBytes)
	}
	sawKeep := false
	for _, v := range visited {
		if len(v) > maxWalkPathBytes {
			t.Fatalf("walk emitted a %d-byte path, exceeds cap %d (first 80 bytes: %.80q)", len(v), maxWalkPathBytes, v)
		}
		if v == "deep/0keep.php" {
			sawKeep = true
		}
	}
	if !sawKeep {
		t.Fatalf("in-budget file deep/0keep.php was not visited; visited=%v", visited)
	}
}
