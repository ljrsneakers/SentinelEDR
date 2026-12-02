package privesc

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

// mustFile writes an executable fixture file at path (creating parent dirs) and, if
// extra carries setuid/setgid/sticky flags, chmods them on afterwards (os.WriteFile
// alone does not set the special bits).
func mustFile(t *testing.T, path string, extra fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if extra != 0 {
		if err := os.Chmod(path, 0o755|extra); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
	}
}

func TestDiscoverFindsPrivilegedSkipsPlain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid/setgid bits are not representable on Windows")
	}
	root := t.TempDir()
	mustFile(t, filepath.Join(root, "plain"), 0)                      // exec, no special bits -> excluded
	mustFile(t, filepath.Join(root, "data.txt"), 0)                   // (still exec content) -> excluded (no bits)
	mustFile(t, filepath.Join(root, "suidbin"), fs.ModeSetuid)        // setuid -> included
	mustFile(t, filepath.Join(root, "sub", "sgidbin"), fs.ModeSetgid) // nested setgid -> included

	files := discover(Config{Roots: []string{root}})
	byPath := map[string]privFile{}
	for _, f := range files {
		byPath[f.Path] = f
	}

	if _, ok := byPath[filepath.Join(root, "plain")]; ok {
		t.Error("plain executable (no special bits) must not be discovered")
	}
	if _, ok := byPath[filepath.Join(root, "data.txt")]; ok {
		t.Error("non-privileged file must not be discovered")
	}

	suid, ok := byPath[filepath.Join(root, "suidbin")]
	if !ok {
		t.Fatal("setuid binary not discovered")
	}
	if suid.Mode&fs.ModeSetuid == 0 {
		t.Errorf("discovered suidbin mode = %v, want setuid set", suid.Mode)
	}

	sgid, ok := byPath[filepath.Join(root, "sub", "sgidbin")]
	if !ok {
		t.Fatal("nested setgid binary not discovered")
	}
	if sgid.Mode&fs.ModeSetgid == 0 {
		t.Errorf("discovered sgidbin mode = %v, want setgid set", sgid.Mode)
	}
}

// TestDiscoverDedupesOverlappingRoots passes the same root twice; each privileged
// file must be collected once, not duplicated.
func TestDiscoverDedupesOverlappingRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	root := t.TempDir()
	mustFile(t, filepath.Join(root, "suidbin"), fs.ModeSetuid)

	files := discover(Config{Roots: []string{root, root}})
	count := 0
	for _, f := range files {
		if f.Path == filepath.Join(root, "suidbin") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("overlapping roots yielded %d copies of suidbin, want 1", count)
	}
}

// TestDiscoverEntryBudget verifies the global visited-entry cap engages: a tiny
// budget discovers strictly fewer privileged files than an unbounded walk.
func TestDiscoverEntryBudget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		mustFile(t, filepath.Join(root, name, "bin"), fs.ModeSetuid)
	}

	full := discover(Config{Roots: []string{root}})
	if len(full) != 5 {
		t.Fatalf("unbounded discover found %d, want 5", len(full))
	}
	bounded := discover(Config{Roots: []string{root}, MaxEntries: 2})
	if len(bounded) >= len(full) {
		t.Errorf("budget=2 found %d, want < %d (cap should engage)", len(bounded), len(full))
	}
	if _, complete := discoverComplete(Config{Roots: []string{root}, MaxEntries: 2}); complete {
		t.Error("budget-truncated discovery reported complete")
	}
}

func TestDiscoverMissingRootIsCompleteEmpty(t *testing.T) {
	files, complete := discoverComplete(Config{Roots: []string{filepath.Join(t.TempDir(), "missing")}})
	if !complete || len(files) != 0 {
		t.Fatalf("missing optional root: complete=%v files=%v", complete, files)
	}
}

// TestDiscoverReadsCapabilitiesOnExecOnly exercises the capability wiring end to end
// through the injectable capReader seam: an executable whose (stubbed) xattr decodes
// to cap_setuid is discovered with that cap populated, while a non-executable is
// never probed for caps and therefore never discovered (the exec-bit gate that bounds
// getxattr syscalls on a large tree). Stubbing capReader keeps this portable — the
// real readCaps returns nil off Linux, so the wire is otherwise unobservable here.
func TestDiscoverReadsCapabilitiesOnExecOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("capability wiring test relies on unix exec bits")
	}
	root := t.TempDir()
	execPath := filepath.Join(root, "capexec")
	mustFile(t, execPath, 0) // 0o755 -> exec bits set, no setuid/setgid
	nonExecPath := filepath.Join(root, "capdata")
	if err := os.WriteFile(nonExecPath, []byte("data\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", nonExecPath, err)
	}

	orig := capReader
	capReader = func(string, string) ([]byte, bool) { return capBlobRev2(1<<7, 0), true } // cap_setuid for any path
	defer func() { capReader = orig }()

	byPath := map[string]privFile{}
	for _, f := range discover(Config{Roots: []string{root}}) {
		byPath[f.Path] = f
	}

	got, ok := byPath[execPath]
	if !ok {
		t.Fatal("executable carrying a capability xattr must be discovered")
	}
	if !reflect.DeepEqual(got.Caps, []string{"cap_setuid"}) {
		t.Errorf("exec Caps = %v, want [cap_setuid]", got.Caps)
	}
	if _, ok := byPath[nonExecPath]; ok {
		t.Error("non-executable must be neither probed for caps nor discovered (exec-bit gate)")
	}
}

func TestDiscoverCapabilityReadFailureMarksIncompleteButRetainsSUID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	root := t.TempDir()
	suidPath := filepath.Join(root, "a-suid")
	plainPath := filepath.Join(root, "b-plain")
	mustFile(t, suidPath, fs.ModeSetuid)
	mustFile(t, plainPath, 0)

	orig := capReader
	capReader = func(_ string, path string) ([]byte, bool) {
		if path == plainPath {
			return nil, false
		}
		return nil, true
	}
	defer func() { capReader = orig }()

	files, complete := discoverComplete(Config{Roots: []string{root}})
	if complete {
		t.Fatal("capability read failure reported complete")
	}
	if len(files) != 1 || files[0].Path != suidPath {
		t.Fatalf("independent SUID fact was lost: %+v", files)
	}
}

// TestDiscoverCapabilityReadFailureOnSUIDFileStillRetainsIt closes the gap the
// sibling test above missed: it fails the capability read on the SETUID FILE
// ITSELF, not an unrelated plain file. The setuid bit was already resolved from
// the O_PATH mode probe (which needs no read permission), so a failed O_RDONLY
// capability read — a 4711 root-owned binary an unprivileged agent cannot open,
// or a TOCTOU unlink racing the walk — must NOT drop the binary from the
// privilege surface. Before the fix the walk did `return nil` on the cap-read
// failure, silently omitting a setuid-root binary; the pass is now marked
// incomplete and the file retained with capabilities unknown (nil).
func TestDiscoverCapabilityReadFailureOnSUIDFileStillRetainsIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	root := t.TempDir()
	suidPath := filepath.Join(root, "a-suid")
	mustFile(t, suidPath, fs.ModeSetuid) // mode 0o755|setuid: exec bit set, so the cap-read branch is entered

	orig := capReader
	capReader = func(_ string, path string) ([]byte, bool) {
		if path == suidPath {
			return nil, false // the setuid binary's own capability read fails
		}
		return nil, true
	}
	defer func() { capReader = orig }()

	files, complete := discoverComplete(Config{Roots: []string{root}})
	if complete {
		t.Fatal("a capability read failure on the setuid file must mark the pass incomplete")
	}
	if len(files) != 1 || files[0].Path != suidPath {
		t.Fatalf("a setuid binary whose own capability read failed was dropped from the privilege surface: %+v", files)
	}
	if files[0].Caps != nil {
		t.Errorf("Caps = %v, want nil (capabilities are unknown when the xattr is unreadable)", files[0].Caps)
	}
}

// TestDiscoverSkipsSymlinks guards the never-follow-symlinks contract at two levels:
// a symlink to a setuid file is itself skipped (its type bits are non-zero), and a
// directory symlink is not descended, so a setuid file reachable only through it stays
// invisible. Only the real setuid target is discovered.
func TestDiscoverSkipsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink + setuid semantics are unix-only")
	}
	root := t.TempDir()
	realPath := filepath.Join(root, "realsuid")
	mustFile(t, realPath, fs.ModeSetuid)

	// A symlink INSIDE the root pointing at the real setuid file.
	linkPath := filepath.Join(root, "linksuid")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("file symlink unsupported: %v", err)
	}

	// A setuid file in a sibling tree OUTSIDE the root, reachable only via a directory
	// symlink inside the root. WalkDir must not descend the dir symlink.
	outside := t.TempDir()
	outsideBin := filepath.Join(outside, "outsidesuid")
	mustFile(t, outsideBin, fs.ModeSetuid)
	dirLink := filepath.Join(root, "dirlink")
	if err := os.Symlink(outside, dirLink); err != nil {
		t.Skipf("dir symlink unsupported: %v", err)
	}

	seen := map[string]bool{}
	for _, f := range discover(Config{Roots: []string{root}}) {
		seen[f.Path] = true
	}

	if !seen[realPath] {
		t.Error("the real setuid file must be discovered")
	}
	if seen[linkPath] {
		t.Error("a symlink to a setuid file must NOT be discovered")
	}
	if seen[outsideBin] || seen[filepath.Join(dirLink, "outsidesuid")] {
		t.Error("a setuid file reachable only via a directory symlink must NOT be discovered")
	}
}

// TestDiscoverDepthBound pins the per-directory depth cap and, critically, that it
// uses SkipDir (prune this subtree) rather than SkipAll (abort the whole walk): a
// setuid file whose parent sits at the depth limit is found, one a level deeper is
// pruned, and a shallow sibling ordered lexically AFTER the capped subtree is still
// found — which only holds if the deep prune did not abort the walk.
func TestDiscoverDepthBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	root := t.TempDir()

	// chain returns a directory path whose depth relative to root is exactly n
	// components (top is component 1; d2..dn are the rest).
	chain := func(top string, n int) string {
		parts := []string{root, top}
		for i := 2; i <= n; i++ {
			parts = append(parts, fmt.Sprintf("d%d", i))
		}
		return filepath.Join(parts...)
	}

	// peMaxWalkDepth == 12: a directory at rel-depth 12 is still descended (files
	// inside it, at rel-depth 13, are found); a directory at rel-depth 13 is SkipDir'd
	// (files inside it, at rel-depth 14, are not).
	atLimitFile := filepath.Join(chain("aaa_atlimit", 12), "atlimit")
	mustFile(t, atLimitFile, fs.ModeSetuid)
	tooDeepFile := filepath.Join(chain("bbb_toodeep", 13), "toodeep")
	mustFile(t, tooDeepFile, fs.ModeSetuid)
	// Lexically after both deep subtrees, at the shallowest depth.
	shallowFile := filepath.Join(root, "zzz_shallow")
	mustFile(t, shallowFile, fs.ModeSetuid)

	seen := map[string]bool{}
	for _, f := range discover(Config{Roots: []string{root}}) {
		seen[f.Path] = true
	}

	if !seen[atLimitFile] {
		t.Error("a setuid file whose parent is at the depth limit must be discovered")
	}
	if seen[tooDeepFile] {
		t.Error("a setuid file beyond the depth cap must be pruned")
	}
	if !seen[shallowFile] {
		t.Error("a shallow sibling after a depth-capped subtree must still be discovered (SkipDir, not SkipAll)")
	}
}

// TestDisRootLimit pins the pure budget-partition core of the anti-starvation fix:
// each root i of n reserves `floor` entries for every root that follows it, the
// ceilings are non-decreasing, the last root may use the whole total, and results
// stay within [0,total] even for degenerate inputs. This runs on every platform (the
// end-to-end starvation walk below needs unix setuid bits and skips on Windows), so
// the arithmetic that actually prevents starvation is verified locally regardless.
func TestDisRootLimit(t *testing.T) {
	// total=100, floor=10, n=4 -> ceilings 70,80,90,100 (reserve 10 per later root).
	const total, floor, n = 100, 10, 4
	want := []int{70, 80, 90, 100}
	prev := 0
	for i := 0; i < n; i++ {
		got := disRootLimit(total, floor, i, n)
		if got != want[i] {
			t.Errorf("disRootLimit(%d,%d,%d,%d) = %d, want %d", total, floor, i, n, got, want[i])
		}
		if got < prev {
			t.Errorf("ceiling decreased at i=%d: %d < %d (must be monotonic)", i, got, prev)
		}
		if i > 0 && got-prev < floor {
			t.Errorf("headroom at i=%d is %d, want >= floor %d (each later root guaranteed floor)", i, got-prev, floor)
		}
		prev = got
	}
	// The last root always reaches the full total (nothing reserved after it).
	if got := disRootLimit(total, floor, n-1, n); got != total {
		t.Errorf("last-root ceiling = %d, want total %d", got, total)
	}
	// A single root gets the whole budget.
	if got := disRootLimit(total, floor, 0, 1); got != total {
		t.Errorf("single-root ceiling = %d, want %d", got, total)
	}
	// Defensive clamps: degenerate n and an oversized floor never escape [0,total].
	if got := disRootLimit(total, floor, 0, 0); got < 0 || got > total {
		t.Errorf("n=0 ceiling = %d, want within [0,%d]", got, total)
	}
	if got := disRootLimit(50, 100, 0, 3); got < 0 || got > 50 {
		t.Errorf("oversized-floor ceiling = %d, want within [0,50]", got)
	}
}

// TestDiscoverPerRootFloorPreventsStarvation is the end-to-end guard for the
// starvation fix: a large early root must not consume the whole entry budget and
// hide a setuid file dropped in a later root. Before the per-root floor, the single
// shared, in-order budget let a packed first root exhaust the cap so the loop broke
// before ever walking the second root — exactly how a backdoor in /tmp stays
// invisible behind a big /usr. With MaxEntries deliberately smaller than the early
// root's entry count, the late root's setuid file must still be discovered.
func TestDiscoverPerRootFloorPreventsStarvation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setuid bits are not representable on Windows")
	}
	big := t.TempDir()
	// Far more plain (non-privileged) entries than the total budget below.
	for i := 0; i < 200; i++ {
		mustFile(t, filepath.Join(big, fmt.Sprintf("f%03d", i)), 0)
	}
	late := t.TempDir()
	lateSuid := filepath.Join(late, "backdoor")
	mustFile(t, lateSuid, fs.ModeSetuid)

	// budget=100 < big's ~201 entries, but the per-root floor (min(disRootFloor,
	// 100/2)=50) still guarantees the late root a walk.
	seen := map[string]bool{}
	for _, f := range discover(Config{Roots: []string{big, late}, MaxEntries: 100}) {
		seen[f.Path] = true
	}
	if !seen[lateSuid] {
		t.Error("setuid file in a later root must be discovered despite a large earlier root (per-root floor must prevent starvation)")
	}
}
