//go:build linux

package corecheck

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestVerifySocketReplacingCoreFileIsNonRegular pins the ENXIO classification:
// an expected regular core file replaced by a UNIX-domain socket must surface as
// IssueNonRegular, exactly like the directory/symlink swaps. On Linux, open() of
// a socket inode fails with ENXIO before any stat runs, so this exercises the
// classifyExpectedOpenError path (not inspectExpectedFile's IsRegular check).
//
// Falsification: drop the ENXIO case from classifyExpectedOpenError and the open
// error falls through to expectedUnknown → verifyFiles `continue` → zero issues,
// so this test fails (want one IssueNonRegular, got none). The FIFO/directory
// swaps go through a different code path and stay green, isolating the ENXIO fix.
func TestVerifySocketReplacingCoreFileIsNonRegular(t *testing.T) {
	root := t.TempDir()
	manifestDir := t.TempDir()

	// Seed a normal core dir so the parent components open cleanly, then place a
	// listening UNIX socket where the manifest expects a regular file.
	writeFile(t, filepath.Join(root, "core", "keep.php"), "keep")
	sockPath := filepath.Join(root, "core", "config.php")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket at expected-file path: %v", err)
	}
	// Keep the socket inode on disk for the whole verification; the default
	// UnixListener unlinks it on Close, so close only after Verify has run.
	defer func() { _ = ln.Close() }()

	writeManifest(t, manifestDir, manifest(
		FileDigest{Path: "core/keep.php", SHA256: digest("keep")},
		FileDigest{Path: "core/config.php", SHA256: digest("official")},
	))

	result, found, err := New(manifestDir).Verify(testScope, "1.6.7", root)
	if err != nil || !found {
		t.Fatalf("Verify() found=%v err=%v", found, err)
	}
	want := Issue{Kind: IssueNonRegular, Path: "core/config.php"}
	var got []Issue
	for _, iss := range result.Issues {
		if iss.Path == "core/config.php" {
			got = append(got, iss)
		}
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("socket-for-file swap issues for core/config.php = %+v, want exactly [%+v]", got, want)
	}
}

// TestWalkDirectoryFDReadsBounded proves the exact-file walk reads a directory
// in bounded batches instead of slurping every entry up front. The pre-fix path
// (Readdirnames(-1)) allocates one string per directory entry BEFORE the visit
// budget is ever consulted, so with far more entries than the budget the
// allocation count scales with the entry count; the bounded reader tops out near
// a single batch. The threshold sits between the two, so this fails the pre-fix
// Readdirnames(-1) body and passes the bounded fix.
//
// This anchors on walkExactFiles (present in both the pre- and post-fix trees)
// rather than the new helper, so reverting only the walk body still compiles and
// still fails here — a clean falsification.
func TestWalkDirectoryFDReadsBounded(t *testing.T) {
	root := t.TempDir()
	floodDir := filepath.Join(root, "flood")
	if err := os.Mkdir(floodDir, 0o755); err != nil {
		t.Fatalf("mkdir flood: %v", err)
	}
	const total = 20000
	for i := 0; i < total; i++ {
		name := filepath.Join(floodDir, fmt.Sprintf("f%06d", i))
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatalf("seed entry %d: %v", i, err)
		}
	}

	const limit = 8
	var (
		lastUsed      int
		lastVisits    int
		lastTruncated bool
	)
	allocs := testing.AllocsPerRun(1, func() {
		visits := 0
		used, truncated := walkExactFiles(root, "flood", limit, func(string) { visits++ })
		lastUsed, lastVisits, lastTruncated = used, visits, truncated
	})

	if !lastTruncated {
		t.Fatalf("expected truncated walk over %d entries with limit %d", total, limit)
	}
	if lastUsed != limit || lastVisits != limit {
		t.Fatalf("used=%d visits=%d, want %d each", lastUsed, lastVisits, limit)
	}

	// The fixed path reads one batch (walkReadBatch) plus a few per-visit objects;
	// the pre-fix path allocates on the order of `total`. Half of `total` is a
	// stable divider between the two regimes.
	if maxAllocs := float64(total) / 2; allocs >= maxAllocs {
		t.Fatalf("walk allocated %.0f objects for %d entries (limit %d); want < %.0f — directory is being read unbounded", allocs, total, limit, maxAllocs)
	}
}

// TestReadDirNamesBoundedOverflow exercises the bounded reader directly: it caps
// the result at `limit` and reports overflow when the directory holds more, and
// returns every name without the flag when it holds fewer.
func TestReadDirNamesBoundedOverflow(t *testing.T) {
	dir := t.TempDir()
	const total = walkReadBatch + 50 // spans more than one batch and overflows a small budget
	for i := 0; i < total; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%06d", i)), nil, 0o600); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	// Over budget: capped at `limit`, overflow flagged.
	f, err := os.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	names, more, err := readDirNamesBounded(f, 10)
	_ = f.Close()
	if err != nil {
		t.Fatalf("bounded read: %v", err)
	}
	if len(names) != 10 || !more {
		t.Fatalf("over budget: len=%d more=%v, want len=10 more=true", len(names), more)
	}

	// Under budget: every name returned, no overflow.
	f2, err := os.Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	all, more2, err := readDirNamesBounded(f2, total+100)
	_ = f2.Close()
	if err != nil {
		t.Fatalf("bounded read all: %v", err)
	}
	if len(all) != total || more2 {
		t.Fatalf("under budget: len=%d more=%v, want len=%d more=false", len(all), more2, total)
	}
}

// TestWalkExactFilesVisitsAllUnderLimit guards the common path: a directory with
// fewer entries than the budget is fully visited and never marked truncated. This
// must hold identically before and after the bounded-read change (no regression).
func TestWalkExactFilesVisitsAllUnderLimit(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "core")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("mkdir core: %v", err)
	}
	want := map[string]bool{}
	for _, name := range []string{"a.php", "b.php", "c.php"} {
		if err := os.WriteFile(filepath.Join(sub, name), nil, 0o600); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		want["core/"+name] = true
	}
	got := map[string]bool{}
	used, truncated := walkExactFiles(root, "core", 100, func(rel string) { got[rel] = true })
	if truncated {
		t.Fatalf("unexpected truncation for %d entries under limit 100", len(want))
	}
	if used != len(want) {
		t.Fatalf("used=%d, want %d", used, len(want))
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("missing visit for %s (got %v)", k, got)
		}
	}
}
