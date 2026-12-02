// coverage_test.go — regression locks for M4.422a EY-A: walkFiles must report when
// its per-directory file cap truncated the walk (so a checker can surface the blind
// spot instead of scanning silently past an attacker's flood of decoy files), and
// coverageFinding must carry the per-directory dedup identity and a non-leaking,
// low-severity payload.
package eyoucms

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// TestWalkFiles_TruncationSignal locks the mechanism EY-A depends on: walkFiles
// returns truncated=true exactly when the cap is reached before the tree is
// exhausted, and false when the cap covers every file. A silent cap (always
// returning false) would let an attacker bury a payload past the limit unseen.
func TestWalkFiles_TruncationSignal(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, fmt.Sprintf("f%02d.txt", i))
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Cap below the file count: the walk stops early and MUST report truncation,
	// visiting exactly the cap.
	visited := 0
	if trunc := walkFiles(dir, 3, func(string) { visited++ }); !trunc {
		t.Error("walk over 5 files with cap 3 must report truncation")
	}
	if visited != 3 {
		t.Errorf("cap 3 must visit exactly 3 files, visited %d", visited)
	}

	// Cap at/above the count: full coverage, no truncation.
	visited = 0
	if trunc := walkFiles(dir, 10, func(string) { visited++ }); trunc {
		t.Error("walk over 5 files with cap 10 must NOT report truncation")
	}
	if visited != 5 {
		t.Errorf("cap 10 must visit all 5 files, visited %d", visited)
	}

	// A cap exactly equal to the count is full coverage (no unvisited file remains).
	visited = 0
	if trunc := walkFiles(dir, 5, func(string) { visited++ }); trunc {
		t.Error("walk over 5 files with cap 5 must NOT report truncation")
	}
	if visited != 5 {
		t.Errorf("cap 5 must visit all 5 files, visited %d", visited)
	}
}

// TestCoverageFinding_Shape locks the coverage finding's identity and safety: a low
// severity (FIM covers the same tree in real-time, so this is a notice not an
// alarm), a per-directory dedup key so a standing oversized dir alerts once, and an
// Evidence string that names the directory only by its non-leaking label — never
// the absolute install prefix the Target already carries.
func TestCoverageFinding_Shape(t *testing.T) {
	f := coverageFinding("content", "/www/wwwroot/site/uploads", "uploads")
	if f.ID != "ey_scan_coverage_truncated" {
		t.Errorf("unexpected ID %q", f.ID)
	}
	if f.Severity != model.SevLow {
		t.Errorf("coverage finding must be low severity, got %v", f.Severity)
	}
	if f.Target != "ey_coverage:/www/wwwroot/site/uploads" {
		t.Errorf("Target must embed the dir for per-dir dedup, got %q", f.Target)
	}
	if f.Entities["dir"] != "/www/wwwroot/site/uploads" {
		t.Errorf("dir entity missing/wrong: %q", f.Entities["dir"])
	}
	// Evidence must not echo the absolute install prefix (only the safe label).
	if strings.Contains(f.Evidence, "/www/wwwroot") {
		t.Errorf("Evidence leaked the install prefix: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "uploads") {
		t.Errorf("Evidence should name the label: %q", f.Evidence)
	}

	// Different directories dedup-distinct; the same directory dedups-stable.
	a := dedupKey(coverageFinding("content", "/a", "a"))
	b := dedupKey(coverageFinding("content", "/b", "b"))
	if a == b {
		t.Error("coverage findings for different dirs must have distinct dedup keys")
	}
	if a != dedupKey(coverageFinding("content", "/a", "a")) {
		t.Error("coverage finding for the same dir must have a stable dedup key")
	}
}
