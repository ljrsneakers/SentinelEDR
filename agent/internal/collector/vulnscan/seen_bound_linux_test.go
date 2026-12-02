//go:build linux

package vulnscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// TestScanSymlinkedHomeBoundsSeenThroughRealIncompleteness drives the real scan
// path on a host layout that is incomplete on every tick: /home is a symlink
// (as on image-based distributions that relocate it under /var), which the
// rooted no-follow reader refuses, so absence pruning is never authorized. A
// de-dup table already past the bound must be trimmed to the keys this scan
// observed, without re-emitting them, and the next identical scan stays silent.
func TestScanSymlinkedHomeBoundsSeenThroughRealIncompleteness(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "home")); err != nil {
		t.Fatal(err)
	}
	cronDir := filepath.Join(root, "etc", "cron.d")
	if err := os.MkdirAll(cronDir, 0755); err != nil {
		t.Fatal(err)
	}
	job := filepath.Join(cronDir, "job")
	if err := os.WriteFile(job, []byte("* * * * * root true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(job, 0666); err != nil {
		t.Fatal(err)
	}
	if _, complete := checkPermsComplete(root); complete {
		t.Fatal("symlinked /home did not make the permission scan incomplete")
	}

	c := New(Config{Root: root}, nil)
	stale := boundTestFindings(1, maxSeenKeys)
	for _, f := range stale {
		c.seen[dedupKey(f)] = true
	}
	var events []model.Event
	emit := func(event model.Event) error { events = append(events, event); return nil }

	c.scan(emit)
	if len(events) != 1 || events[0].Entities["file"] != job {
		t.Fatalf("first incomplete scan emitted %d events, want only the cron drop-in", len(events))
	}
	if len(c.seen) != 1 || c.seen[dedupKey(stale[0])] {
		t.Fatalf("over-bound incomplete scan left %d keys, want only the observed finding", len(c.seen))
	}

	events = nil
	c.scan(emit)
	if len(events) != 0 || len(c.seen) != 1 {
		t.Fatalf("repeat incomplete scan: emitted=%d seen=%d, want 0 and 1", len(events), len(c.seen))
	}
}
