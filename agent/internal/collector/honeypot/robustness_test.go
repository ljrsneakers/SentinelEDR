package honeypot

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// countRule returns how many events carry the given Data["rule"], asserting each
// is a honeypot event.
func countRule(t *testing.T, events []model.Event, rule string) int {
	t.Helper()
	n := 0
	for _, e := range events {
		if e.Type != model.EventHoneypot {
			t.Fatalf("unexpected event type %q, want honeypot", e.Type)
		}
		if e.Data["rule"] == rule {
			n++
		}
	}
	return n
}

// TestScan_UnreadableRootNoDeleteStormPreservesBaseline is the primary Defect A
// regression: a transiently unreadable honeypot root (here the root's parent is
// renamed away, so filepath.WalkDir's root Lstat fails and the subtree yields an
// empty snapshot) must NOT be mistaken for a mass deletion. The scan must emit no
// hp_decoy_deleted events, emit exactly one Medium operational hp_root_unreadable
// event, and keep the persisted baseline intact. When the root returns intact
// (rename preserves the file's metadata on the same filesystem, on both Linux and
// Windows), recovery must produce no events — in particular no hp_dir_intruder
// storm for the collector's own decoys.
func TestScan_UnreadableRootNoDeleteStormPreservesBaseline(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "vol")
	hpdir := filepath.Join(parent, "honeypot")
	if err := os.MkdirAll(hpdir, 0o755); err != nil {
		t.Fatalf("mkdir hpdir: %v", err)
	}
	decoy := filepath.Join(hpdir, ".env")
	if err := os.WriteFile(decoy, []byte("DB_PASSWORD=placeholder\n"), 0o600); err != nil {
		t.Fatalf("seed decoy: %v", err)
	}

	c := New(Config{Dirs: []string{hpdir}}, nil)
	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	// Cold start establishes the baseline over the one decoy.
	if err := c.scan(context.Background(), emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	if len(c.baseline) != 1 {
		t.Fatalf("cold baseline: want 1 decoy, got %d", len(c.baseline))
	}

	// Outage: move the parent away so the configured root can no longer be walked.
	moved := filepath.Join(base, "vol_moved")
	if err := os.Rename(parent, moved); err != nil {
		t.Fatalf("rename parent away: %v", err)
	}

	events = nil
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (outage): %v", err)
	}
	if got := countAccess(t, events, accessDelete, attackDelete); got != 0 {
		t.Fatalf("outage: want 0 delete tripwires, got %d (%+v)", got, events)
	}
	if got := countRule(t, events, "hp_root_unreadable"); got != 1 {
		t.Fatalf("outage: want 1 hp_root_unreadable event, got %d (%+v)", got, events)
	}
	if len(events) != 1 {
		t.Fatalf("outage: want exactly 1 event total, got %d (%+v)", len(events), events)
	}
	if events[0].Severity != model.SevMedium {
		t.Fatalf("outage: operational event severity = %q, want %q", events[0].Severity, model.SevMedium)
	}
	// The baseline must NOT be wiped: the decoy is carried forward.
	if _, ok := c.baseline[decoy]; !ok || len(c.baseline) != 1 {
		t.Fatalf("outage: baseline wiped/altered, want the 1 carried decoy, got %d (%v)", len(c.baseline), c.baseline)
	}

	// Recovery: the root returns with the decoy intact (rename preserves metadata).
	if err := os.Rename(moved, parent); err != nil {
		t.Fatalf("rename parent back: %v", err)
	}
	events = nil
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (recovery): %v", err)
	}
	if got := countAccess(t, events, accessNew, attackNew); got != 0 {
		t.Fatalf("recovery: want 0 intruder tripwires for our own decoys, got %d (%+v)", got, events)
	}
	if len(events) != 0 {
		t.Fatalf("recovery: intact root should produce no events, got %d (%+v)", len(events), events)
	}
}

// TestScan_GenuineDeleteUnderHealthyRootStillFires proves the carry-forward is
// purely subtractive: when the root walks cleanly, a decoy that really vanished
// is still reported hp_decoy_deleted and dropped from the baseline. No operational
// event is emitted because no root failed.
func TestScan_GenuineDeleteUnderHealthyRootStillFires(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.env")
	b := filepath.Join(dir, "b.env")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}

	c := New(Config{Dirs: []string{dir}}, nil)
	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	if err := c.scan(context.Background(), emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}

	// Genuine delete under a healthy root.
	if err := os.Remove(a); err != nil {
		t.Fatalf("remove a: %v", err)
	}
	events = nil
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (delete): %v", err)
	}
	if got := countAccess(t, events, accessDelete, attackDelete); got != 1 {
		t.Fatalf("delete: want 1 delete tripwire, got %d (%+v)", got, events)
	}
	if got := countRule(t, events, "hp_root_unreadable"); got != 0 {
		t.Fatalf("delete: healthy root must not emit an operational event, got %d", got)
	}
	if _, ok := c.baseline[a]; ok {
		t.Fatalf("delete: a.env should be dropped from baseline")
	}
	if _, ok := c.baseline[b]; !ok {
		t.Fatalf("delete: b.env should remain in baseline")
	}
}

// TestScan_PartialRootFailureIsPerRoot proves per-root scoping: in a single scan
// with one failed root and one healthy root, the healthy root's genuine delete
// still fires while the failed root's decoy is carried forward (no phantom
// delete). One operational event covers the failed root only.
func TestScan_PartialRootFailureIsPerRoot(t *testing.T) {
	base := t.TempDir()
	volA := filepath.Join(base, "volA")
	dirA := filepath.Join(volA, "honeypot") // will be made unreadable via parent rename
	dirB := filepath.Join(base, "dirB")     // stays healthy
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatalf("mkdir dirA: %v", err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatalf("mkdir dirB: %v", err)
	}
	aEnv := filepath.Join(dirA, "a.env")
	bEnv := filepath.Join(dirB, "b.env")
	cEnv := filepath.Join(dirB, "c.env")
	for _, p := range []string{aEnv, bEnv, cEnv} {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}

	c := New(Config{Dirs: []string{dirA, dirB}}, nil)
	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	if err := c.scan(context.Background(), emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	if len(c.baseline) != 3 {
		t.Fatalf("cold baseline: want 3 decoys, got %d", len(c.baseline))
	}

	// Fail root A (rename its parent away) and genuinely delete c.env under healthy B.
	if err := os.Rename(volA, filepath.Join(base, "volA_moved")); err != nil {
		t.Fatalf("rename volA away: %v", err)
	}
	if err := os.Remove(cEnv); err != nil {
		t.Fatalf("remove c.env: %v", err)
	}

	events = nil
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (partial failure): %v", err)
	}

	// Exactly one delete — for c.env under the healthy root, never a.env.
	deletes := 0
	for _, e := range events {
		if e.Data["access_kind"] == accessDelete {
			deletes++
			if e.Entities["file"] != cEnv {
				t.Fatalf("delete: want target %s, got %s", cEnv, e.Entities["file"])
			}
		}
	}
	if deletes != 1 {
		t.Fatalf("partial: want 1 delete tripwire, got %d (%+v)", deletes, events)
	}
	if got := countRule(t, events, "hp_root_unreadable"); got != 1 {
		t.Fatalf("partial: want 1 hp_root_unreadable event, got %d (%+v)", got, events)
	}
	// a.env carried forward, b.env untouched, c.env dropped.
	if _, ok := c.baseline[aEnv]; !ok {
		t.Fatalf("partial: a.env under failed root should be carried forward")
	}
	if _, ok := c.baseline[bEnv]; !ok {
		t.Fatalf("partial: b.env under healthy root should remain")
	}
	if _, ok := c.baseline[cEnv]; ok {
		t.Fatalf("partial: c.env genuinely deleted should be dropped")
	}
}

// TestNew_DeployEmptyDirsDefaultsToDecoyDir is the Defect B regression: with
// Deploy enabled and no Dirs configured, New must mirror deployDecoys'
// defaultDecoyDir fallback into the watched set so the planted bait is actually
// watched. The read-only "empty Dirs => inert" contract must still hold when
// Deploy is off, and an explicit Dirs list must be left untouched.
func TestNew_DeployEmptyDirsDefaultsToDecoyDir(t *testing.T) {
	// Deploy + empty Dirs => watch defaultDecoyDir (the dir Deploy plants into).
	c := New(Config{Deploy: true}, nil)
	if len(c.cfg.Dirs) != 1 || c.cfg.Dirs[0] != defaultDecoyDir {
		t.Fatalf("Deploy+empty: want Dirs=[%s], got %v", defaultDecoyDir, c.cfg.Dirs)
	}

	// Deploy off + empty Dirs => stay inert (no default injected).
	c = New(Config{Deploy: false}, nil)
	if len(c.cfg.Dirs) != 0 {
		t.Fatalf("no-Deploy+empty: want inert (0 Dirs), got %v", c.cfg.Dirs)
	}

	// Deploy + explicit Dirs => left untouched (aside from New's normalising
	// filepath.Clean, which is separator-specific — compare against the cleaned
	// form so the assertion holds on both Linux and Windows).
	wantExplicit := filepath.Clean("/srv/decoys")
	c = New(Config{Deploy: true, Dirs: []string{"/srv/decoys"}}, nil)
	if len(c.cfg.Dirs) != 1 || c.cfg.Dirs[0] != wantExplicit {
		t.Fatalf("Deploy+explicit: want Dirs=[%s], got %v", wantExplicit, c.cfg.Dirs)
	}
}
