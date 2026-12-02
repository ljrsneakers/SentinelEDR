package honeypot

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

// depQuietLogger returns a logger that discards all output so tests stay silent.
func depQuietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestDeploy_PlantsAll verifies a cold plant into an empty dir creates all four
// templates as non-empty 0600 regular files.
func TestDeploy_PlantsAll(t *testing.T) {
	dir := t.TempDir()

	n := deployDecoys([]string{dir}, depQuietLogger())
	if n != 4 {
		t.Fatalf("deployDecoys planted %d files, want 4", n)
	}

	for _, tpl := range depTemplates {
		p := filepath.Join(dir, tpl.name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected decoy %q to exist: %v", tpl.name, err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("decoy %q has mode %o, want 0600", tpl.name, got)
		}
		if info.Size() == 0 {
			t.Errorf("decoy %q is empty", tpl.name)
		}
	}
}

// TestDeploy_Idempotent verifies a second deploy plants nothing and, crucially,
// that O_EXCL never overwrites an existing file even after it has been edited.
func TestDeploy_Idempotent(t *testing.T) {
	dir := t.TempDir()

	if n := deployDecoys([]string{dir}, depQuietLogger()); n != 4 {
		t.Fatalf("first deploy planted %d files, want 4", n)
	}

	// Simulate an operator (or an attacker) editing a planted decoy in place.
	victim := filepath.Join(dir, depTemplates[0].name)
	const sentinel = "OPERATOR EDIT"
	if err := os.WriteFile(victim, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("seeding sentinel failed: %v", err)
	}

	// The second deploy must be a pure no-op: zero new files...
	if n := deployDecoys([]string{dir}, depQuietLogger()); n != 0 {
		t.Fatalf("second deploy planted %d files, want 0", n)
	}

	// ...and the edited file must be untouched (O_EXCL never clobbered it).
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("reading edited decoy failed: %v", err)
	}
	if string(got) != sentinel {
		t.Errorf("O_EXCL clobbered an existing file: got %q, want %q", got, sentinel)
	}
}

// TestDeploy_MultipleDirs verifies each dir gets its own full set of decoys.
func TestDeploy_MultipleDirs(t *testing.T) {
	d1 := t.TempDir()
	d2 := t.TempDir()

	n := deployDecoys([]string{d1, d2}, depQuietLogger())
	if n != 8 {
		t.Fatalf("deployDecoys planted %d files across 2 dirs, want 8", n)
	}

	for _, dir := range []string{d1, d2} {
		for _, tpl := range depTemplates {
			p := filepath.Join(dir, tpl.name)
			if _, err := os.Stat(p); err != nil {
				t.Errorf("expected decoy %q in %q: %v", tpl.name, dir, err)
			}
		}
	}
}

// TestDeploy_NilLogger verifies a nil logger is tolerated (falls back to
// slog.Default) and does not panic.
func TestDeploy_NilLogger(t *testing.T) {
	dir := t.TempDir()

	n := deployDecoys([]string{dir}, nil)
	if n != 4 {
		t.Fatalf("deployDecoys with nil logger planted %d files, want 4", n)
	}
}
