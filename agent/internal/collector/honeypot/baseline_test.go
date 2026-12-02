package honeypot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBaseline_RoundTrip saves a small decoy map to a store whose path includes a
// missing subdirectory (exercising MkdirAll) and asserts Load returns exactly the
// same map, field-by-field. Decoy has only comparable fields, so == is a full
// field-by-field comparison.
func TestBaseline_RoundTrip(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "sub", "honeypot-baseline.json")

	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatalf("openHoneypotStore(%q): %v", path, err)
	}
	defer func() { _ = store.Close() }()

	want := map[string]Decoy{
		"/opt/hp/.env": {
			Path: "/opt/hp/.env", Kind: KindCredentials, Managed: true,
			Size: 128, Mode: 0o600, Inode: 111, MTimeUnix: 1000, CTimeUnix: 1001, ATimeUnix: 1002,
		},
		"/opt/hp/db.sql": {
			Path: "/opt/hp/db.sql", Kind: KindDBDump, Managed: false,
			Size: 4096, Mode: 0o644, Inode: 222, MTimeUnix: 2000, CTimeUnix: 2001, ATimeUnix: 2002,
		},
		"/opt/hp/wp-config.bak": {
			Path: "/opt/hp/wp-config.bak", Kind: KindBackup, Managed: true,
			Size: 512, Mode: 0o640, Inode: 333, MTimeUnix: 3000, CTimeUnix: 3001, ATimeUnix: 3002,
		},
	}

	if err := store.SaveAll(want); err != nil {
		t.Fatalf("SaveAll: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("Load len = %d, want %d", len(got), len(want))
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Fatalf("Load missing key %q", k)
		}
		if g != w {
			t.Fatalf("Load[%q] = %+v, want %+v", k, g, w)
		}
	}
}

// TestBaseline_LoadMissingReturnsEmpty verifies that Load before any Save (no file
// on disk) returns a non-nil, empty map and a nil error — the first-run path.
func TestBaseline_LoadMissingReturnsEmpty(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "honeypot-baseline.json")

	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatalf("openHoneypotStore(%q): %v", path, err)
	}
	defer func() { _ = store.Close() }()

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load returned error on missing file: %v", err)
	}
	if got == nil {
		t.Fatalf("Load returned nil map, want non-nil empty map")
	}
	if len(got) != 0 {
		t.Fatalf("Load len = %d, want 0", len(got))
	}
}

// TestBaseline_CorruptFailsClosed writes garbage to the baseline path and
// asserts Load rejects it instead of silently authorising a fresh baseline.
func TestBaseline_CorruptFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "honeypot-baseline.json")

	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatalf("openHoneypotStore(%q): %v", path, err)
	}
	defer func() { _ = store.Close() }()

	if err := os.WriteFile(path, []byte("{ this is not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if got, err := store.Load(); err == nil || got != nil {
		t.Fatalf("Load = (%v, %v), want nil map and error", got, err)
	}
}

func TestBaseline_InvalidDocumentsFailClosed(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty":    {},
		"null":     []byte("null"),
		"trailing": []byte("{}{}"),
		"unknown":  []byte(`{"/opt/hp/.env":{"path":"/opt/hp/.env","kind":"credentials","unknown":true}}`),
		"oversize": make([]byte, hpMaxBaselineBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "baseline.json")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := openHoneypotStore(path)
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer func() { _ = store.Close() }()
			if got, err := store.Load(); err == nil || got != nil {
				t.Fatalf("Load = (%v, %v), want fail closed", got, err)
			}
		})
	}
}

// TestBaseline_Overwrite saves one map, then a different one, and asserts Load
// returns only the SECOND map — the atomic replace leaves no stale keys behind.
func TestBaseline_Overwrite(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "honeypot-baseline.json")

	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatalf("openHoneypotStore(%q): %v", path, err)
	}
	defer func() { _ = store.Close() }()

	first := map[string]Decoy{
		"/opt/hp/a": {Path: "/opt/hp/a", Kind: KindConfig, Size: 1},
		"/opt/hp/b": {Path: "/opt/hp/b", Kind: KindConfig, Size: 2},
	}
	if err := store.SaveAll(first); err != nil {
		t.Fatalf("SaveAll first: %v", err)
	}

	second := map[string]Decoy{
		"/opt/hp/c": {Path: "/opt/hp/c", Kind: KindBackup, Size: 3},
	}
	if err := store.SaveAll(second); err != nil {
		t.Fatalf("SaveAll second: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != len(second) {
		t.Fatalf("Load len = %d, want %d (stale keys after overwrite?)", len(got), len(second))
	}
	for k, w := range second {
		g, ok := got[k]
		if !ok {
			t.Fatalf("Load missing key %q from second map", k)
		}
		if g != w {
			t.Fatalf("Load[%q] = %+v, want %+v", k, g, w)
		}
	}
	if _, ok := got["/opt/hp/a"]; ok {
		t.Fatalf("stale key /opt/hp/a still present after overwrite")
	}
}

// TestBaseline_TempFileCleanedUp asserts that a successful SaveAll leaves no
// leftover temp file (the ".tmp-*" pattern basAtomicWrite uses) in the baseline
// directory, while the real baseline file is present.
func TestBaseline_TempFileCleanedUp(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "sub")
	path := filepath.Join(dir, "honeypot-baseline.json")

	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatalf("openHoneypotStore(%q): %v", path, err)
	}
	defer func() { _ = store.Close() }()

	if err := store.SaveAll(map[string]Decoy{
		"/opt/hp/.env": {Path: "/opt/hp/.env", Kind: KindCredentials, Size: 10},
	}); err != nil {
		t.Fatalf("SaveAll: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, e := range entries {
		// The temp pattern is filepath.Base(path)+".tmp-*", so any leftover would
		// contain ".tmp".
		if strings.Contains(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), ".hp-baseline-") {
			t.Fatalf("leftover temp file after SaveAll: %q", e.Name())
		}
	}

	// Sanity: the real baseline file exists after the atomic rename.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("baseline file missing after SaveAll: %v", err)
	}
}
