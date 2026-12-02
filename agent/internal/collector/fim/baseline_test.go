package fim

import (
	"encoding/json"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// sampleEntries is shared fixture data for the store round-trip tests.
func sampleEntries() map[string]Entry {
	return map[string]Entry{
		"/www/a.php": {Path: "/www/a.php", Size: 12, Mode: 0o644, UID: 33, GID: 33, Inode: 101, MTimeUnix: 1700000000, Hash: "aa"},
		"/www/b.txt": {Path: "/www/b.txt", Size: 5, Mode: 0o600, UID: 0, GID: 0, Inode: 202, MTimeUnix: 1700000100, Hash: "bb"},
	}
}

// assertLoadEquals loads the store and checks it matches want exactly.
func assertLoadEquals(t *testing.T, s baselineStore, want map[string]Entry) {
	t.Helper()
	got, err := s.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("loaded %d entries, want %d", len(got), len(want))
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Fatalf("missing entry %s after load", k)
		}
		if g != w {
			t.Fatalf("entry %s = %+v, want %+v", k, g, w)
		}
	}
}

func TestMemStoreRoundTrip(t *testing.T) {
	s := newMemStore()
	entries := sampleEntries()
	for p, e := range entries {
		if err := s.Save(p, e); err != nil {
			t.Fatalf("save %s: %v", p, err)
		}
	}
	assertLoadEquals(t, s, entries)

	// Load must return a copy: mutating it does not corrupt the store.
	loaded, _ := s.Load()
	delete(loaded, "/www/a.php")
	assertLoadEquals(t, s, entries)

	// Delete removes exactly one key.
	if err := s.Delete("/www/a.php"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	assertLoadEquals(t, s, map[string]Entry{"/www/b.txt": entries["/www/b.txt"]})
}

func TestBoltStoreRoundTripAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.db")

	s, err := openBoltStore(path)
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	entries := sampleEntries()
	for p, e := range entries {
		if err := s.Save(p, e); err != nil {
			t.Fatalf("save %s: %v", p, err)
		}
	}
	assertLoadEquals(t, s, entries)

	if err := s.Delete("/www/a.php"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	remaining := map[string]Entry{"/www/b.txt": entries["/www/b.txt"]}
	assertLoadEquals(t, s, remaining)

	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopen: the surviving entry must persist across restarts.
	s2, err := openBoltStore(path)
	if err != nil {
		t.Fatalf("reopen bolt: %v", err)
	}
	defer func() { _ = s2.Close() }()
	assertLoadEquals(t, s2, remaining)
}

func TestBoltStoreSaveAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.db")
	s, err := openBoltStore(path)
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	defer func() { _ = s.Close() }()

	entries := sampleEntries()
	if err := s.SaveAll(entries); err != nil {
		t.Fatalf("save all: %v", err)
	}
	assertLoadEquals(t, s, entries)
}

func TestBoltStoreRejectsCorruptOrInconsistentRecord(t *testing.T) {
	for _, tc := range []struct {
		name  string
		key   string
		value []byte
	}{
		{name: "invalid json", key: "/www/a.php", value: []byte(`{"path":`)},
		{name: "key path mismatch", key: "/www/a.php", value: mustEntryJSON(t, Entry{Path: "/www/b.php"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := openBoltStore(filepath.Join(t.TempDir(), "baseline.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if err := s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(fimBucket).Put([]byte(tc.key), tc.value)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Load(); err == nil {
				t.Fatal("corrupt baseline record was silently skipped")
			}
		})
	}
}

func mustEntryJSON(t *testing.T, entry Entry) []byte {
	t.Helper()
	value, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
