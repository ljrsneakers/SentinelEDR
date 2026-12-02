//go:build linux

package honeypot

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDiscoverUsesMetadataOnlyAndDoesNotAdvanceATime(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".env")
	if err := os.WriteFile(path, []byte("never-read-secret"), 0o000); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeATime, _, _ := statTimes(before)
	entries, _, state := hpDiscoverRoot(context.Background(), root, 10, 100)
	if state != hpDiscoverOK || entries[path].Path != path {
		t.Fatalf("discover state=%v entries=%#v", state, entries)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	afterATime, _, _ := statTimes(after)
	if afterATime != beforeATime {
		t.Fatalf("atime advanced: %d -> %d; content may have been read", beforeATime, afterATime)
	}
}

func TestDiscoverSkipsSymlinkObjectsWithoutEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.env")
	if err := os.WriteFile(secret, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "file.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	entries, _, state := hpDiscoverRoot(context.Background(), root, 10, 100)
	if state != hpDiscoverOK || len(entries) != 0 {
		t.Fatalf("discover state=%v entries=%#v", state, entries)
	}
}

// TestDiscoverEntryVanishRaceDropsOnlyThatEntry proves a single entry that is
// removed between Readdirnames and the per-entry O_PATH open (the getdents->openat
// race) drops only that entry — the rest of the root is still discovered and the
// state stays OK, honoring the honeypot.go contract "a deeper error still only
// drops that one entry". Without the ENOENT->continue fix this returns
// hpDiscoverFailed and hpDiscoverRoot discards every decoy under the root.
func TestDiscoverEntryVanishRaceDropsOnlyThatEntry(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".env", "config.php", "id_rsa"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("decoy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const vanished = "config.php"
	orig := hpOpenatFunc
	t.Cleanup(func() { hpOpenatFunc = orig })
	hpOpenatFunc = func(dirfd int, p string, flags int, mode uint32) (int, error) {
		// Fail only the per-entry O_PATH open (no O_DIRECTORY) of the target,
		// simulating an entry that vanished after readdir named it.
		if p == vanished && flags&syscall.O_DIRECTORY == 0 {
			return -1, syscall.ENOENT
		}
		return syscall.Openat(dirfd, p, flags, mode)
	}

	entries, _, state := hpDiscoverRoot(context.Background(), root, 10, 100)
	if state != hpDiscoverOK {
		t.Fatalf("state = %v, want hpDiscoverOK (a vanished entry must not fail the whole root)", state)
	}
	if len(entries) != 2 {
		t.Fatalf("discovered %d entries, want 2 (the two survivors): %#v", len(entries), entries)
	}
	if _, ok := entries[filepath.Join(root, vanished)]; ok {
		t.Fatalf("vanished entry %q was reported as present", vanished)
	}
	for _, name := range []string{".env", "id_rsa"} {
		if _, ok := entries[filepath.Join(root, name)]; !ok {
			t.Fatalf("survivor %q missing from discovery: %#v", name, entries)
		}
	}
}

// TestDiscoverChildDirVanishRaceDropsOnlyThatSubtree proves a subdirectory
// removed between its O_PATH stat and the O_DIRECTORY reopen drops only that
// subtree; sibling root decoys are still discovered and the state stays OK.
func TestDiscoverChildDirVanishRaceDropsOnlyThatSubtree(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".env", ".htpasswd"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("decoy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "secret.key"), []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := hpOpenatFunc
	t.Cleanup(func() { hpOpenatFunc = orig })
	hpOpenatFunc = func(dirfd int, p string, flags int, mode uint32) (int, error) {
		// Let the O_PATH stat of "sub" succeed (so info.IsDir() routes to the
		// reopen) but fail the O_DIRECTORY reopen with ENOENT.
		if p == "sub" && flags&syscall.O_DIRECTORY != 0 {
			return -1, syscall.ENOENT
		}
		return syscall.Openat(dirfd, p, flags, mode)
	}

	entries, _, state := hpDiscoverRoot(context.Background(), root, 10, 100)
	if state != hpDiscoverOK {
		t.Fatalf("state = %v, want hpDiscoverOK (a vanished subdir must not fail the whole root)", state)
	}
	if len(entries) != 2 {
		t.Fatalf("discovered %d entries, want 2 root decoys: %#v", len(entries), entries)
	}
	if _, ok := entries[filepath.Join(sub, "secret.key")]; ok {
		t.Fatal("entry under the vanished subdir was reported as present")
	}
	for _, name := range []string{".env", ".htpasswd"} {
		if _, ok := entries[filepath.Join(root, name)]; !ok {
			t.Fatalf("root decoy %q missing from discovery: %#v", name, entries)
		}
	}
}

// TestDiscoverEntryNonENOENTErrorFailsRoot locks the guard boundary: a
// non-ENOENT per-entry open error (EACCES here) is NOT a vanished entry — the
// decoy is present but unreadable, so the whole root must fail rather than
// silently treat the decoy as absent (which would fire a false hp_decoy_deleted).
func TestDiscoverEntryNonENOENTErrorFailsRoot(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".env", "config.php"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("decoy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	orig := hpOpenatFunc
	t.Cleanup(func() { hpOpenatFunc = orig })
	hpOpenatFunc = func(dirfd int, p string, flags int, mode uint32) (int, error) {
		if p == "config.php" && flags&syscall.O_DIRECTORY == 0 {
			return -1, syscall.EACCES
		}
		return syscall.Openat(dirfd, p, flags, mode)
	}

	entries, _, state := hpDiscoverRoot(context.Background(), root, 10, 100)
	if state != hpDiscoverFailed {
		t.Fatalf("state = %v, want hpDiscoverFailed (an unreadable present decoy must fail the root)", state)
	}
	if len(entries) != 0 {
		t.Fatalf("failed root returned %d entries, want 0: %#v", len(entries), entries)
	}
}

func TestBaselineOpenRejectsSymlinkAndFIFO(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		store, err := openHoneypotStore(link)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		defer func() { _ = store.Close() }()
		if entries, err := store.Load(); err == nil || entries != nil {
			t.Fatal("baseline symlink unexpectedly loaded")
		}
	})
	t.Run("fifo", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "baseline.json")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := openHoneypotStore(fifo)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		defer func() { _ = store.Close() }()
		if entries, err := store.Load(); err == nil || entries != nil {
			t.Fatal("baseline FIFO unexpectedly loaded")
		}
	})
}

func TestBaselineStoreRejectsIntermediateSymlink(t *testing.T) {
	outside := t.TempDir()
	parent := t.TempDir()
	link := filepath.Join(parent, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(link, "state", "baseline.json")
	if store, err := openHoneypotStore(path); err == nil {
		_ = store.Close()
		t.Fatal("store opened through an intermediate symlink")
	}
	if _, err := os.Lstat(filepath.Join(outside, "state")); !os.IsNotExist(err) {
		t.Fatal("store created a directory outside the configured path")
	}
}

func TestBaselineStoreRejectsParentReplacement(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "state")
	path := filepath.Join(dir, "baseline.json")
	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SaveAll(map[string]Decoy{}); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	oldDir := filepath.Join(parent, "state-old")
	if err := os.Rename(dir, oldDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Load(); err == nil || got != nil {
		t.Fatalf("Load after parent replacement = (%v, %v), want failure", got, err)
	}
	if err := store.SaveAll(map[string]Decoy{}); err == nil {
		t.Fatal("SaveAll succeeded after parent replacement")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("replacement directory received a baseline")
	}
}

func TestBaselineSaveReplacesFinalSymlinkWithoutTouchingTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	store, err := openHoneypotStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	outside := filepath.Join(t.TempDir(), "outside.json")
	const sentinel = "outside-sensitive-state"
	if err := os.WriteFile(outside, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAll(map[string]Decoy{}); err != nil {
		t.Fatalf("SaveAll: %v", err)
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != sentinel {
		t.Fatalf("outside target changed: %q, %v", got, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat baseline: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("baseline target was not atomically replaced: mode=%v", info.Mode())
	}
}
