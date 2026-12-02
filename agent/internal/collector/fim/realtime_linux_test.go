//go:build linux

package fim

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInotifyMonitorSignalsContentAndTreeChanges(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "index.php")
	writeFile(t, file, "one")
	session, err := openRealtimeMonitor([]string{root}, 2)
	if err != nil {
		t.Fatalf("openRealtimeMonitor() error = %v", err)
	}
	defer func() {
		if err := session.close(); err != nil {
			t.Fatalf("close realtime monitor: %v", err)
		}
	}()

	writeFile(t, file, "two")
	select {
	case notice := <-session.notices:
		if notice.rebuild {
			t.Fatal("plain content update unexpectedly requested watch rebuild")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("content update was not observed")
	}
	if err := os.Mkdir(filepath.Join(root, "newdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	select {
	case notice := <-session.notices:
		if !notice.rebuild {
			t.Fatal("directory creation did not request watch rebuild")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("directory creation was not observed")
	}
}

func TestInotifyMonitorWatchBudgetAndSymlinkIsolation(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openRealtimeMonitor([]string{root}, 1); err == nil {
		t.Fatal("watch tree above budget was accepted")
	}

	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	session, err := openRealtimeMonitor([]string{root}, 3)
	if err != nil {
		t.Fatalf("openRealtimeMonitor() error = %v", err)
	}
	defer func() { _ = session.close() }()
	writeFile(t, filepath.Join(outside, "not-watched.txt"), "outside")
	select {
	case <-session.notices:
		t.Fatal("change outside the monitored root was observed through a symlink")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestMonitoredRootOpensDirectoryByPinnedIdentity(t *testing.T) {
	rootPath := t.TempDir()
	dirPath := filepath.Join(rootPath, "site", "cache")
	if err := os.MkdirAll(dirPath, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	dir, err := root.openDirectory(dirPath)
	if err != nil {
		t.Fatalf("openDirectory() error = %v", err)
	}
	info, err := dir.Stat()
	_ = dir.Close()
	if err != nil || !info.IsDir() {
		t.Fatalf("opened directory info = %+v error=%v", info, err)
	}
}

func TestInotifyNoticeCoalescingPreservesRebuild(t *testing.T) {
	monitor := &inotifyMonitor{notices: make(chan realtimeNotice, 1)}
	monitor.sendNotice(false)
	monitor.sendNotice(true)
	select {
	case notice := <-monitor.notices:
		if !notice.rebuild {
			t.Fatal("buffered content notice hid a later tree rebuild")
		}
	default:
		t.Fatal("coalesced notice missing")
	}
}
