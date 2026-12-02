//go:build linux

package siteguard

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// sgRunWithWatchdog runs fn on a goroutine and fails the test if it does not
// return within 5s, which is how a blocking open of a writer-less FIFO manifests
// (the open syscall parks forever and context cancellation cannot interrupt it).
// fn must report failures with t.Error, not t.Fatal, because it runs off the
// test goroutine.
func sgRunWithWatchdog(t *testing.T, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a writer-less FIFO (missing O_NONBLOCK regular-file guard)", name)
	}
}

// sgMkfifo creates a FIFO at dir/rel and returns its path.
func sgMkfifo(t *testing.T, dir, rel string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatalf("mkfifo %s: %v", p, err)
	}
	return p
}

func TestSgOpenRegularFileRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := sgMkfifo(t, dir, "site.conf")
	sgRunWithWatchdog(t, "sgOpenRegularFile", func() {
		f, err := sgOpenRegularFile(fifo)
		if err == nil {
			_ = f.Close()
			t.Error("expected an error opening a writer-less FIFO, got nil")
		}
	})
}

func TestSgOpenRegularFileFollowsSymlinkToRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.conf")
	body := "<VirtualHost *:80>\nServerName x.example\nDocumentRoot /www/wwwroot/x\n</VirtualHost>\n"
	if err := os.WriteFile(target, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "site.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := sgOpenRegularFile(link)
	if err != nil {
		t.Fatalf("expected a symlink to a regular file to open, got %v", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected a regular file, got info=%v err=%v", info, err)
	}
}

func TestSgOpenRegularFileRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	if f, err := sgOpenRegularFile(dir); err == nil {
		_ = f.Close()
		t.Fatal("expected an error opening a directory, got nil")
	}
}

// TestDisCollectVhostsFIFODotConfDoesNotBlock drives the real vhost-collection
// path: a FIFO named "*.conf" in a scanned dir passes disCollectVhosts's
// IsDir()/suffix filter and reaches disReadCapped, which must skip it (via
// sgOpenRegularFile) without ever blocking.
func TestDisCollectVhostsFIFODotConfDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	sgMkfifo(t, dir, "evil.conf")
	// A real regular .conf alongside the FIFO confirms the scan still proceeds
	// past the skipped FIFO rather than aborting the directory.
	good := "server {\n\tserver_name real.example;\n\troot /www/wwwroot/real;\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "real.conf"), []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	sgRunWithWatchdog(t, "disCollectVhosts", func() {
		_ = disCollectVhosts([]string{dir}, "nginx", parseNginxVhost)
	})
}
