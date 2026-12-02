//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestOpenInputFileRefusesSymlinkAndFIFOOnHandle pins that the open itself,
// not a prior path check, refuses a final-component symlink (O_NOFOLLOW) and
// returns promptly for a FIFO (O_NONBLOCK + fstat) instead of blocking.
func TestOpenInputFileRefusesSymlinkAndFIFOOnHandle(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, _, err := openInputFile(regular)
	if err != nil {
		t.Fatalf("regular file refused: %v", err)
	}
	_ = file.Close()

	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if file, _, err := openInputFile(link); err == nil {
		_ = file.Close()
		t.Fatal("open followed a final-component symlink")
	}

	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		file, _, err := openInputFile(fifo)
		if err == nil {
			_ = file.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("FIFO accepted as an input file")
		}
	case <-time.After(5 * time.Second):
		// Release the blocked reader so the goroutine can finish.
		if writer, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
			_ = writer.Close()
		}
		t.Fatal("open blocked on a FIFO")
	}
}

// TestReadRegularNeverReadsSwappedSymlinkTarget races a writer that keeps
// atomically replacing the input between a regular file and a symlink to a
// secret. A check-then-open (Lstat, then os.Open) reader eventually reads the
// secret; a reader whose checks run on the opened handle never can.
func TestReadRegularNeverReadsSwappedSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "input")
	if err := os.WriteFile(path, []byte("benign\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		swapLink := filepath.Join(dir, "swap-link")
		swapRegular := filepath.Join(dir, "swap-regular")
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(swapLink)
			if os.Symlink(secret, swapLink) == nil {
				_ = os.Rename(swapLink, path)
			}
			if os.WriteFile(swapRegular, []byte("benign\n"), 0o600) == nil {
				_ = os.Rename(swapRegular, path)
			}
		}
	}()
	leaked, reads := 0, 0
	for i := 0; i < 50000 && leaked == 0; i++ {
		body, err := readRegular(path, 64, false)
		if err == nil {
			reads++
			if string(body) != "benign\n" {
				leaked++
			}
		}
	}
	close(stop)
	<-done
	if leaked != 0 {
		t.Fatalf("read the symlink target swapped in after the path check (%d benign reads first)", reads)
	}
	if reads == 0 {
		t.Fatal("no read ever succeeded; the race exercised nothing")
	}
}

func writePrivateKey(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := privateSchema + " " + base64.RawStdEncoding.EncodeToString(privateKey) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestReadPrivateEnforcesOwnerAndMode pins the Linux private key policy: the
// key must be owned by the effective user and grant nothing to group/other.
func TestReadPrivateEnforcesOwnerAndMode(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o600, 0o400} {
		path := filepath.Join(dir, "ok-"+mode.String())
		writePrivateKey(t, path, mode)
		if readPrivate(path) == nil {
			t.Fatalf("private key with mode %v rejected", mode)
		}
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o610, 0o601} {
		path := filepath.Join(dir, "bad-"+mode.String())
		writePrivateKey(t, path, mode)
		if readPrivate(path) != nil {
			t.Fatalf("private key with mode %v accepted", mode)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("changing file ownership needs root")
	}
	foreign := filepath.Join(dir, "foreign-owner")
	writePrivateKey(t, foreign, 0o600)
	if err := os.Chown(foreign, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	if readPrivate(foreign) != nil {
		t.Fatal("private key owned by another user accepted")
	}
}

// TestWriteExclusiveKeepsRequestedMode pins that the temporary-file commit
// still creates outputs with the requested mode under the process umask.
func TestWriteExclusiveKeepsRequestedMode(t *testing.T) {
	umask := syscall.Umask(0)
	syscall.Umask(umask)
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o600, 0o644} {
		path := filepath.Join(dir, "out-"+mode.String())
		if err := writeExclusive(path, []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if want := mode &^ os.FileMode(umask); info.Mode().Perm() != want {
			t.Fatalf("mode = %v, want %v", info.Mode().Perm(), want)
		}
	}
}
