//go:build linux

package pkginventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestQueryRPMExecutableUsesFixedContract(t *testing.T) {
	if syscall.Geteuid() != 0 {
		t.Skip("root ownership and credential drop require a root test process")
	}
	dir := t.TempDir()
	if err := os.Chmod(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rpm")
	script := `#!/bin/sh
if [ "$1" != "--noplugins" ] || [ "$2" != "-qa" ] || [ "$3" != "--queryformat" ]; then
  exit 31
fi
if [ "$4" != '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{SOURCERPM}\n' ]; then
  exit 32
fi
if [ "$HOME" != "/" ] || [ "$LC_ALL" != "C" ] || [ "$PATH" != "/usr/bin:/bin" ]; then
  exit 33
fi
printf 'openssl-libs\t1\t3.0.7\t27.el9\topenssl-3.0.7-27.el9.src.rpm\n'
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	packages, complete, err := queryRPMExecutable(context.Background(), path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(packages) != 1 || packages[0] != (Package{Name: "openssl", Version: "1:3.0.7-27.el9"}) {
		t.Fatalf("complete=%v packages=%#v", complete, packages)
	}
}

func TestValidateRPMExecutableRejectsWritableAndSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rpm")
	if err := os.WriteFile(path, []byte("test"), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := validateRPMExecutable(path); err == nil {
		t.Fatal("group-writable executable was accepted")
	}
	link := filepath.Join(dir, "rpm-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := validateRPMExecutable(link); err == nil {
		t.Fatal("symbolic-link executable was accepted")
	}
}

func TestCappedBufferRejectsOverflow(t *testing.T) {
	buffer := cappedBuffer{max: 4}
	if n, err := buffer.Write([]byte("1234")); n != 4 || err != nil {
		t.Fatalf("first write n=%d err=%v", n, err)
	}
	if _, err := buffer.Write([]byte("5")); !errors.Is(err, errRPMOutputLimit) {
		t.Fatalf("overflow err=%v", err)
	}
	if got := buffer.String(); got != "1234" {
		t.Fatalf("buffer=%q", got)
	}
}
