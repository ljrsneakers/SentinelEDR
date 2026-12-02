//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedLinuxMetadata(t *testing.T) {
	tests := []struct {
		name          string
		mode          os.FileMode
		uid           uint32
		wantDirectory bool
		want          bool
	}{
		{name: "root directory", mode: os.ModeDir | 0o755, uid: 0, wantDirectory: true, want: true},
		{name: "non-root directory", mode: os.ModeDir | 0o755, uid: 1000, wantDirectory: true},
		{name: "group-writable directory", mode: os.ModeDir | 0o775, uid: 0, wantDirectory: true},
		{name: "world-writable directory", mode: os.ModeDir | 0o777, uid: 0, wantDirectory: true},
		{name: "root executable", mode: 0o755, uid: 0, want: true},
		{name: "non-root executable", mode: 0o755, uid: 1000},
		{name: "group-writable executable", mode: 0o775, uid: 0},
		{name: "world-writable executable", mode: 0o757, uid: 0},
		{name: "non-executable file", mode: 0o644, uid: 0},
		{name: "directory as executable", mode: os.ModeDir | 0o755, uid: 0},
		{name: "symlink as executable", mode: os.ModeSymlink | 0o777, uid: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedLinuxMetadata(tc.mode, tc.uid, tc.wantDirectory); got != tc.want {
				t.Fatalf("trustedLinuxMetadata(%v, %d, %v) = %v, want %v", tc.mode, tc.uid, tc.wantDirectory, got, tc.want)
			}
		})
	}
}

func TestValidateTrustedExecutableLinux(t *testing.T) {
	t.Run("system shell target", func(t *testing.T) {
		if _, err := os.Lstat("/bin/sh"); err != nil {
			t.Skip("standard system shell path unavailable")
		}
		resolved, ok := validateTrustedExecutable("/bin/sh")
		if !ok || !filepath.IsAbs(resolved) {
			t.Fatalf("validateTrustedExecutable(/bin/sh) = %q, %v", resolved, ok)
		}
		if info, err := os.Lstat(resolved); err != nil || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("resolved target was not frozen to a non-symlink: path=%q info=%v err=%v", resolved, info, err)
		}
	})

	t.Run("temporary path", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "tool")
		if err := os.WriteFile(path, []byte("not executed"), 0o700); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if resolved, ok := validateTrustedExecutable(path); ok {
			t.Fatalf("temporary path unexpectedly trusted as %q", resolved)
		}
	})
}
