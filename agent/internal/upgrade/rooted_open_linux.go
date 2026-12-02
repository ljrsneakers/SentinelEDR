//go:build linux

package upgrade

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errRootedPath = errors.New("rooted path rejected")

// openRooted opens an absolute, clean path without following a symbolic link
// in any component. Every directory is opened relative to its already-held
// parent, so swapping a component for a symlink cannot redirect the open. The
// final component is opened O_NONBLOCK so a FIFO or device cannot stall the
// caller before its fstat rejects it. The raw errno of the final open is
// returned so callers can tell a missing file apart; any earlier failure,
// including a missing directory, is errRootedPath.
func openRooted(path string) (int, error) {
	if !safeAbsolute(path) {
		return -1, errRootedPath
	}
	parts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	if len(parts) == 0 {
		return -1, errRootedPath
	}
	parent, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, errRootedPath
	}
	defer func() { _ = unix.Close(parent) }()
	for _, part := range parts[:len(parts)-1] {
		if part == "" || part == "." || part == ".." {
			return -1, errRootedPath
		}
		next, openErr := unix.Openat(parent, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			return -1, errRootedPath
		}
		_ = unix.Close(parent)
		parent = next
	}
	name := parts[len(parts)-1]
	if name == "" || name == "." || name == ".." {
		return -1, errRootedPath
	}
	return unix.Openat(parent, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}
