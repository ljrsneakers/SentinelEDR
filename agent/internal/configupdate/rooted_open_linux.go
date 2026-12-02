//go:build linux

package configupdate

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errRootedPath = errors.New("rooted path rejected")

// openRooted opens an absolute, clean path without following a symbolic link
// in any component. It has the same semantics as upgrade.openRooted: every
// directory is opened relative to its already-held parent, so swapping a
// component for a symlink cannot redirect the open, and the final component is
// opened O_NONBLOCK so a FIFO or device cannot stall the caller before its
// fstat rejects it. Like the other rooted openers in this module it stays
// package-local, so the configuration transaction does not depend on the
// release-upgrade package and no shared package has to be introduced.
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
