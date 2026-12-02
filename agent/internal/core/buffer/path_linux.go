//go:build linux

package buffer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errUnsafeBufferPath = errors.New("buffer path is unsafe")

// prepareBufferPath resolves every parent below a pinned root descriptor and
// opens the final regular file without following links. bbolt only accepts a
// pathname, so it reopens the already-verified inode through /proc/self/fd while
// this descriptor remains live; concurrent path replacement cannot redirect it.
func prepareBufferPath(path string) (string, func(), error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return "", func() {}, errUnsafeBufferPath
	}
	parent := filepath.Dir(path)
	parts := strings.Split(strings.TrimPrefix(parent, string(filepath.Separator)), string(filepath.Separator))
	current, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", func() {}, errUnsafeBufferPath
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(current, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if openErr == syscall.ENOENT {
			if mkdirErr := syscall.Mkdirat(current, part, 0o750); mkdirErr != nil && mkdirErr != syscall.EEXIST {
				_ = syscall.Close(current)
				return "", func() {}, errUnsafeBufferPath
			}
			next, openErr = syscall.Openat(current, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			_ = syscall.Close(current)
			return "", func() {}, errUnsafeBufferPath
		}
		_ = syscall.Close(current)
		current = next
	}

	name := filepath.Base(path)
	fd, err := syscall.Openat(current, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	_ = syscall.Close(current)
	if err != nil {
		return "", func() {}, errUnsafeBufferPath
	}
	release := func() { _ = syscall.Close(fd) }
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o077 != 0 {
		release()
		return "", func() {}, errUnsafeBufferPath
	}
	return fmt.Sprintf("/proc/self/fd/%d", fd), release, nil
}
