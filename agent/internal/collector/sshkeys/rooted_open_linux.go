//go:build linux

package sshkeys

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func akOpenRootedRegular(root, path string) (*os.File, bool) {
	return akOpenRootedObject(root, path, false)
}

func akOpenRootedObject(root, path string, directory bool) (*os.File, bool) {
	parts, ok := akRootRelative(root, path)
	if !ok {
		return nil, false
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, false
		}
		fd = next
	}
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	objectFD, err := syscall.Openat(fd, parts[len(parts)-1], flags, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(objectFD), path)
	info, err := f.Stat()
	if err != nil || directory != info.IsDir() || !directory && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

// akSymlinkTargetMax bounds the symlink target we read. The kernel caps a
// symlink's content at PATH_MAX; a target that exactly fills the buffer is
// treated as too long and refused rather than used truncated.
const akSymlinkTargetMax = 4096

// akReadRootedSymlinkTarget returns the raw target of a symbolic link at path.
// path's parent chain is resolved with the same O_NOFOLLOW, rooted descriptor
// walk used by akOpenRootedObject (a symlinked intermediate directory is never
// followed — the escape guard is identical), and the FINAL component is read with
// Readlinkat, which never dereferences it, so a hostile link cannot redirect the
// walk itself. ok is false when the final component is not a symlink (Readlinkat
// yields EINVAL), when its target is empty, or when it does not fit the buffer.
// The returned target is raw (possibly relative); the caller re-roots and
// re-validates it inside root before use.
func akReadRootedSymlinkTarget(root, path string) (string, bool) {
	parts, ok := akRootRelative(root, path)
	if !ok {
		return "", false
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", false
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return "", false
		}
		fd = next
	}
	defer func() { _ = syscall.Close(fd) }()
	buf := make([]byte, akSymlinkTargetMax)
	n, err := unix.Readlinkat(fd, parts[len(parts)-1], buf)
	if err != nil || n <= 0 || n >= len(buf) {
		return "", false
	}
	return string(buf[:n]), true
}
