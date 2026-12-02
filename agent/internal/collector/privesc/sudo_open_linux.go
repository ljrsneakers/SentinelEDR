//go:build linux

package privesc

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

type sudoOpenState uint8

const (
	sudoOpenOK sudoOpenState = iota
	sudoOpenMissing
	sudoOpenUnsafe
)

func sudoOpenFile(root, absolute string) (*os.File, sudoOpenState) {
	parts, ok := sudoPathParts(absolute)
	if !ok || len(parts) == 0 {
		return nil, sudoOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, sudoClassifyOpenError(err)
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, sudoClassifyOpenError(openErr)
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, sudoClassifyOpenError(err)
	}
	file := os.NewFile(uintptr(fileFD), filepath.Join(root, filepath.FromSlash(absolute)))
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, sudoOpenUnsafe
	}
	return file, sudoOpenOK
}

func sudoOpenDirectory(root, absolute string) (*os.File, sudoOpenState) {
	parts, ok := sudoPathParts(absolute)
	if !ok {
		return nil, sudoOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, sudoClassifyOpenError(err)
	}
	for _, part := range parts {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, sudoClassifyOpenError(openErr)
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), filepath.Join(root, filepath.FromSlash(absolute))), sudoOpenOK
}

func sudoClassifyOpenError(err error) sudoOpenState {
	if errors.Is(err, syscall.ENOENT) {
		return sudoOpenMissing
	}
	return sudoOpenUnsafe
}
