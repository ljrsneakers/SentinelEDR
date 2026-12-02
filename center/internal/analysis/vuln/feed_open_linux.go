//go:build linux

package vuln

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func openFeedRegular(root, relative string) (*os.File, error) {
	parts, ok := feedPathParts(relative)
	if !ok {
		return nil, errors.New("vuln feed: invalid relative path")
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, os.NewSyscallError("open feed root", err)
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, os.NewSyscallError("open feed directory", openErr)
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, os.NewSyscallError("open feed file", err)
	}
	file := os.NewFile(uintptr(fileFD), filepath.Join(root, relative))
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if statErr != nil {
			return nil, statErr
		}
		return nil, errors.New("vuln feed: source is not a regular file")
	}
	return file, nil
}
