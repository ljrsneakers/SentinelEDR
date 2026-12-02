//go:build linux

package honeypot

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type depRoot struct {
	file *os.File
}

func depOpenRoot(path string) (*depRoot, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return nil, os.ErrInvalid
	}
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if errors.Is(openErr, syscall.ENOENT) {
			if mkdirErr := syscall.Mkdirat(fd, part, 0o750); mkdirErr != nil && !errors.Is(mkdirErr, syscall.EEXIST) {
				_ = syscall.Close(fd)
				return nil, mkdirErr
			}
			next, openErr = syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		}
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	return &depRoot{file: os.NewFile(uintptr(fd), path)}, nil
}

func (r *depRoot) create(name string) (*os.File, error) {
	fd, err := syscall.Openat(int(r.file.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (r *depRoot) close() {
	if r != nil && r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}

func depSafeName(name string) bool {
	return name != "" && filepath.Base(name) == name && name != "." && name != ".."
}

func depExists(err error) bool { return errors.Is(err, os.ErrExist) }
