//go:build linux

package honeypot

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type baselineDirectory struct {
	path string
	file *os.File
}

func openBaselineDirectory(path string, create bool) (*baselineDirectory, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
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
		if create && errors.Is(openErr, syscall.ENOENT) {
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
	return &baselineDirectory{path: path, file: os.NewFile(uintptr(fd), path)}, nil
}

func (d *baselineDirectory) open(name string) (*os.File, error) {
	if d == nil || d.file == nil || !baselineNameSafe(name) {
		return nil, os.ErrInvalid
	}
	fd, err := syscall.Openat(int(d.file.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, os.ErrInvalid
	}
	return f, nil
}

func (d *baselineDirectory) createTemp() (*os.File, string, error) {
	if d == nil || d.file == nil {
		return nil, "", os.ErrInvalid
	}
	for i := 0; i < 16; i++ {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, "", err
		}
		name := ".hp-baseline-" + hex.EncodeToString(random[:])
		fd, err := syscall.Openat(int(d.file.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), name), name, nil
	}
	return nil, "", os.ErrExist
}

func (d *baselineDirectory) rename(oldName, newName string) error {
	if d == nil || d.file == nil || !baselineNameSafe(oldName) || !baselineNameSafe(newName) {
		return os.ErrInvalid
	}
	return syscall.Renameat(int(d.file.Fd()), oldName, int(d.file.Fd()), newName)
}

func (d *baselineDirectory) unlink(name string) {
	if d != nil && d.file != nil && baselineNameSafe(name) {
		_ = syscall.Unlinkat(int(d.file.Fd()), name)
	}
}

func (d *baselineDirectory) sync() error {
	if d == nil || d.file == nil {
		return os.ErrInvalid
	}
	return d.file.Sync()
}

func (d *baselineDirectory) unchanged(path string) bool {
	if d == nil || d.file == nil || path != d.path {
		return false
	}
	current, err := openBaselineDirectory(path, false)
	if err != nil {
		return false
	}
	defer func() { _ = current.close() }()
	want, err := d.file.Stat()
	if err != nil {
		return false
	}
	got, err := current.file.Stat()
	return err == nil && os.SameFile(want, got)
}

func (d *baselineDirectory) close() error {
	if d == nil || d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}

func baselineNameSafe(name string) bool {
	return name != "" && filepath.Base(name) == name && name != "." && name != ".."
}
