//go:build !linux

package honeypot

import (
	"errors"
	"os"
	"path/filepath"
)

type depRoot struct {
	path string
	file *os.File
}

func depOpenRoot(path string) (*depRoot, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return nil, os.ErrInvalid
	}
	if err := os.MkdirAll(path, 0o750); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.Join(os.ErrInvalid, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &depRoot{path: path, file: f}, nil
}

func (r *depRoot) create(name string) (*os.File, error) {
	if r == nil || r.file == nil || !depSafeName(name) {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(r.path, name)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrExist
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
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
