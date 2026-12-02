//go:build !linux

package honeypot

import (
	"errors"
	"os"
	"path/filepath"
)

type baselineDirectory struct {
	path string
	file *os.File
}

func openBaselineDirectory(path string, create bool) (*baselineDirectory, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, os.ErrInvalid
	}
	if create {
		if err := os.MkdirAll(path, 0o750); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.Join(os.ErrInvalid, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &baselineDirectory{path: path, file: f}, nil
}

func (d *baselineDirectory) open(name string) (*os.File, error) {
	if d == nil || d.file == nil || !baselineNameSafe(name) {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(d.path, name)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.Join(os.ErrInvalid, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.Join(os.ErrInvalid, err)
	}
	return f, nil
}

func (d *baselineDirectory) createTemp() (*os.File, string, error) {
	if d == nil || d.file == nil {
		return nil, "", os.ErrInvalid
	}
	f, err := os.CreateTemp(d.path, ".hp-baseline-*")
	if err != nil {
		return nil, "", err
	}
	return f, filepath.Base(f.Name()), nil
}

func (d *baselineDirectory) rename(oldName, newName string) error {
	if d == nil || d.file == nil || !baselineNameSafe(oldName) || !baselineNameSafe(newName) {
		return os.ErrInvalid
	}
	return os.Rename(filepath.Join(d.path, oldName), filepath.Join(d.path, newName))
}

func (d *baselineDirectory) unlink(name string) {
	if d != nil && d.file != nil && baselineNameSafe(name) {
		_ = os.Remove(filepath.Join(d.path, name))
	}
}

func (d *baselineDirectory) sync() error { return nil }

func (d *baselineDirectory) unchanged(path string) bool {
	if d == nil || d.file == nil || path != d.path {
		return false
	}
	want, err := d.file.Stat()
	if err != nil {
		return false
	}
	got, err := os.Stat(path)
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
