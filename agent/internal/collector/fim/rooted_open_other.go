//go:build !linux

package fim

import (
	"errors"
	"os"
	"path/filepath"
)

// monitoredRoot is the conservative development-platform fallback. Production
// Linux uses descriptor-anchored openat resolution in rooted_open_linux.go.
type monitoredRoot struct {
	path string
	file *os.File
}

func openMonitoredRoot(root string) (*monitoredRoot, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, os.ErrInvalid
	}
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.Join(os.ErrInvalid, err)
	}
	f, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	return &monitoredRoot{path: root, file: f}, nil
}

func (r *monitoredRoot) open(path string) (*os.File, error) {
	if r == nil || r.file == nil {
		return nil, os.ErrInvalid
	}
	rel, ok := monitoredRelative(r.path, path)
	if !ok {
		return nil, os.ErrInvalid
	}
	current := r.path
	parts := splitRelativePath(rel)
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (i < len(parts)-1 && !info.IsDir()) ||
			(i == len(parts)-1 && !info.Mode().IsRegular()) {
			return nil, errors.Join(os.ErrInvalid, err)
		}
	}
	f, err := os.Open(current)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.Join(os.ErrInvalid, err)
	}
	return f, nil
}

func (r *monitoredRoot) openDirectory(path string) (*os.File, error) {
	if r == nil || r.file == nil || path == "" {
		return nil, os.ErrInvalid
	}
	if path == r.path {
		return os.Open(path)
	}
	rel, ok := monitoredRelative(r.path, path)
	if !ok {
		return nil, os.ErrInvalid
	}
	current := r.path
	for _, part := range splitRelativePath(rel) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, errors.Join(os.ErrInvalid, err)
		}
	}
	return os.Open(current)
}

func splitRelativePath(rel string) []string {
	var parts []string
	for rel != "." && rel != "" {
		dir, file := filepath.Split(rel)
		if file != "" {
			parts = append([]string{file}, parts...)
		}
		rel = filepath.Clean(dir)
		if rel == string(filepath.Separator) {
			break
		}
	}
	return parts
}

func (r *monitoredRoot) unchanged() bool {
	if r == nil || r.file == nil {
		return false
	}
	want, err := r.file.Stat()
	if err != nil {
		return false
	}
	got, err := os.Stat(r.path)
	return err == nil && os.SameFile(want, got)
}

func (r *monitoredRoot) close() {
	if r != nil && r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}
