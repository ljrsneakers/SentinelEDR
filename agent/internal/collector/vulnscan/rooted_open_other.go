//go:build !linux

package vulnscan

import (
	"errors"
	"os"
	"path/filepath"
)

func vsOpenRootedObject(root, path string, directory bool) (*os.File, vsOpenState) {
	parts, ok := vsRootRelative(root, path)
	if !ok {
		return nil, vsOpenUnsafe
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, vsOpenMissing
			}
			return nil, vsOpenUnsafe
		}
		if info.Mode()&os.ModeSymlink != 0 ||
			i < len(parts)-1 && !info.IsDir() ||
			i == len(parts)-1 && directory != info.IsDir() ||
			i == len(parts)-1 && !directory && !info.Mode().IsRegular() {
			return nil, vsOpenUnsafe
		}
	}
	f, err := os.Open(current)
	if err != nil {
		return nil, vsOpenUnsafe
	}
	info, err := f.Stat()
	if err != nil || directory != info.IsDir() || !directory && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, vsOpenUnsafe
	}
	return f, vsOpenOK
}

func vsRootedPerm(root, path string) (os.FileMode, vsOpenState) {
	parts, ok := vsRootRelative(root, path)
	if !ok {
		return 0, vsOpenUnsafe
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, vsOpenMissing
			}
			return 0, vsOpenUnsafe
		}
		if info.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !info.IsDir() || i == len(parts)-1 && !info.Mode().IsRegular() {
			return 0, vsOpenUnsafe
		}
		if i == len(parts)-1 {
			return info.Mode().Perm(), vsOpenOK
		}
	}
	return 0, vsOpenUnsafe
}
