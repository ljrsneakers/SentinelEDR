//go:build !linux

package eyoucms

import (
	"errors"
	"os"
	"path/filepath"
)

func openWeappDirectory(root, relative string) (*os.File, weappOpenState) {
	parts, ok := weappRelativeParts(relative)
	if !ok {
		return nil, weappOpenUnsafe
	}
	current := root
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil, weappOpenMissing
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, weappOpenUnsafe
		}
	}
	f, err := os.Open(current)
	if errors.Is(err, os.ErrNotExist) {
		return nil, weappOpenMissing
	}
	if err != nil {
		return nil, weappOpenUnsafe
	}
	return f, weappOpenOK
}

func openWeappConfig(root, relative string) (*os.File, weappOpenState) {
	parts, ok := weappRelativeParts(relative)
	if !ok || len(parts) == 0 {
		return nil, weappOpenUnsafe
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil, weappOpenMissing
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (i < len(parts)-1 && !info.IsDir()) ||
			(i == len(parts)-1 && !info.Mode().IsRegular()) {
			return nil, weappOpenUnsafe
		}
	}
	f, err := os.Open(current)
	if errors.Is(err, os.ErrNotExist) {
		return nil, weappOpenMissing
	}
	if err != nil {
		return nil, weappOpenUnsafe
	}
	return f, weappOpenOK
}
