//go:build !linux

package privesc

import (
	"errors"
	"os"
	"path/filepath"
)

type sudoOpenState uint8

const (
	sudoOpenOK sudoOpenState = iota
	sudoOpenMissing
	sudoOpenUnsafe
)

func sudoOpenFile(root, absolute string) (*os.File, sudoOpenState) {
	current, ok := sudoSafePath(root, absolute, false)
	if !ok {
		if sudoPathMissing(root, absolute) {
			return nil, sudoOpenMissing
		}
		return nil, sudoOpenUnsafe
	}
	file, err := os.Open(current)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, sudoOpenMissing
		}
		return nil, sudoOpenUnsafe
	}
	return file, sudoOpenOK
}

func sudoOpenDirectory(root, absolute string) (*os.File, sudoOpenState) {
	current, ok := sudoSafePath(root, absolute, true)
	if !ok {
		if sudoPathMissing(root, absolute) {
			return nil, sudoOpenMissing
		}
		return nil, sudoOpenUnsafe
	}
	file, err := os.Open(current)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, sudoOpenMissing
		}
		return nil, sudoOpenUnsafe
	}
	return file, sudoOpenOK
}

func sudoPathMissing(root, absolute string) bool {
	parts, ok := sudoPathParts(absolute)
	if !ok {
		return false
	}
	current := root
	for _, part := range parts {
		current = filepath.Join(current, part)
		if _, err := os.Lstat(current); errors.Is(err, os.ErrNotExist) {
			return true
		} else if err != nil {
			return false
		}
	}
	return false
}

func sudoSafePath(root, absolute string, finalDirectory bool) (string, bool) {
	parts, ok := sudoPathParts(absolute)
	if !ok || (!finalDirectory && len(parts) == 0) {
		return "", false
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
		wantDirectory := i < len(parts)-1 || finalDirectory
		if (wantDirectory && !info.IsDir()) || (!wantDirectory && !info.Mode().IsRegular()) {
			return "", false
		}
	}
	return current, true
}
