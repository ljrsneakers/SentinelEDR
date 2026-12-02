//go:build !linux

package corecheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func openExpectedFile(root, relative string) (*os.File, expectedFileState) {
	current := root
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		current = filepath.Join(current, filepath.FromSlash(part))
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil, expectedMissing
		}
		if err != nil {
			return nil, expectedUnknown
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, expectedNonRegular
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, expectedNonRegular
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return nil, expectedNonRegular
		}
	}
	f, err := openReadOnly(current)
	if err != nil {
		return nil, expectedUnknown
	}
	return f, expectedOpen
}

func walkExactFiles(root, exactRoot string, limit int, visit func(string)) (int, bool) {
	fullRoot := filepath.Join(root, filepath.FromSlash(exactRoot))
	used := 0
	truncated := false
	_ = filepath.WalkDir(fullRoot, func(filename string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if filename == fullRoot {
				return fs.SkipDir
			}
			return nil
		}
		if filename == fullRoot {
			return nil
		}
		if used >= limit {
			truncated = true
			return fs.SkipAll
		}
		used++
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, filename)
		if err == nil {
			visit(filepath.ToSlash(rel))
		}
		return nil
	})
	return used, truncated
}
