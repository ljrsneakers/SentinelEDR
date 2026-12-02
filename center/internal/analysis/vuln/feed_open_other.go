//go:build !linux

package vuln

import (
	"errors"
	"os"
	"path/filepath"
)

func openFeedRegular(root, relative string) (*os.File, error) {
	parts, ok := feedPathParts(relative)
	if !ok {
		return nil, errors.New("vuln feed: invalid relative path")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("vuln feed: root is not a trusted directory")
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			return nil, statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || (i < len(parts)-1 && !info.IsDir()) ||
			(i == len(parts)-1 && !info.Mode().IsRegular()) {
			return nil, errors.New("vuln feed: unsafe source path")
		}
	}
	file, err := os.Open(current)
	if err != nil {
		return nil, err
	}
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
