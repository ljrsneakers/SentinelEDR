//go:build !linux

package sshkeys

import (
	"os"
	"path/filepath"
)

func akOpenRootedRegular(root, path string) (*os.File, bool) {
	return akOpenRootedObject(root, path, false)
}

func akOpenRootedObject(root, path string, directory bool) (*os.File, bool) {
	parts, ok := akRootRelative(root, path)
	if !ok {
		return nil, false
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 ||
			i < len(parts)-1 && !info.IsDir() ||
			i == len(parts)-1 && directory != info.IsDir() ||
			i == len(parts)-1 && !directory && !info.Mode().IsRegular() {
			return nil, false
		}
	}
	f, err := os.Open(current)
	if err != nil {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil || directory != info.IsDir() || !directory && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

// akReadRootedSymlinkTarget returns the target of a symbolic link at path when no
// intermediate component of path is itself a symlink, mirroring the Linux rooted
// walk. This is the non-Linux dev-build counterpart; production and the tests run
// on Linux, where the *at-syscall variant is used. ok is false when the final
// component is not a symlink or when any parent component is a symlink/non-dir.
func akReadRootedSymlinkTarget(root, path string) (string, bool) {
	parts, ok := akRootRelative(root, path)
	if !ok {
		return "", false
	}
	current := root
	for _, part := range parts[:len(parts)-1] {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", false
		}
	}
	leaf := filepath.Join(current, parts[len(parts)-1])
	info, err := os.Lstat(leaf)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	target, err := os.Readlink(leaf)
	if err != nil || target == "" {
		return "", false
	}
	return target, true
}
