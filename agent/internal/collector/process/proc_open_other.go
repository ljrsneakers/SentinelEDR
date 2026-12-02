//go:build !linux

package process

import (
	"errors"
	"os"
	"path/filepath"
)

type procPIDDir = string

func procOpenRegular(path string) (*os.File, procReadState) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, procReadMissing
		}
		return nil, procReadUnsafe
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, procReadUnsafe
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, procReadUnsafe
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, procReadUnsafe
	}
	return f, procReadOK
}

func procOpenPIDDir(root, name string) (procPIDDir, procReadState) {
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", procReadMissing
		}
		return "", procReadUnsafe
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", procReadUnsafe
	}
	return path, procReadOK
}

func procReadPIDFile(dir procPIDDir, name string, maxBytes int64) ([]byte, procReadState) {
	return procReadBounded(filepath.Join(dir, name), maxBytes)
}

func procReadPIDLink(dir procPIDDir, name string, maxBytes int) (string, procReadState) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", procReadMissing
		}
		return "", procReadUnsafe
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", procReadUnsafe
	}
	target, err := os.Readlink(path)
	if err != nil || len(target) > maxBytes {
		return "", procReadUnsafe
	}
	return target, procReadOK
}

func procStatPIDExecutable(procPIDDir) (device, inode uint64, state procReadState) {
	return 0, 0, procReadUnsafe
}

func procClosePIDDir(procPIDDir) {}
