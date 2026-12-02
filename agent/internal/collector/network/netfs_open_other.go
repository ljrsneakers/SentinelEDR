//go:build !linux

package network

import (
	"errors"
	"os"
)

func netfsOpenRegular(path string) (*os.File, netfsReadState) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, netfsReadMissing
		}
		return nil, netfsReadFailed
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, netfsReadFailed
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, netfsReadFailed
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, netfsReadFailed
	}
	return f, netfsReadOK
}
