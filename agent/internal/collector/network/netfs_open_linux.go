//go:build linux

package network

import (
	"errors"
	"os"
	"syscall"
)

func netfsOpenRegular(path string) (*os.File, netfsReadState) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, netfsReadMissing
		}
		return nil, netfsReadFailed
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, netfsReadFailed
	}
	return f, netfsReadOK
}
