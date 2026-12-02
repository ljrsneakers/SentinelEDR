//go:build linux

package corecheck

import (
	"os"
	"syscall"
)

func openReadOnly(filename string) (*os.File, error) {
	fd, err := syscall.Open(filename, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filename), nil
}

func trustedManifest(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o022 == 0
}
