//go:build linux

package process

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type procPIDDir = int

func procOpenRegular(path string) (*os.File, procReadState) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, procReadMissing
		}
		return nil, procReadUnsafe
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, procReadUnsafe
	}
	return f, procReadOK
}

func procOpenPIDDir(root, name string) (procPIDDir, procReadState) {
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, procStateForLinuxError(err)
	}
	pidFD, err := syscall.Openat(rootFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(rootFD)
	if err != nil {
		return -1, procStateForLinuxError(err)
	}
	return pidFD, procReadOK
}

func procReadPIDFile(dir procPIDDir, name string, maxBytes int64) ([]byte, procReadState) {
	fd, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, procStateForLinuxError(err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, procReadUnsafe
	}
	return procReadFromHandle(f, maxBytes)
}

func procReadPIDLink(dir procPIDDir, name string, maxBytes int) (string, procReadState) {
	buf := make([]byte, maxBytes+1)
	n, err := unix.Readlinkat(dir, name, buf)
	if err != nil {
		return "", procStateForLinuxError(err)
	}
	if n > maxBytes {
		return "", procReadUnsafe
	}
	return string(buf[:n]), procReadOK
}

func procStatPIDExecutable(dir procPIDDir) (device, inode uint64, state procReadState) {
	var stat unix.Stat_t
	if err := unix.Fstatat(dir, "exe", &stat, 0); err != nil {
		return 0, 0, procStateForLinuxError(err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Dev == 0 || stat.Ino == 0 {
		return 0, 0, procReadUnsafe
	}
	return uint64(stat.Dev), stat.Ino, procReadOK
}

func procClosePIDDir(dir procPIDDir) { _ = syscall.Close(dir) }

func procStateForLinuxError(err error) procReadState {
	if errors.Is(err, syscall.ENOENT) {
		return procReadMissing
	}
	return procReadUnsafe
}
