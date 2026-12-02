//go:build linux

package vulnscan

import (
	"errors"
	"os"
	"syscall"
)

func vsOpenRootedObject(root, path string, directory bool) (*os.File, vsOpenState) {
	parts, ok := vsRootRelative(root, path)
	if !ok {
		return nil, vsOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, vsStateForError(err)
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, vsStateForError(openErr)
		}
		fd = next
	}
	flags := syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	objectFD, err := syscall.Openat(fd, parts[len(parts)-1], flags, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, vsStateForError(err)
	}
	f := os.NewFile(uintptr(objectFD), path)
	info, err := f.Stat()
	if err != nil || directory != info.IsDir() || !directory && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, vsOpenUnsafe
	}
	return f, vsOpenOK
}

func vsRootedPerm(root, path string) (os.FileMode, vsOpenState) {
	return vsRootedPermFromHandle(root, path)
}

func vsStateForError(err error) vsOpenState {
	if errors.Is(err, syscall.ENOENT) {
		return vsOpenMissing
	}
	return vsOpenUnsafe
}
