//go:build linux

package eyoucms

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func openWeappDirectory(root, relative string) (*os.File, weappOpenState) {
	parts, ok := weappRelativeParts(relative)
	if !ok {
		return nil, weappOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, classifyWeappOpenError(err)
	}
	for _, part := range parts {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, classifyWeappOpenError(openErr)
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), filepath.Join(root, filepath.FromSlash(relative))), weappOpenOK
}

func openWeappConfig(root, relative string) (*os.File, weappOpenState) {
	parts, ok := weappRelativeParts(relative)
	if !ok || len(parts) == 0 {
		return nil, weappOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, classifyWeappOpenError(err)
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, classifyWeappOpenError(openErr)
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, classifyWeappOpenError(err)
	}
	file := os.NewFile(uintptr(fileFD), filepath.Join(root, filepath.FromSlash(relative)))
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, weappOpenUnsafe
	}
	return file, weappOpenOK
}

func classifyWeappOpenError(err error) weappOpenState {
	if errors.Is(err, syscall.ENOENT) {
		return weappOpenMissing
	}
	return weappOpenUnsafe
}
