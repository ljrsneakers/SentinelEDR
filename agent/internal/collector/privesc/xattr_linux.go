//go:build linux

package privesc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// readCaps resolves path from a configured root descriptor one component at a
// time, rejects symbolic links, and reads security.capability from the final FD.
// ok=false means the pass is incomplete; a missing/unsupported xattr is a
// complete negative result and returns (nil, true).
func readCaps(root, path string) ([]byte, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, false
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, false
	}
	file := os.NewFile(uintptr(fileFD), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}

	name, err := syscall.BytePtrFromString("security.capability")
	if err != nil {
		return nil, false
	}
	buf := make([]byte, 64)
	r0, _, errno := syscall.Syscall6(
		syscall.SYS_FGETXATTR,
		file.Fd(),
		uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), 0, 0,
	)
	if errno != 0 {
		if errors.Is(errno, syscall.ENODATA) || errors.Is(errno, syscall.ENOTSUP) {
			return nil, true
		}
		return nil, false
	}
	if r0 == 0 || r0 > uintptr(len(buf)) {
		return nil, r0 == 0
	}
	return buf[:int(r0)], true
}
