//go:build linux

package privesc

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const disLinuxOPath = 0x200000

// disRootedMode resolves a regular file from root one component at a time and
// returns mode bits from the final descriptor, never from a re-resolved path.
func disRootedMode(root, path string) (fs.FileMode, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return 0, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, false
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return 0, false
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], disLinuxOPath|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return 0, false
	}
	file := os.NewFile(uintptr(fileFD), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 0, false
	}
	return info.Mode(), true
}
