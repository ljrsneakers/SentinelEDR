//go:build linux

package fim

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// monitoredRoot pins one configured root directory. Files are resolved from
// this descriptor one component at a time, so path replacement cannot redirect
// a read through an intermediate or final symbolic link.
type monitoredRoot struct {
	path string
	file *os.File
}

func openMonitoredRoot(root string) (*monitoredRoot, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, syscall.EINVAL
	}
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(root, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	return &monitoredRoot{path: root, file: os.NewFile(uintptr(fd), root)}, nil
}

func (r *monitoredRoot) open(path string) (*os.File, error) {
	if r == nil || r.file == nil {
		return nil, syscall.EINVAL
	}
	rel, ok := monitoredRelative(r.path, path)
	if !ok {
		return nil, syscall.EINVAL
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	current := int(r.file.Fd())
	owned := false
	for _, part := range parts[:len(parts)-1] {
		next, err := syscall.Openat(current, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if owned {
			_ = syscall.Close(current)
		}
		if err != nil {
			return nil, err
		}
		current = next
		owned = true
	}
	fd, err := syscall.Openat(current, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if owned {
		_ = syscall.Close(current)
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if statErr != nil {
			return nil, statErr
		}
		return nil, syscall.EINVAL
	}
	return file, nil
}

// openDirectory pins path beneath the already-pinned root without following
// any symbolic-link component. The descriptor is used only to register an
// inotify watch by file identity; event paths never authorize content reads.
func (r *monitoredRoot) openDirectory(path string) (*os.File, error) {
	if r == nil || r.file == nil || path == "" {
		return nil, syscall.EINVAL
	}
	if path == r.path {
		fd, err := unix.FcntlInt(r.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), path), nil
	}
	rel, ok := monitoredRelative(r.path, path)
	if !ok {
		return nil, syscall.EINVAL
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	current := int(r.file.Fd())
	owned := false
	for _, part := range parts {
		next, err := syscall.Openat(current, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if owned {
			_ = syscall.Close(current)
		}
		if err != nil {
			return nil, err
		}
		current = next
		owned = true
	}
	return os.NewFile(uintptr(current), path), nil
}

func (r *monitoredRoot) unchanged() bool {
	if r == nil || r.file == nil {
		return false
	}
	current, err := openMonitoredRoot(r.path)
	if err != nil {
		return false
	}
	defer current.close()
	want, err := r.file.Stat()
	if err != nil {
		return false
	}
	got, err := current.file.Stat()
	return err == nil && os.SameFile(want, got)
}

func (r *monitoredRoot) close() {
	if r != nil && r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}
