//go:build linux

package wordpress

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func openWordPressDirectory(root, relative string) (*os.File, wpOpenState) {
	parts, ok := wordpressRelativeParts(relative)
	if !ok {
		return nil, wpOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, classifyWordPressOpenError(err)
	}
	for _, part := range parts {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, classifyWordPressOpenError(openErr)
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), filepath.Join(root, filepath.FromSlash(relative))), wpOpenOK
}

func openWordPressMetadata(root, relative string) (*os.File, wpOpenState) {
	parts, ok := wordpressRelativeParts(relative)
	if !ok || len(parts) == 0 {
		return nil, wpOpenUnsafe
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, classifyWordPressOpenError(err)
	}
	for _, part := range parts[:len(parts)-1] {
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, classifyWordPressOpenError(openErr)
		}
		fd = next
	}
	fileFD, err := syscall.Openat(fd, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(fd)
	if err != nil {
		return nil, classifyWordPressOpenError(err)
	}
	file := os.NewFile(uintptr(fileFD), filepath.Join(root, filepath.FromSlash(relative)))
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, wpOpenUnsafe
	}
	return file, wpOpenOK
}

func classifyWordPressOpenError(err error) wpOpenState {
	if errors.Is(err, syscall.ENOENT) {
		return wpOpenMissing
	}
	return wpOpenUnsafe
}

// wpOpenRegularFile opens a single absolute path for reading without ever
// blocking on it and without following a final-component symlink. It backs the
// shared bounded reader (readFileOnce). The checkers walk attacker-writable web
// directories, so a hostile `mkfifo x.php` planted there must not be opened with a
// blocking O_RDONLY — that waits forever for a writer and hangs the whole
// single-goroutine scan. O_NONBLOCK makes the FIFO open return immediately; the
// fstat regular-file gate then rejects the pipe (and any device/socket/directory)
// so only real files are read. O_NOFOLLOW refuses a final-component symlink swapped
// in to redirect the read at a sensitive file, matching the package's
// symlink-averse posture (discovery and openWordPressMetadata already reject
// symlinks). A non-regular target yields errWPNotRegular, a permanent error the
// reader does not retry.
func wpOpenRegularFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, statErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errWPNotRegular}
	}
	return f, nil
}
