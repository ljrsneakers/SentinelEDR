//go:build linux

package eyoucms

import (
	"os"
	"syscall"
)

// eyOpenRegularFile opens a single absolute path for reading without ever blocking
// on it and without following a final-component symlink. It backs the shared
// bounded reader (readFileOnce). The checkers walk attacker-writable EyouCMS
// directories (uploads/, data/runtime, weapp/, template/), so a hostile
// `mkfifo x.php` planted there must not be opened with a blocking O_RDONLY — that
// waits forever for a writer and hangs the whole single-goroutine scan. O_NONBLOCK
// makes the FIFO open return immediately; the fstat regular-file gate then rejects
// the pipe (and any device/socket/directory) so only real files are read.
// O_NOFOLLOW refuses a final-component symlink swapped in to redirect the read at a
// sensitive file, matching the package's symlink-averse posture (weapp/config
// opens already reject symlinks). A non-regular target yields errEyNotRegular, a
// permanent error the reader does not retry.
func eyOpenRegularFile(path string) (*os.File, error) {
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
		return nil, &os.PathError{Op: "open", Path: path, Err: errEyNotRegular}
	}
	return f, nil
}
