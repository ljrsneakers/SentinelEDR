//go:build linux

package upgrade

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openUpdateFile opens one file of the update transaction through a single
// rooted, no-follow, non-blocking descriptor. Only a missing final entry is
// reported as os.ErrNotExist; every other failure, including a symlink in any
// component, is ErrUpgradeFailed. Callers prove regularity and size with fstat
// on the returned handle and then read that same handle, so no path is
// resolved twice and a FIFO cannot stall the pre-start helper.
func openUpdateFile(path string) (*os.File, error) {
	fd, err := openRooted(path)
	if errors.Is(err, unix.ENOENT) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrUpgradeFailed
	}
	file := os.NewFile(uintptr(fd), "update-file")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrUpgradeFailed
	}
	return file, nil
}
