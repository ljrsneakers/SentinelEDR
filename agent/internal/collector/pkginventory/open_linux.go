//go:build linux

package pkginventory

import (
	"fmt"
	"os"
	"syscall"
)

// openRegularFileForRead opens path for reading without ever blocking on a
// special file. The package-inventory paths (/etc/os-release,
// /var/lib/dpkg/status) are attacker-influenceable on a compromised host, and a
// plain blocking open of a writer-less FIFO planted at one of them would wedge
// the collector goroutine forever: Run calls scan synchronously and a blocking
// file-open syscall cannot be interrupted by context cancellation. os-release is
// legitimately a symlink (to /usr/lib/os-release) on systemd hosts, so we
// deliberately follow symlinks (no O_NOFOLLOW); O_NONBLOCK makes the open of a
// FIFO return immediately instead of waiting for a writer, and the post-open
// fstat rejects any final target (FIFO, device, socket, directory) that is not a
// regular file. O_NONBLOCK has no effect on reads of a regular file.
func openRegularFileForRead(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}
