//go:build linux

package siteguard

import (
	"fmt"
	"os"
	"syscall"
)

// sgOpenRegularFile opens path for reading without ever blocking on a special
// file. A scanned vhost directory (the root-owned BaoTa panel vhost dirs, or a
// reconfigured location) could hold a writer-less FIFO named "*.conf": it passes
// disCollectVhosts's IsDir()/suffix filter, and a plain blocking open of it
// would wedge the collector, because Run calls scan synchronously and a blocking
// file-open syscall cannot be interrupted by context cancellation. O_NONBLOCK
// makes the open of a FIFO return immediately instead of waiting for a writer,
// and the post-open fstat rejects any final target (FIFO, device, socket,
// directory) that is not a regular file.
//
// Symlinks are still followed (no O_NOFOLLOW): a vhost .conf may legitimately be
// a symlink, and the FIFO defense is O_NONBLOCK + fstat-regular, not symlink
// rejection. O_NONBLOCK has no effect on reads of a regular file.
func sgOpenRegularFile(path string) (*os.File, error) {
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
