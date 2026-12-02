//go:build linux

package tailer

import (
	"fmt"
	"os"
	"syscall"
)

// openRegularFile opens path for reading without ever blocking on a special
// file. A log path is normally an ordinary file, but if it is replaced by a
// writer-less FIFO — during a rotation race, or on a group/other-writable log
// directory — a plain os.Open (open(2) with O_RDONLY) blocks in the syscall
// until a writer appears. The Go runtime treats regular files and FIFOs as
// non-pollable, so the blocked open holds the tailer goroutine on its OS thread
// and ctx cancellation cannot interrupt it: the collector hangs and its Run
// cannot be shut down (Run calls open() synchronously in a ctx-checked retry
// loop, but the block happens INSIDE open(), before the loop's select ever runs
// again). Both tailer callers (weblog access logs, ssh auth log) only ever tail
// ordinary files, and a FIFO/device/socket has no meaningful size, inode
// rotation, or seek semantics for a tailer, so rejecting a non-regular file
// here is both safe and correct.
//
// O_NONBLOCK makes open(2) on a writer-less FIFO return immediately instead of
// blocking; Fstat then rejects anything that is not a regular file. On a regular
// file O_NONBLOCK is a no-op for reads, so normal tailing is unchanged.
// Symlinks are deliberately still followed (no O_NOFOLLOW): a log path may
// legitimately be a symlink to the real file.
func openRegularFile(path string) (*os.File, error) {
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
