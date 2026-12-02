//go:build linux

package correlate

import (
	"fmt"
	"os"
	"syscall"
)

// correlateOpenRegularFile opens path read-only without ever blocking on a
// special file. The correlator resolves usernames from /etc/passwd, which on a
// compromised host sits in an attacker-writable tree. A plain blocking open of a
// writer-less FIFO planted there would wedge the correlator forever: Observe
// runs inline on the pipeline's single consumer goroutine (see correlate.go),
// and a blocking file-open syscall cannot be interrupted by context
// cancellation — so the hang stalls every downstream event, not just
// correlation, and the consumer's bounded event channel then silently drops all
// further events. O_NONBLOCK makes the open of a FIFO return immediately instead
// of waiting for a writer, and the post-open fstat rejects any final target
// (FIFO, device, socket, directory) that is not a regular file.
//
// Symlinks are deliberately still followed (no O_NOFOLLOW): /etc/passwd is a
// legitimate symlink on some layouts and the prior os.ReadFile followed them
// too. The FIFO defence is O_NONBLOCK + fstat-regular, not symlink rejection.
// O_NONBLOCK has no effect on reads of a regular file. This mirrors
// collector/persist.persistOpenRegularFile (deliberately copied, not imported,
// to keep detection independent of a collector's internals — kept in sync by
// contract, exactly as the reserved-IP guard is hand-synced across modules).
func correlateOpenRegularFile(path string) (*os.File, error) {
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
