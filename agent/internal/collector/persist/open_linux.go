//go:build linux

package persist

import (
	"fmt"
	"os"
	"syscall"
)

// persistOpenRegularFile opens path for reading without ever blocking on a
// special file. Every persistence source this collector reads (/etc/passwd,
// /etc/shadow, /etc/ld.so.preload, /etc/environment, rc.local, /etc/profile,
// profile.d/*.sh, crontabs, systemd units) lives under an attacker-writable
// tree on a compromised host, and a plain blocking open of a writer-less FIFO
// planted at one of them would wedge the collector goroutine forever: Run calls
// scan synchronously and a blocking file-open syscall cannot be interrupted by
// context cancellation. O_NONBLOCK makes the open of a FIFO return immediately
// instead of waiting for a writer, and the post-open fstat rejects any final
// target (FIFO, device, socket, directory) that is not a regular file.
//
// Symlinks are deliberately still followed (no O_NOFOLLOW): these config paths
// are legitimately symlinks on some distros, and the prior code accepted a
// symlink to a regular file (jobs.go's jobIsRegular uses os.Stat, startup.go
// fstat'd the followed handle). The FIFO defense is O_NONBLOCK + fstat-regular,
// not symlink rejection. O_NONBLOCK has no effect on reads of a regular file.
func persistOpenRegularFile(path string) (*os.File, error) {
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
