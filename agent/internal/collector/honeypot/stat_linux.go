//go:build linux

package honeypot

import (
	"os"
	"syscall"
)

// statTimes extracts the access time, change time (both unix seconds) and inode
// from the Linux stat structure. atime drives the read tripwire; ctime is the
// unforgeable write signal (an in-place edit updates ctime even if the attacker
// resets mtime with utimes). Falls back to the modification time if the
// underlying Sys() value is not a *syscall.Stat_t.
func statTimes(info os.FileInfo) (atime, ctime int64, inode uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int64(st.Atim.Sec), int64(st.Ctim.Sec), uint64(st.Ino)
	}
	m := info.ModTime().Unix()
	return m, m, 0
}
