//go:build unix

package fim

import (
	"os"
	"syscall"
)

// ownerInode extracts the owning uid/gid and inode from the platform stat
// structure on unix systems (Linux/alpine in CI). Falls back to zeroes if the
// underlying Sys() value is not a *syscall.Stat_t.
func ownerInode(info os.FileInfo) (uid, gid uint32, device, inode, nlink uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid, st.Gid, uint64(st.Dev), uint64(st.Ino), uint64(st.Nlink)
	}
	return 0, 0, 0, 0, 0
}
