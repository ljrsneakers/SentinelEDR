//go:build linux

package siteguard

import (
	"io/fs"
	"syscall"
)

// sgStatOwner returns the owning uid/gid of the file behind info by reading the
// underlying stat(2) result. ok is false when the Sys() payload is not a
// *syscall.Stat_t (should not happen on Linux), so callers treat ownership as
// unknown rather than mis-attributing to uid 0.
func sgStatOwner(info fs.FileInfo) (uid, gid uint32, ok bool) {
	st, okST := info.Sys().(*syscall.Stat_t)
	if !okST || st == nil {
		return 0, 0, false
	}
	return st.Uid, st.Gid, true
}
