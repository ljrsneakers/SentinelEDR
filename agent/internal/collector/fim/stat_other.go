//go:build !unix

package fim

import "os"

// ownerInode returns zeroes on platforms without a POSIX stat structure (e.g.
// Windows during local development). The unix build tag provides the real
// implementation; the collector's behaviour is otherwise identical.
func ownerInode(_ os.FileInfo) (uid, gid uint32, device, inode, nlink uint64) {
	return 0, 0, 0, 0, 0
}
