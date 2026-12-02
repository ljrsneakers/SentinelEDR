//go:build !linux

package honeypot

import "os"

// statTimes returns the modification time for both atime and ctime and a zero
// inode on platforms without the Linux stat layout (Windows during local
// development; other unixes name the fields differently). The linux build tag
// provides the real implementation used on the deployment target and in CI.
func statTimes(info os.FileInfo) (atime, ctime int64, inode uint64) {
	m := info.ModTime().Unix()
	return m, m, 0
}
