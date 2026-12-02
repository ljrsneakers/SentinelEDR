//go:build !linux

package siteguard

import "io/fs"

// sgStatOwner cannot resolve POSIX ownership off Linux, so it reports ok=false.
// Ownership-based isolation checks (root-owned doc root, no per-site user
// separation) then silently no-op, and the portable checks (shared/nested doc
// root, world-writable, cross-site symlink) still run. This keeps the collector
// buildable and its non-ownership logic testable on a non-Linux dev host.
func sgStatOwner(info fs.FileInfo) (uid, gid uint32, ok bool) {
	return 0, 0, false
}
