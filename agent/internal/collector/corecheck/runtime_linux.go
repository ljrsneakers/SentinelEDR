//go:build linux

package corecheck

import (
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
)

const linuxOPath = 0x200000

func openExpectedFile(root, relative string) (*os.File, expectedFileState) {
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, expectedUnknown
	}
	currentFD := rootFD
	parts := strings.Split(relative, "/")
	for _, part := range parts[:len(parts)-1] {
		nextFD, openErr := syscall.Openat(currentFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if currentFD != rootFD {
			_ = syscall.Close(currentFD)
		}
		if openErr != nil {
			_ = syscall.Close(rootFD)
			return nil, classifyExpectedOpenError(openErr)
		}
		currentFD = nextFD
	}
	fd, err := syscall.Openat(currentFD, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if currentFD != rootFD {
		_ = syscall.Close(currentFD)
	}
	_ = syscall.Close(rootFD)
	if err != nil {
		return nil, classifyExpectedOpenError(err)
	}
	return os.NewFile(uintptr(fd), relative), expectedOpen
}

func classifyExpectedOpenError(err error) expectedFileState {
	switch {
	case errors.Is(err, syscall.ENOENT):
		return expectedMissing
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		// A symlink where a component must be a real dir/file (O_NOFOLLOW), or a
		// non-directory used as an intermediate path component: the expected
		// regular file has been replaced by something non-regular.
		return expectedNonRegular
	case errors.Is(err, syscall.ENXIO):
		// open() returns ENXIO when the final component is a UNIX-domain socket
		// (the kernel's sock_no_open) or a device node with no backing device —
		// an expected regular core file swapped for a non-regular inode. Without
		// this case the socket-for-file swap fell through to expectedUnknown and
		// was silently skipped, unlike the FIFO swap (which opens O_NONBLOCK and is
		// caught by inspectExpectedFile's IsRegular check) and unlike the non-Linux
		// Lstat reference path (which returns expectedNonRegular for a socket).
		// Treat it as the tamper it is. A FIFO cannot reach here: an O_RDONLY
		// O_NONBLOCK open of a FIFO succeeds immediately even with no writer.
		return expectedNonRegular
	default:
		return expectedUnknown
	}
}

func walkExactFiles(root, exactRoot string, limit int, visit func(string)) (int, bool) {
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, false
	}
	exactFD, err := syscall.Openat(rootFD, exactRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	_ = syscall.Close(rootFD)
	if err != nil {
		return 0, false
	}
	return walkDirectoryFD(exactFD, exactRoot, limit, visit)
}

func walkDirectoryFD(fd int, prefix string, limit int, visit func(string)) (int, bool) {
	dir := os.NewFile(uintptr(fd), prefix)
	if dir == nil {
		_ = syscall.Close(fd)
		return 0, false
	}
	defer func() { _ = dir.Close() }()
	names, readTruncated, err := readDirNamesBounded(dir, limit)
	if err != nil {
		return 0, false
	}
	sort.Strings(names)
	used := 0
	pathTruncated := false
	for _, name := range names {
		if used >= limit {
			return used, true
		}
		used++
		relative := prefix + "/" + name
		if len(relative) > maxWalkPathBytes {
			// A release-owned core path is never this long — real ones are well
			// under 200 bytes. Refusing to stat, visit or descend past the cap
			// bounds two harms an attacker with write access to a core directory
			// could otherwise inflict with a pathologically deep chain. First,
			// this fd-relative walk (deliberately not PATH_MAX-limited, unlike a
			// full-path WalkDir) would build `relative` component by component to
			// arbitrary length, an O(depth^2) allocation storm that self-DoSes the
			// integrity checker — the depth analogue of the width flood
			// readDirNamesBounded already guards. Second, the path would flow into
			// a finding whose Entities["file"] the center caps at 8192 bytes; an
			// over-cap value fail-closes the tenant's whole findings page, blinding
			// the console to the very unexpected file being reported. Mark the scan
			// truncated so the coverage gap surfaces instead of vanishing silently.
			pathTruncated = true
			continue
		}
		inspectFD, inspectErr := syscall.Openat(fd, name, linuxOPath|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if inspectErr != nil {
			continue
		}
		var stat syscall.Stat_t
		statErr := syscall.Fstat(inspectFD, &stat)
		_ = syscall.Close(inspectFD)
		if statErr != nil {
			continue
		}
		if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			visit(relative)
			continue
		}
		childFD, openErr := syscall.Openat(fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENOTDIR) {
				visit(relative)
			}
			continue
		}
		childUsed, truncated := walkDirectoryFD(childFD, relative, limit-used, visit)
		used += childUsed
		if truncated {
			return used, true
		}
	}
	// readTruncated is true when the directory held more entries than the visit
	// budget: the mid-loop check above only reports truncation when a further
	// iteration remains, so a directory whose entry count exactly meets the
	// budget must surface the overflow here. pathTruncated folds in any entry
	// skipped for exceeding maxWalkPathBytes, so the caller's Result.Truncated
	// also reflects a coverage gap from a pathologically deep chain.
	return used, readTruncated || pathTruncated
}

// walkReadBatch bounds how many entry names a single Readdirnames syscall pulls,
// so one call can never materialize a hostile directory as one giant slice.
const walkReadBatch = 4096

// maxWalkPathBytes caps the byte length of a relative path this fd-relative walk
// will stat, emit, or descend into. Legitimate core paths are well under 200
// bytes; the cap only trips on an attacker-planted pathologically deep chain. It
// is the depth-and-length analogue of walkReadBatch's width guard, and mirrors
// the honeypot discovery walk's hpMaxPathBytes — corecheck's fd-relative walk is
// the only other traversal that builds a path string without a full-path syscall,
// so it is the only other one that can exceed PATH_MAX and needs an explicit cap.
const maxWalkPathBytes = 4096

// readDirNamesBounded reads at most `limit` directory entry names in bounded
// batches and reports whether more entries remained beyond the cap. It replaces
// Readdirnames(-1), which slurps the ENTIRE directory (subsequently sorted in
// full) before the visit budget is ever consulted. A compromised web root that
// floods a monitored directory with millions of entries could otherwise drive a
// multi-gigabyte allocation and OOM-kill the agent — a persistent self-DoS that
// silently blinds the integrity checker. The walk visits at most `limit` entries
// per subtree regardless, so reading past `limit` from one directory is wasted.
func readDirNamesBounded(dir *os.File, limit int) (names []string, more bool, err error) {
	if limit < 0 {
		limit = 0
	}
	for len(names) <= limit {
		chunk, readErr := dir.Readdirnames(walkReadBatch)
		names = append(names, chunk...)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return names, false, nil
			}
			return nil, false, readErr
		}
		if len(chunk) == 0 {
			// Defensive: a non-EOF zero-length read would otherwise spin forever.
			return names, false, nil
		}
	}
	// We read strictly more than the budget; keep the budgeted prefix and flag
	// the overflow so the caller propagates Truncated.
	return names[:limit], true, nil
}
