//go:build linux

package honeypot

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const hpLinuxOPath = 0x200000

// hpOpenatFunc indirects the openat(2) used for the two per-entry decoy opens
// inside hpDiscoverDirectory so a test can reproduce the getdents->openat race
// (an entry Readdirnames returned but which was removed before the per-entry
// open). Production always uses the real syscall.Openat; the path-traversal
// opens in hpOpenDirectory deliberately do NOT route through this seam.
var hpOpenatFunc = syscall.Openat

func hpDiscoverRoot(ctx context.Context, root string, maxFiles, maxEntries int) (map[string]Decoy, int, hpDiscoverState) {
	out := make(map[string]Decoy)
	if maxFiles < 0 || maxEntries <= 0 {
		return out, 0, hpDiscoverBudget
	}
	dir, err := hpOpenDirectory(root)
	if err != nil {
		return out, 0, hpDiscoverFailed
	}
	defer func() { _ = dir.Close() }()
	visited := 1
	if visited > maxEntries {
		return out, visited, hpDiscoverBudget
	}
	state := hpDiscoverDirectory(ctx, dir, root, 0, maxFiles, maxEntries, &visited, out)
	if state != hpDiscoverOK {
		return make(map[string]Decoy), visited, state
	}
	current, err := hpOpenDirectory(root)
	if err != nil {
		return make(map[string]Decoy), visited, hpDiscoverFailed
	}
	defer func() { _ = current.Close() }()
	want, err := dir.Stat()
	if err != nil {
		return make(map[string]Decoy), visited, hpDiscoverFailed
	}
	got, err := current.Stat()
	if err != nil || !os.SameFile(want, got) {
		return make(map[string]Decoy), visited, hpDiscoverFailed
	}
	return out, visited, hpDiscoverOK
}

func hpOpenDirectory(path string) (*os.File, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, os.ErrInvalid
	}
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next, openErr := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

func hpDiscoverDirectory(ctx context.Context, dir *os.File, path string, depth, maxFiles, maxEntries int, visited *int, out map[string]Decoy) hpDiscoverState {
	const nameBatch = 64
	for {
		names, err := dir.Readdirnames(nameBatch)
		if err != nil && !errors.Is(err, io.EOF) {
			return hpDiscoverFailed
		}
		for _, name := range names {
			if hpDiscoverCanceled(ctx) {
				return hpDiscoverFailed
			}
			*visited++
			if *visited > maxEntries {
				return hpDiscoverBudget
			}
			fd, openErr := hpOpenatFunc(int(dir.Fd()), name, hpLinuxOPath|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
			if openErr != nil {
				// An entry named by a prior Readdirnames batch can vanish before
				// this open (an editor rename-over, a temp file, logrotate). A
				// decoy that no longer exists cannot hide a tripwire, and a real
				// deletion of a baselined decoy still surfaces on the next clean
				// cycle, so drop just this entry instead of discarding the whole
				// root. Any other error (EACCES/EIO) still fails the root: an
				// unreadable but PRESENT decoy must not be read as absent, which
				// would fire a false hp_decoy_deleted for every entry under it.
				if errors.Is(openErr, os.ErrNotExist) {
					continue
				}
				return hpDiscoverFailed
			}
			entry := os.NewFile(uintptr(fd), name)
			info, statErr := entry.Stat()
			_ = entry.Close()
			if statErr != nil {
				return hpDiscoverFailed
			}
			childPath := filepath.Join(path, name)
			if len(childPath) > hpMaxPathBytes {
				return hpDiscoverFailed
			}
			if info.IsDir() {
				if depth >= hpMaxWalkDepth {
					continue
				}
				childFD, childErr := hpOpenatFunc(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
				if childErr != nil {
					// Same benign race as the entry open above: the subdirectory
					// vanished between the O_PATH stat and this reopen. Drop the
					// subtree, keep the rest of the root; any non-ENOENT error
					// still fails the root.
					if errors.Is(childErr, os.ErrNotExist) {
						continue
					}
					return hpDiscoverFailed
				}
				child := os.NewFile(uintptr(childFD), childPath)
				state := hpDiscoverDirectory(ctx, child, childPath, depth+1, maxFiles, maxEntries, visited, out)
				_ = child.Close()
				if state != hpDiscoverOK {
					return state
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			if len(out) >= maxFiles {
				return hpDiscoverBudget
			}
			decoy, ok := hpStat(childPath, info)
			if !ok {
				return hpDiscoverFailed
			}
			decoy.Kind = hpInferKind(childPath)
			out[childPath] = decoy
		}
		if errors.Is(err, io.EOF) {
			return hpDiscoverOK
		}
	}
}
