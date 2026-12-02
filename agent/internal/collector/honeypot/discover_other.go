//go:build !linux

package honeypot

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func hpDiscoverRoot(ctx context.Context, root string, maxFiles, maxEntries int) (map[string]Decoy, int, hpDiscoverState) {
	out := make(map[string]Decoy)
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return out, 0, hpDiscoverFailed
	}
	visited := 0
	baseDepth := strings.Count(root, string(filepath.Separator))
	state := hpDiscoverOK
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if hpDiscoverCanceled(ctx) {
			state = hpDiscoverFailed
			return fs.SkipAll
		}
		if walkErr != nil {
			// A below-root entry that vanished mid-walk (ENOENT race) drops just
			// that entry; the root itself failing, or any other error, fails the
			// walk so an unreadable-but-present decoy is never read as absent.
			if path != root && errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			state = hpDiscoverFailed
			return fs.SkipAll
		}
		visited++
		if visited > maxEntries {
			state = hpDiscoverBudget
			return fs.SkipAll
		}
		if d.IsDir() {
			if strings.Count(path, string(filepath.Separator))-baseDepth > hpMaxWalkDepth {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if len(out) >= maxFiles {
			state = hpDiscoverBudget
			return fs.SkipAll
		}
		fileInfo, statErr := d.Info()
		if statErr != nil {
			// The entry disappeared between readdir and stat: benign race, drop
			// just this entry (mirrors the Linux O_PATH open path).
			if errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
			state = hpDiscoverFailed
			return fs.SkipAll
		}
		if !fileInfo.Mode().IsRegular() {
			state = hpDiscoverFailed
			return fs.SkipAll
		}
		decoy, ok := hpStat(path, fileInfo)
		if !ok {
			state = hpDiscoverFailed
			return fs.SkipAll
		}
		decoy.Kind = hpInferKind(path)
		out[path] = decoy
		return nil
	})
	if err != nil && state == hpDiscoverOK {
		state = hpDiscoverFailed
	}
	if state != hpDiscoverOK {
		return make(map[string]Decoy), visited, state
	}
	opened, err := os.Stat(root)
	if err != nil || !os.SameFile(info, opened) {
		return make(map[string]Decoy), visited, hpDiscoverFailed
	}
	return out, visited, hpDiscoverOK
}
