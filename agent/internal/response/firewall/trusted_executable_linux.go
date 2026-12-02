//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// validateTrustedExecutable resolves the candidate once, validates every
// resolved path component, and returns the frozen absolute target used by
// os/exec. Trusted parents make later replacement require root; returning the
// resolved target prevents a post-validation swap of the original symlink.
func validateTrustedExecutable(candidate string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	resolved = filepath.Clean(resolved)
	if !filepath.IsAbs(resolved) {
		return "", false
	}

	root := string(os.PathSeparator)
	rootInfo, err := os.Stat(root)
	if err != nil {
		return "", false
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || rootStat == nil || !trustedLinuxMetadata(rootInfo.Mode(), rootStat.Uid, true) {
		return "", false
	}
	relative := strings.TrimPrefix(resolved, root)
	parts := strings.Split(relative, string(os.PathSeparator))
	current := root
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		current = filepath.Join(current, part)
		info, err := os.Stat(current)
		if err != nil {
			return "", false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat == nil || !trustedLinuxMetadata(info.Mode(), stat.Uid, i < len(parts)-1) {
			return "", false
		}
	}
	return resolved, true
}

func trustedLinuxMetadata(mode os.FileMode, uid uint32, wantDirectory bool) bool {
	if uid != 0 || mode.Perm()&0o022 != 0 {
		return false
	}
	if wantDirectory {
		return mode.IsDir()
	}
	return mode.IsRegular() && mode.Perm()&0o111 != 0
}
