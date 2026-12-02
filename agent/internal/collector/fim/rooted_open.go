package fim

import (
	"path/filepath"
	"strings"
)

// monitoredRelative returns path relative to root only when both values are
// canonical absolute paths and path remains strictly inside root. The caller
// opens each returned component without following links on Linux.
func monitoredRelative(root, path string) (string, bool) {
	if root == "" || path == "" || !filepath.IsAbs(root) || !filepath.IsAbs(path) ||
		filepath.Clean(root) != root || filepath.Clean(path) != path {
		return "", false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}
