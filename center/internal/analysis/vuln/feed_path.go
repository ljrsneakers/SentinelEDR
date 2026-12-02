package vuln

import (
	"path/filepath"
	"strings"
)

func feedPathParts(relative string) ([]string, bool) {
	if relative == "" || filepath.IsAbs(relative) || filepath.VolumeName(relative) != "" ||
		filepath.Clean(relative) != relative || relative == "." {
		return nil, false
	}
	parts := strings.Split(relative, string(filepath.Separator))
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, '\x00') {
			return nil, false
		}
	}
	return parts, true
}
