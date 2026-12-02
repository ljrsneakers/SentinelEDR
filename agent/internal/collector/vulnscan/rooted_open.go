package vulnscan

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	vsMaxConfigBytes = 1 << 20
	vsMaxDirEntries  = 4096
)

type vsOpenState uint8

const (
	vsOpenUnsafe vsOpenState = iota
	vsOpenMissing
	vsOpenOK
)

// vsRootRelative converts an absolute candidate beneath root into clean path
// components. Explicit traversal, a non-canonical root and an empty leaf are
// rejected before any filesystem operation occurs.
func vsRootRelative(root, path string) ([]string, bool) {
	if root == "" || path == "" || !filepath.IsAbs(root) || !filepath.IsAbs(path) ||
		filepath.Clean(root) != root || filepath.Clean(path) != path {
		return nil, false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, false
		}
	}
	return parts, true
}

// vsReadRootedFile reads one regular file beneath root without following any
// symbolic-link component. The extra byte makes an oversized input incomplete
// instead of silently parsing a truncated security configuration.
func vsReadRootedFile(root, path string) ([]byte, vsOpenState) {
	f, state := vsOpenRootedObject(root, path, false)
	if state != vsOpenOK {
		return nil, state
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, vsMaxConfigBytes+1))
	if err != nil || len(raw) > vsMaxConfigBytes {
		return nil, vsOpenUnsafe
	}
	return raw, vsOpenOK
}

func vsRootedPermFromHandle(root, path string) (os.FileMode, vsOpenState) {
	f, state := vsOpenRootedObject(root, path, false)
	if state != vsOpenOK {
		return 0, state
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, vsOpenUnsafe
	}
	return info.Mode().Perm(), vsOpenOK
}

func vsReadRootedDirNames(root, path string) ([]string, vsOpenState) {
	f, state := vsOpenRootedObject(root, path, true)
	if state != vsOpenOK {
		return nil, state
	}
	defer func() { _ = f.Close() }()
	var names []string
	for {
		batch, err := f.Readdirnames(64)
		names = append(names, batch...)
		if len(names) > vsMaxDirEntries {
			return nil, vsOpenUnsafe
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, vsOpenUnsafe
		}
	}
	sort.Strings(names)
	return names, vsOpenOK
}
