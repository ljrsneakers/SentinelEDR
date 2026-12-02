package sshkeys

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// akRootRelative converts an absolute candidate beneath root into clean path
// components. It rejects escape, an empty leaf and every explicit dot segment.
func akRootRelative(root, path string) ([]string, bool) {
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

// akReadRootedFile opens one regular file beneath root without following a
// symbolic-link component, then performs the existing bounded read.
func akReadRootedFile(root, path string) ([]byte, bool) {
	f, ok := akOpenRootedRegular(root, path)
	if !ok {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, akMaxRead))
	return data, err == nil
}

// akMaxSymlinkDepth bounds how many symbolic links are followed when resolving the
// FINAL component of a rooted path. RHEL/Fedora compose their auth stacks with a
// single indirection (/etc/pam.d/{system,password}-auth -> the *-ac or authselect
// stack), so a small bound admits every real layout while refusing a link cycle or
// an amplifying chain.
const akMaxSymlinkDepth = 8

// akResolveRootedFinalLink resolves path to the real, non-symlink path it
// ultimately names, following at most akMaxSymlinkDepth symbolic links on the
// FINAL component only. Every intermediate directory is still walked with
// O_NOFOLLOW inside akReadRootedSymlinkTarget (a symlinked directory component is
// never followed — the escape guard is unchanged from the regular open path), and
// each resolved target is re-rooted and re-validated inside root before the next
// step, so following a final-component link can never read outside root and never
// loops. When the final component is not a symlink, path is returned unchanged, so
// the common case (a real regular file) costs one extra Readlinkat that fails with
// EINVAL and changes nothing.
//
// Absolute link targets are interpreted relative to root (chroot semantics): the
// scanned tree may be a mounted image rooted elsewhere, so an absolute target such
// as "/etc/authselect/password-auth" names <root>/etc/authselect/..., never the
// scanner host's real /etc. A relative target resolves against the directory that
// holds the link, exactly as the kernel would.
func akResolveRootedFinalLink(root, path string) (string, bool) {
	current := path
	for i := 0; i < akMaxSymlinkDepth; i++ {
		target, isLink := akReadRootedSymlinkTarget(root, current)
		if !isLink {
			return current, true // final component is not a symlink: this is the real path
		}
		if filepath.IsAbs(target) {
			current = filepath.Join(root, target) // re-root an absolute target
		} else {
			current = filepath.Join(filepath.Dir(current), target) // resolve against the link's dir
		}
		current = filepath.Clean(current)
		if _, ok := akRootRelative(root, current); !ok {
			return "", false // target escapes root
		}
	}
	return "", false // symlink chain exceeded the depth bound (cycle or abuse)
}

// akRootedPerm returns the permission bits of a safely resolved regular file or
// directory beneath root. The final object identity is checked on its handle.
func akRootedPerm(root, path string, directory bool) (os.FileMode, bool) {
	f, ok := akOpenRootedObject(root, path, directory)
	if !ok {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, false
	}
	return info.Mode().Perm(), true
}

// akReadRootedDirNames lists a small configuration directory through the same
// rooted descriptor boundary. The cap prevents a hostile pam.d from allocating
// unbounded memory.
func akReadRootedDirNames(root, path string) ([]string, bool) {
	const maxEntries = 4096
	f, ok := akOpenRootedObject(root, path, true)
	if !ok {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	var names []string
	for {
		batch, err := f.Readdirnames(64)
		names = append(names, batch...)
		if len(names) > maxEntries {
			return nil, false
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
	}
	sort.Strings(names)
	return names, true
}
