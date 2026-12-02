//go:build linux

package cmsdbaudit

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func readCredentialFile(filename string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
		return nil, errInvalidCredential
	}
	parts := strings.Split(strings.TrimPrefix(filename, string(filepath.Separator)), string(filepath.Separator))
	if len(parts) == 0 {
		return nil, errInvalidCredential
	}
	current, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errInvalidCredential
	}
	defer func() { _ = syscall.Close(current) }()
	for _, part := range parts[:len(parts)-1] {
		if part == "" || part == "." || part == ".." {
			return nil, errInvalidCredential
		}
		next, openErr := syscall.Openat(current, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if openErr != nil || !trustedDirectoryFD(next) {
			if next >= 0 {
				_ = syscall.Close(next)
			}
			return nil, errInvalidCredential
		}
		_ = syscall.Close(current)
		current = next
	}
	name := parts[len(parts)-1]
	if name == "" || name == "." || name == ".." {
		return nil, errInvalidCredential
	}
	fd, err := syscall.Openat(current, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errInvalidCredential
	}
	file := os.NewFile(uintptr(fd), "cms-db-credential")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errInvalidCredential
	}
	defer func() { _ = file.Close() }()
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		stat.Uid != 0 || stat.Mode&0o777 != 0o600 {
		return nil, errInvalidCredential
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errInvalidCredential
	}
	return raw, nil
}

func trustedDirectoryFD(fd int) bool {
	if fd < 0 {
		return false
	}
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR || stat.Uid != 0 {
		return false
	}
	// Root-owned sticky directories such as /tmp are safe traversal parents:
	// another uid cannot replace this audit's root-owned child entry. A writable
	// non-sticky parent would permit path substitution and is rejected.
	return stat.Mode&0o022 == 0 || stat.Mode&syscall.S_ISVTX != 0
}
