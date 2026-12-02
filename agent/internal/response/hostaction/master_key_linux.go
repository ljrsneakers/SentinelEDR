//go:build linux

package hostaction

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// LoadPrivateMasterKey reads one exact 32-byte, owner-only regular file through
// a no-symlink directory chain. Every directory must be owned by the Agent's
// effective uid and must not be group/other writable. No path or OS error is
// returned to callers.
func LoadPrivateMasterKey(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return nil, ErrExecutorUnavailable
	}
	current, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil || !trustedKeyDirectory(current) {
		if current >= 0 {
			_ = unix.Close(current)
		}
		return nil, ErrExecutorUnavailable
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Dir(path), string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil || !trustedKeyDirectory(next) {
			if next >= 0 {
				_ = unix.Close(next)
			}
			return nil, ErrExecutorUnavailable
		}
		current = next
	}
	defer func() { _ = unix.Close(current) }()

	fd, err := unix.Openat(current, filepath.Base(path), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "host-response-master-key")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrExecutorUnavailable
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size != 32 ||
		stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
		return nil, ErrExecutorUnavailable
	}
	key, err := io.ReadAll(io.LimitReader(file, 33))
	if err != nil || len(key) != 32 {
		for i := range key {
			key[i] = 0
		}
		return nil, ErrExecutorUnavailable
	}
	return key, nil
}

func trustedKeyDirectory(fd int) bool {
	if fd < 0 {
		return false
	}
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR &&
		stat.Uid == uint32(os.Geteuid()) && stat.Mode&0o022 == 0
}
