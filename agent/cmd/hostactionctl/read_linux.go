//go:build linux

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func readLocalFile(path string, limit int, private bool) ([]byte, error) {
	if limit <= 0 || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return nil, os.ErrInvalid
	}
	parent := filepath.Dir(path)
	parts := strings.Split(strings.TrimPrefix(parent, string(filepath.Separator)), string(filepath.Separator))
	current, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, os.ErrInvalid
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return nil, os.ErrInvalid
		}
		current = next
	}
	defer func() { _ = unix.Close(current) }()
	fd, err := unix.Openat(current, filepath.Base(path), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, os.ErrInvalid
	}
	file := os.NewFile(uintptr(fd), "host-action-local-input")
	if file == nil {
		_ = unix.Close(fd)
		return nil, os.ErrInvalid
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > int64(limit) ||
		private && (stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o077 != 0) {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, os.ErrInvalid
	}
	return data, nil
}
