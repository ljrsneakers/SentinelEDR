//go:build linux

package transport

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openTrustParent(path string, create bool) (int, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return -1, "", errTrustMaterial
	}
	parent := filepath.Dir(path)
	parts := strings.Split(strings.TrimPrefix(parent, string(filepath.Separator)), string(filepath.Separator))
	current, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, "", errTrustMaterial
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if errors.Is(openErr, unix.ENOENT) && create {
			if mkdirErr := unix.Mkdirat(current, part, 0o750); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				_ = unix.Close(current)
				return -1, "", errTrustMaterial
			}
			next, openErr = unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			_ = unix.Close(current)
			if errors.Is(openErr, unix.ENOENT) {
				return -1, "", errTrustMaterialAbsent
			}
			return -1, "", errTrustMaterial
		}
		_ = unix.Close(current)
		current = next
	}
	return current, filepath.Base(path), nil
}

func readTrustFile(path string, limit int, private bool) ([]byte, error) {
	parent, name, err := openTrustParent(path, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parent) }()
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, errTrustMaterialAbsent
		}
		return nil, errTrustMaterial
	}
	file := os.NewFile(uintptr(fd), "trust-material")
	if file == nil {
		_ = unix.Close(fd)
		return nil, errTrustMaterial
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Uid != uint32(os.Geteuid()) || stat.Size < 0 || stat.Size > int64(limit) ||
		private && stat.Mode&0o077 != 0 || !private && stat.Mode&0o022 != 0 {
		return nil, errTrustMaterial
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errTrustMaterial
	}
	return data, nil
}

func writeTrustFileAtomic(path string, data []byte, perm os.FileMode) error {
	parent, name, err := openTrustParent(path, true)
	if err != nil {
		return errTrustMaterial
	}
	defer func() { _ = unix.Close(parent) }()
	tempName, err := createTrustTemp(parent, name, data, perm)
	if err != nil {
		return errTrustMaterial
	}
	defer func() { _ = unix.Unlinkat(parent, tempName, 0) }()
	if err := unix.Renameat(parent, tempName, parent, name); err != nil {
		return errTrustMaterial
	}
	if err := unix.Fsync(parent); err != nil {
		return errTrustMaterial
	}
	return nil
}

func writeTrustFileIfAbsent(path string, data []byte) (bool, error) {
	if len(data) > maxPrivateKeyBytes {
		return false, errTrustMaterial
	}
	parent, name, err := openTrustParent(path, true)
	if err != nil {
		return false, errTrustMaterial
	}
	defer func() { _ = unix.Close(parent) }()
	tempName, err := createTrustTemp(parent, name, data, 0o600)
	if err != nil {
		return false, errTrustMaterial
	}
	defer func() { _ = unix.Unlinkat(parent, tempName, 0) }()
	if err := unix.Linkat(parent, tempName, parent, name, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return false, nil
		}
		return false, errTrustMaterial
	}
	if err := unix.Unlinkat(parent, tempName, 0); err != nil {
		return false, errTrustMaterial
	}
	if err := unix.Fsync(parent); err != nil {
		return false, errTrustMaterial
	}
	return true, nil
}

func createTrustTemp(parent int, name string, data []byte, perm os.FileMode) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errTrustMaterial
	}
	tempName := "." + name + ".tmp-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(parent, tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, uint32(perm.Perm()))
	if err != nil {
		return "", errTrustMaterial
	}
	file := os.NewFile(uintptr(fd), "trust-material-temp")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(parent, tempName, 0)
		return "", errTrustMaterial
	}
	if err := file.Chmod(perm); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(parent, tempName, 0)
		return "", errTrustMaterial
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(parent, tempName, 0)
		return "", errTrustMaterial
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(parent, tempName, 0)
		return "", errTrustMaterial
	}
	if err := file.Close(); err != nil {
		_ = unix.Unlinkat(parent, tempName, 0)
		return "", errTrustMaterial
	}
	return tempName, nil
}
