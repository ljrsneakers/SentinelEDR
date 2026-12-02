//go:build !linux

package transport

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

func readTrustFile(path string, limit int, _ bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return nil, errTrustMaterial
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, errTrustMaterialAbsent
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > int64(limit) {
		return nil, errTrustMaterial
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errTrustMaterial
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errTrustMaterial
	}
	return data, nil
}

func writeTrustFileAtomic(path string, data []byte, perm os.FileMode) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return errTrustMaterial
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return errTrustMaterial
	}
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return errTrustMaterial
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(perm); err != nil {
		_ = file.Close()
		return errTrustMaterial
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return errTrustMaterial
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errTrustMaterial
	}
	if err := file.Close(); err != nil {
		return errTrustMaterial
	}
	if err := os.Rename(temp, path); err != nil {
		return errTrustMaterial
	}
	return nil
}

func writeTrustFileIfAbsent(path string, data []byte) (bool, error) {
	if len(data) > maxPrivateKeyBytes || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return false, errTrustMaterial
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, errTrustMaterial
	}
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, errTrustMaterial
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return false, errTrustMaterial
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return false, errTrustMaterial
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return false, errTrustMaterial
	}
	if err := file.Close(); err != nil {
		return false, errTrustMaterial
	}
	if err := os.Link(temp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, errTrustMaterial
	}
	return true, nil
}
