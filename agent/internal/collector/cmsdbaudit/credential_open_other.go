//go:build !linux

package cmsdbaudit

import (
	"io"
	"os"
)

func readCredentialFile(filename string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, errInvalidCredential
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errInvalidCredential
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errInvalidCredential
	}
	return raw, nil
}
