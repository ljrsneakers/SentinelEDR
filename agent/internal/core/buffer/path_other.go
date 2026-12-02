//go:build !linux

package buffer

import (
	"errors"
	"os"
	"path/filepath"
)

var errUnsafeBufferPath = errors.New("buffer path is unsafe")

// prepareBufferPath keeps non-Linux development builds functional. Linux is the
// production authority and uses descriptor-anchored resolution in path_linux.go.
func prepareBufferPath(path string) (string, func(), error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return "", func() {}, errUnsafeBufferPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", func() {}, errUnsafeBufferPath
	}
	return path, func() {}, nil
}
