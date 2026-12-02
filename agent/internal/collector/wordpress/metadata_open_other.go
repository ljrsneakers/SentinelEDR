//go:build !linux

package wordpress

import (
	"errors"
	"os"
	"path/filepath"
)

func openWordPressDirectory(root, relative string) (*os.File, wpOpenState) {
	parts, ok := wordpressRelativeParts(relative)
	if !ok {
		return nil, wpOpenUnsafe
	}
	current := root
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil, wpOpenMissing
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, wpOpenUnsafe
		}
	}
	f, err := os.Open(current)
	if errors.Is(err, os.ErrNotExist) {
		return nil, wpOpenMissing
	}
	if err != nil {
		return nil, wpOpenUnsafe
	}
	return f, wpOpenOK
}

func openWordPressMetadata(root, relative string) (*os.File, wpOpenState) {
	parts, ok := wordpressRelativeParts(relative)
	if !ok || len(parts) == 0 {
		return nil, wpOpenUnsafe
	}
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil, wpOpenMissing
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || (i < len(parts)-1 && !info.IsDir()) ||
			(i == len(parts)-1 && !info.Mode().IsRegular()) {
			return nil, wpOpenUnsafe
		}
	}
	f, err := os.Open(current)
	if errors.Is(err, os.ErrNotExist) {
		return nil, wpOpenMissing
	}
	if err != nil {
		return nil, wpOpenUnsafe
	}
	return f, wpOpenOK
}

// wpOpenRegularFile opens a single absolute path for reading and refuses a
// non-regular target. It is the portable counterpart of the Linux opener that
// backs the shared bounded reader (readFileOnce); off Linux the named-pipe DoS is
// not a production concern (the target host is Linux) but keeping the regular-file
// gate makes behaviour identical across platforms and never reads a device/socket.
func wpOpenRegularFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, statErr
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errWPNotRegular}
	}
	return f, nil
}
