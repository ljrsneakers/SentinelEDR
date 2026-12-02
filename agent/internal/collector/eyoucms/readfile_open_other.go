//go:build !linux

package eyoucms

import "os"

// eyOpenRegularFile opens a single absolute path for reading and refuses a
// non-regular target. It is the portable counterpart of the Linux opener that
// backs the shared bounded reader (readFileOnce); off Linux the named-pipe DoS is
// not a production concern (the target host is Linux) but keeping the regular-file
// gate makes behaviour identical across platforms and never reads a device/socket.
func eyOpenRegularFile(path string) (*os.File, error) {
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
		return nil, &os.PathError{Op: "open", Path: path, Err: errEyNotRegular}
	}
	return f, nil
}
