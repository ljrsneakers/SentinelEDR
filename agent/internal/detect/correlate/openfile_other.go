//go:build !linux

package correlate

import (
	"fmt"
	"os"
)

// correlateOpenRegularFile is the non-Linux fallback. Supported production
// deployments are Linux; off Linux there is no writer-less-FIFO blocking-open
// hazard to defend against, so a plain open plus a regular-file fstat mirrors
// the Linux guard's contract (reject FIFO/device/socket/directory) for dev
// builds without the O_NONBLOCK primitive. Mirrors
// collector/persist.persistOpenRegularFile.
func correlateOpenRegularFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}
