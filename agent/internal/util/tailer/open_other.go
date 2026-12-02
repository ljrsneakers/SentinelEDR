//go:build !linux

package tailer

import (
	"fmt"
	"os"
)

// openRegularFile is the non-Linux (development) fallback. The FIFO
// blocking-open hazard is Linux-specific, so here a plain os.Open plus an
// fstat-regular guard is sufficient and keeps tailer behavior identical to the
// production path on dev hosts (macOS/Windows).
func openRegularFile(path string) (*os.File, error) {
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
