//go:build !linux

package pkginventory

import (
	"fmt"
	"os"
)

// openRegularFileForRead is the development-only fallback for non-Linux hosts.
// The agent ships on Linux servers; the supported inventory paths never carry a
// FIFO-blocking hazard off Linux, so O_NONBLOCK is omitted. We still follow
// symlinks (matching the Linux path's os-release handling) and reject any
// non-regular final target after the open so behavior stays consistent across
// platforms.
func openRegularFileForRead(path string) (*os.File, error) {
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
