//go:build linux

package configupdate

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readTrustAnchor reads the configuration signing public key through a single
// rooted, no-follow descriptor and proves every property on that same
// descriptor: a regular single-link file owned by ownerUID that neither group
// nor other can write, between 1 and maxPublicKeyBytes long. Checking an
// Lstat result and then re-opening the path would let a swapped entry be read
// instead, a symlinked directory component would redirect the read, and a
// blocking open of a FIFO would stall the Agent or the pre-start helper.
func readTrustAnchor(path string, ownerUID uint32) ([]byte, error) {
	fd, err := openRooted(path)
	if err != nil {
		return nil, ErrConfigUpdateFailed
	}
	file := os.NewFile(uintptr(fd), "config-public-key")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrConfigUpdateFailed
	}
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != ownerUID ||
		st.Mode&0o022 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > maxPublicKeyBytes {
		return nil, ErrConfigUpdateFailed
	}
	body, err := io.ReadAll(io.LimitReader(file, maxPublicKeyBytes+1))
	if err != nil || int64(len(body)) != st.Size {
		return nil, ErrConfigUpdateFailed
	}
	return body, nil
}
