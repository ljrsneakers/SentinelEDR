//go:build linux

package upgrade

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// readTrustAnchor reads the release public key through a single rooted,
// no-follow descriptor and proves every property on that same descriptor:
// a regular single-link file owned by ownerUID that neither group nor other
// can write, no larger than maxPublicKeyBytes. Checking an Lstat result and
// then re-opening the path would let a swapped entry be read instead, and an
// unbounded read would let an oversized file be buffered before rejection.
func readTrustAnchor(path string, ownerUID uint32) ([]byte, error) {
	fd, err := openRooted(path)
	if err != nil {
		return nil, ErrUpgradeFailed
	}
	file := os.NewFile(uintptr(fd), "release-public-key")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrUpgradeFailed
	}
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != ownerUID ||
		st.Mode&0o022 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > maxPublicKeyBytes {
		return nil, ErrUpgradeFailed
	}
	body, err := io.ReadAll(io.LimitReader(file, maxPublicKeyBytes+1))
	if err != nil || int64(len(body)) != st.Size {
		return nil, ErrUpgradeFailed
	}
	return body, nil
}
