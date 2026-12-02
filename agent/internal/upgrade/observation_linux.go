//go:build linux

package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// maxObservedContentBytes bounds the only observations whose bytes are kept
// for parsing (the state file and the public key). Binaries of up to
// MaxReleaseBytes are hashed as a stream and never buffered.
const maxObservedContentBytes = 8 << 10

func readObservedFile(path string, maxBytes int64, allowMissing, keepContent bool) ([]byte, FileFact, bool, error) {
	if !safeAbsolute(path) || maxBytes <= 0 || maxBytes > MaxReleaseBytes ||
		(keepContent && maxBytes > maxObservedContentBytes) {
		return nil, FileFact{}, false, ErrObservationFailed
	}
	fd, err := openRooted(path)
	if errors.Is(err, unix.ENOENT) && allowMissing {
		return nil, FileFact{Present: false}, true, nil
	}
	if err != nil {
		return nil, FileFact{}, false, ErrObservationFailed
	}
	file := os.NewFile(uintptr(fd), "observed")
	if file == nil {
		_ = unix.Close(fd)
		return nil, FileFact{}, false, ErrObservationFailed
	}
	defer file.Close()
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG ||
		before.Size <= 0 || before.Size > maxBytes || before.Nlink != 1 {
		return nil, FileFact{}, false, ErrObservationFailed
	}
	hash := sha256.New()
	sink := io.Writer(hash)
	var content *bytes.Buffer
	if keepContent {
		content = bytes.NewBuffer(make([]byte, 0, before.Size))
		sink = io.MultiWriter(hash, content)
	}
	read, err := io.Copy(sink, io.LimitReader(file, maxBytes+1))
	if err != nil || read != before.Size || read > maxBytes {
		return nil, FileFact{}, false, ErrObservationFailed
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		before.Size != after.Size || before.Mtim != after.Mtim || after.Nlink != 1 {
		return nil, FileFact{}, false, ErrObservationFailed
	}
	fact := FileFact{Present: true, Regular: true, SHA256: hex.EncodeToString(hash.Sum(nil)),
		Size: before.Size, UID: before.Uid, Mode: before.Mode & 0o777, Nlink: uint64(before.Nlink)}
	var data []byte
	if content != nil {
		data = content.Bytes()
	}
	return data, fact, false, nil
}
