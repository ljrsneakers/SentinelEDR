//go:build linux

package main

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// openInputFile opens path for reading without following a final-component
// symlink (O_NOFOLLOW) and without blocking on a FIFO or device planted there
// (O_NONBLOCK, which has no effect on regular-file reads). The regular-file
// check runs on the opened descriptor, so no swap between a path check and
// the open can substitute a different object.
func openInputFile(path string) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, os.ErrInvalid
	}
	return file, info, nil
}

// privateKeyFileOK requires an opened private key to be owned by the
// effective user and to grant no group or other permission bits, matching
// the 0600 file keygen writes.
func privateKeyFileOK(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o077 == 0
}

// commitNoReplace publishes tempPath at path with renameat2(RENAME_NOREPLACE),
// which fails instead of replacing an existing path, then fsyncs the parent
// directory so the new name is durable. If that sync fails the just-committed
// name is removed again, so a reported failure never leaves the target.
func commitNoReplace(tempPath, path string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, tempPath, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
