//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// openInputFile refuses a symlink or other non-regular path, opens it, and
// then proves the opened handle is the very file the path names. Windows has
// no O_NOFOLLOW; instead os.SameFile resolves the Lstat side by reopening the
// path as a reparse point itself, so a swap to a symlink (or to any other
// file) around the open is rejected. Named-pipe paths are not regular files.
func openInputFile(path string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, os.ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = file.Close()
		return nil, nil, os.ErrInvalid
	}
	return file, info, nil
}

// privateKeyFileOK cannot apply a mode policy on Windows: Go synthesizes
// Perm() from the read-only attribute (0666 or 0444), so POSIX bits carry no
// access information and checking them would reject every key. Access to the
// key file is governed by NTFS ACLs, which this offline tool does not judge.
func privateKeyFileOK(os.FileInfo) bool {
	return true
}

// commitNoReplace publishes tempPath at path with MoveFileEx without
// MOVEFILE_REPLACE_EXISTING, which fails instead of replacing an existing
// path (unlike os.Rename); MOVEFILE_WRITE_THROUGH returns only once the move
// is flushed. Unlike a hard link it also works on FAT/exFAT media.
func commitNoReplace(tempPath, path string) error {
	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}
