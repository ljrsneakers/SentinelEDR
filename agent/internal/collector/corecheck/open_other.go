//go:build !linux

package corecheck

import "os"

func openReadOnly(filename string) (*os.File, error) {
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() {
		if err != nil {
			return nil, err
		}
		return nil, os.ErrPermission
	}
	return os.Open(filename)
}

func trustedManifest(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
