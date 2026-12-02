//go:build !linux && !windows

package main

import (
	"errors"
	"os"
)

// The offline signing tools ship for Windows operator workstations and are
// verified on Linux. Elsewhere the file-safety primitives are unverified, so
// every input and output operation fails closed.

func openInputFile(string) (*os.File, os.FileInfo, error) {
	return nil, nil, errors.ErrUnsupported
}

func privateKeyFileOK(os.FileInfo) bool {
	return false
}

func commitNoReplace(string, string) error {
	return errors.ErrUnsupported
}
