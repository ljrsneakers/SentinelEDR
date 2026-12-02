//go:build !linux

package main

import "os"

func readLocalFile(string, int, bool) ([]byte, error) {
	return nil, os.ErrInvalid
}
