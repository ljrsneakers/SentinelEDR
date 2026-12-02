//go:build !linux

package main

import "os"

func readLocalFile(string, int) ([]byte, error) { return nil, os.ErrInvalid }
