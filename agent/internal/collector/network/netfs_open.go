package network

import (
	"io"
	"os"
)

func readAtMost(f *os.File, maxBytes int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}
