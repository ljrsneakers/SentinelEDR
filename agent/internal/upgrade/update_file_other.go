//go:build !linux

package upgrade

import (
	"errors"
	"os"
)

// openUpdateFile fails closed off Linux: a rooted, no-follow, non-blocking open
// cannot be proven there, and the signed transaction cannot be staged without
// the Linux-only trust anchor anyway. A missing entry keeps its os.ErrNotExist
// category so a host without any update transaction still reports "no state".
func openUpdateFile(path string) (*os.File, error) {
	if !safeAbsolute(path) {
		return nil, ErrUpgradeFailed
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	return nil, ErrUpgradeFailed
}
