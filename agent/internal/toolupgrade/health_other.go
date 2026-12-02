//go:build !linux

package toolupgrade

import "context"

type CLIHealthChecker struct{}

func (CLIHealthChecker) Check(context.Context, string) error {
	return ErrToolUpgradeFailed
}
