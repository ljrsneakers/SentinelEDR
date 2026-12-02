//go:build !linux

package toolupgrade

import "context"

type DaemonCapabilityChecker struct{}

func (DaemonCapabilityChecker) Check(context.Context, string) error {
	return ErrToolUpgradeFailed
}
