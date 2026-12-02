//go:build !linux

package toolupgrade

import "context"

func bootstrapPlatform(context.Context, BootstrapOptions, BootstrapPrecondition, HealthChecker, HealthChecker) error {
	return ErrToolUpgradeFailed
}
