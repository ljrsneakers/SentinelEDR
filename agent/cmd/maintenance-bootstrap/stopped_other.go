//go:build !linux

package main

import (
	"context"

	"github.com/sentineledr/agent/internal/toolupgrade"
)

type systemdAgentStopped struct{}

func (systemdAgentStopped) Check(context.Context) error {
	return toolupgrade.ErrToolUpgradeFailed
}
