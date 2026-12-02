//go:build !linux

package firewall

import "os/exec"

// Real firewall execution fails closed off Linux; retain the os/exec default
// cancellation behavior so cross-platform builds remain available.
func isolateFirewallCommand(*exec.Cmd) {}
