// Command update-helper is the stable systemd pre/post-start transaction
// helper. It is installed separately from the replaceable Agent binary.
package main

import (
	"os"

	"github.com/sentineledr/agent/internal/configupdate"
	"github.com/sentineledr/agent/internal/toolupgrade"
	"github.com/sentineledr/agent/internal/upgrade"
)

const (
	updateRoot       = "/opt/security-agent/update"
	binaryPath       = "/opt/security-agent/bin/security-agent"
	publicKey        = "/opt/security-agent/certs/release-signing.pub"
	configUpdateRoot = "/opt/security-agent/config-update"
	configPath       = "/opt/security-agent/configs/agent.yaml"
	configPublicKey  = "/opt/security-agent/certs/config-signing.pub"
	toolUpdateRoot   = "/opt/security-agent/tool-update/quarantinekeyctl"
	quarantineKeyctl = "/opt/security-agent/bin/security-agent-quarantinekeyctl"
)

func main() {
	if len(os.Args) != 2 {
		fixedFailure()
	}
	var err error
	switch os.Args[1] {
	case "prepare":
		if err = configupdate.Prepare(configUpdateRoot, configPath, configPublicKey); err == nil {
			err = upgrade.Prepare(updateRoot, binaryPath, publicKey)
		}
	case "commit":
		if err = upgrade.Commit(updateRoot, binaryPath, publicKey); err == nil {
			err = configupdate.Commit(configUpdateRoot, configPath, configPublicKey)
		}
	case "prepare-maintenance":
		err = toolupgrade.Prepare(toolUpdateRoot, quarantineKeyctl, publicKey)
	case "commit-maintenance":
		err = toolupgrade.Commit(toolUpdateRoot, quarantineKeyctl, publicKey)
	case "rollback-maintenance":
		err = toolupgrade.Rollback(toolUpdateRoot, quarantineKeyctl, publicKey)
	default:
		fixedFailure()
	}
	if err != nil {
		fixedFailure()
	}
}

func fixedFailure() {
	_, _ = os.Stderr.WriteString("SentinelEDR Agent update transaction failed\n")
	os.Exit(1)
}
