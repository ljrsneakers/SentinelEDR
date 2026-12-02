// Command maintenance-bootstrap performs the one-time, local bootstrap of the
// fixed quarantinekeyctl on an already-enrolled Agent. It is deliberately not
// installed as a remote command and never accepts a path, URL, shell, tool name,
// private key, or release bytes on argv.
package main

import (
	"context"
	"flag"
	"io"
	"os"

	"github.com/sentineledr/agent/internal/toolupgrade"
)

const (
	bootstrapRoot   = "/opt/security-agent/tool-bootstrap/quarantinekeyctl"
	transactionRoot = "/opt/security-agent/tool-update/quarantinekeyctl"
	toolPath        = "/opt/security-agent/bin/security-agent-quarantinekeyctl"
	publicKeyPath   = "/opt/security-agent/certs/release-signing.pub"
	agentBinaryPath = "/opt/security-agent/bin/security-agent"
	clientCertPath  = "/opt/security-agent/certs/client.crt"
	clientKeyPath   = "/opt/security-agent/certs/client.key"
	caCertPath      = "/opt/security-agent/certs/ca.crt"
)

type dependencies struct {
	euid       func() int
	stopped    toolupgrade.BootstrapPrecondition
	capability toolupgrade.HealthChecker
	health     toolupgrade.HealthChecker
	bootstrap  func(context.Context, toolupgrade.BootstrapOptions, toolupgrade.BootstrapPrecondition,
		toolupgrade.HealthChecker, toolupgrade.HealthChecker) error
}

func main() {
	code := run(os.Args[1:], os.Stdout, dependencies{
		euid: os.Geteuid, stopped: systemdAgentStopped{}, capability: toolupgrade.DaemonCapabilityChecker{},
		health: toolupgrade.CLIHealthChecker{}, bootstrap: toolupgrade.Bootstrap,
	})
	if code != 0 {
		_, _ = os.Stderr.WriteString("SentinelEDR maintenance bootstrap failed\n")
	}
	os.Exit(code)
}

func run(args []string, output io.Writer, deps dependencies) int {
	flags := flag.NewFlagSet("maintenance-bootstrap", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	expectedAgentID := flags.String("expected-agent-id", "", "exact enrolled Agent UUID")
	architecture := flags.String("architecture", "", "exact target architecture")
	approve := flags.Bool("approve-initial-maintenance-bootstrap", false, "approve fixed first install")
	confirmStopped := flags.Bool("confirm-agent-stopped", false, "confirm Agent service was stopped")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !*approve || !*confirmStopped ||
		deps.euid == nil || deps.euid() != 0 || deps.bootstrap == nil || deps.stopped == nil ||
		deps.capability == nil || deps.health == nil {
		return 2
	}
	options := toolupgrade.BootstrapOptions{
		StagingRoot: bootstrapRoot, TransactionRoot: transactionRoot, ToolPath: toolPath,
		PublicKeyPath: publicKeyPath, AgentBinaryPath: agentBinaryPath, ClientCertPath: clientCertPath,
		ClientKeyPath: clientKeyPath, CACertPath: caCertPath, ExpectedAgentID: *expectedAgentID,
		Architecture: *architecture,
	}
	if deps.bootstrap(context.Background(), options, deps.stopped, deps.capability, deps.health) != nil {
		return 1
	}
	_, _ = io.WriteString(output, "status=bootstrapped\n")
	return 0
}
