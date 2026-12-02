package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/sentineledr/agent/internal/toolupgrade"
)

type commandCheck struct{}

func (commandCheck) Check(context.Context) error { return nil }

type commandHealth struct{}

func (commandHealth) Check(context.Context, string) error { return nil }

func TestRunRequiresExactDestructiveConfirmation(t *testing.T) {
	called := false
	deps := dependencies{euid: func() int { return 0 }, stopped: commandCheck{}, capability: commandHealth{}, health: commandHealth{},
		bootstrap: func(context.Context, toolupgrade.BootstrapOptions, toolupgrade.BootstrapPrecondition,
			toolupgrade.HealthChecker, toolupgrade.HealthChecker) error {
			called = true
			return nil
		}}
	valid := []string{"-expected-agent-id", "55a0f403-6b03-481d-a7d1-67d0c3f828be", "-architecture", "amd64",
		"-approve-initial-maintenance-bootstrap", "-confirm-agent-stopped"}
	for _, args := range [][]string{nil, valid[:4], append(append([]string(nil), valid...), "extra")} {
		called = false
		if code := run(args, &bytes.Buffer{}, deps); code != 2 || called {
			t.Fatalf("args=%q code=%d called=%v", args, code, called)
		}
	}
	var output bytes.Buffer
	if code := run(valid, &output, deps); code != 0 || !called || output.String() != "status=bootstrapped\n" {
		t.Fatalf("code=%d called=%v output=%q", code, called, output.String())
	}
}

func TestRunUsesOnlyFixedPathsAndSynthesizesFailure(t *testing.T) {
	deps := dependencies{euid: func() int { return 0 }, stopped: commandCheck{}, capability: commandHealth{}, health: commandHealth{},
		bootstrap: func(_ context.Context, options toolupgrade.BootstrapOptions, _ toolupgrade.BootstrapPrecondition,
			_ toolupgrade.HealthChecker, _ toolupgrade.HealthChecker) error {
			if options.StagingRoot != bootstrapRoot || options.TransactionRoot != transactionRoot || options.ToolPath != toolPath ||
				options.PublicKeyPath != publicKeyPath || options.AgentBinaryPath != agentBinaryPath ||
				options.ClientCertPath != clientCertPath || options.ClientKeyPath != clientKeyPath || options.CACertPath != caCertPath {
				t.Fatal("production path was caller-selectable")
			}
			return errors.New("sensitive backend detail")
		}}
	args := []string{"-expected-agent-id", "55a0f403-6b03-481d-a7d1-67d0c3f828be", "-architecture", "amd64",
		"-approve-initial-maintenance-bootstrap", "-confirm-agent-stopped"}
	if code := run(args, &bytes.Buffer{}, deps); code != 1 {
		t.Fatalf("code=%d", code)
	}
}
