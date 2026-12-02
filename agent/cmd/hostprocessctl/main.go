// Command hostprocessctl is a local-only M4.377a acceptance tool. It is not
// built into the production Agent or connected to Center command delivery.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sentineledr/agent/internal/response/hostaction"
)

const maxProcessRequestFileBytes = 16 << 10

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, output io.Writer) int {
	flags := flag.NewFlagSet("hostprocessctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "dry-run", "dry-run or execute")
	requestFile := flags.String("request-file", "", "local process request JSON")
	procRoot := flags.String("proc-root", "/proc", "local procfs mount")
	stateDir := flags.String("state-dir", "", "local private process action state directory")
	gracePeriod := flags.Duration("grace-period", 2*time.Second, "local SIGTERM/SIGKILL grace period")
	approve := flags.Bool("approve-process-termination", false, "explicit local execute approval")
	confirmID := flags.String("confirm-request-id", "", "exact request ID confirmation")
	allowRoot := flags.Bool("allow-root-process-termination", false, "local policy override for UID 0 fixtures")
	allowKill := flags.Bool("allow-kill-escalation", false, "local policy permission for SIGKILL escalation")
	approveKill := flags.Bool("approve-kill-escalation", false, "independent approval for this SIGKILL request")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*mode != "dry-run" && *mode != "execute") ||
		*requestFile == "" || *stateDir == "" {
		return fixed(output, "configuration_error", 2)
	}
	requestBytes, err := readLocalFile(*requestFile, maxProcessRequestFileBytes)
	if err != nil {
		return fixed(output, "request_unavailable", 2)
	}
	var request hostaction.ProcessRequest
	decoder := json.NewDecoder(bytes.NewReader(requestBytes))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		return fixed(output, "request_invalid", 2)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return fixed(output, "request_invalid", 2)
	}
	if *mode == "execute" && (!*approve || *confirmID != request.RequestID) {
		return fixed(output, "approval_required", 2)
	}
	if *mode == "execute" && request.Escalate && !*approveKill {
		return fixed(output, "escalation_approval_required", 2)
	}
	if *mode == "execute" && !request.Escalate && *approveKill {
		return fixed(output, "request_invalid", 2)
	}
	policy := hostaction.Policy{
		ProcessTerminationEnabled: true, AgentPID: os.Getpid(),
		AllowRootProcessTermination: *allowRoot, AllowKillEscalation: *allowKill,
		ProtectedPIDs: map[int]struct{}{},
	}
	executor, err := hostaction.OpenProcessExecutor(hostaction.ProcessExecutorConfig{
		Policy: policy, ProcRoot: *procRoot, StateDir: *stateDir,
		GracePeriod: *gracePeriod, RequireDescendant: true,
	})
	if err != nil {
		return fixed(output, "executor_unavailable", 5)
	}
	defer func() { _ = executor.Close() }()
	result := executor.DryRun(request)
	if *mode == "execute" {
		result = executor.Execute(request)
	}
	replayed := 0
	if result.Replayed {
		replayed = 1
	}
	_, _ = fmt.Fprintf(output, "status=%s replayed=%d\n", result.Outcome, replayed)
	switch result.Outcome {
	case hostaction.OutcomeReady, hostaction.OutcomeSucceeded:
		return 0
	case hostaction.OutcomeStaleOrUnsafe:
		return 3
	case hostaction.OutcomeRejected:
		return 4
	case hostaction.OutcomeExecutionUnknown:
		return 6
	default:
		return 5
	}
}

func fixed(output io.Writer, status string, code int) int {
	_, _ = fmt.Fprintf(output, "status=%s\n", status)
	return code
}
