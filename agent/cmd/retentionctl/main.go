// Command retentionctl manages only the Agent's local startup evidence-hold
// registry and reads aggregate retention status. It has no Center transport.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sentineledr/agent/internal/response/hostaction"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, output io.Writer) int {
	flags := flag.NewFlagSet("retentionctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "status", "status, hold, or release")
	vaultDir := flags.String("vault-dir", "", "local quarantine vault")
	requestID := flags.String("request-id", "", "exact quarantine request UUID")
	approve := flags.Bool("approve-evidence-hold-change", false, "explicit local change approval")
	confirmStopped := flags.Bool("confirm-agent-stopped", false, "confirm the Agent service is stopped")
	confirmID := flags.String("confirm-request-id", "", "exact request UUID confirmation")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *vaultDir == "" {
		return fixed(output, "configuration_error", 2)
	}
	switch *mode {
	case "status":
		if *requestID != "" || *approve || *confirmStopped || *confirmID != "" {
			return fixed(output, "configuration_error", 2)
		}
		snapshot, err := hostaction.ReadRetentionControlSnapshot(*vaultDir)
		if err != nil {
			return fixed(output, "state_unavailable", 5)
		}
		if !snapshot.StatusAvailable {
			_, _ = fmt.Fprintf(output, "status=ok holds=%d snapshot=unavailable restart_required=0\n",
				snapshot.EvidenceHoldCount)
			return 0
		}
		status := snapshot.Status
		_, _ = fmt.Fprintf(output,
			"status=ok holds=%d snapshot=available updated_unix=%d scanned=%d purged=%d retained=%d failed=%d restart_required=0\n",
			snapshot.EvidenceHoldCount, status.UpdatedUnix, status.Scanned, status.Purged,
			status.Retained, status.Failed)
		return 0
	case "hold", "release":
		if *requestID == "" || !*approve || !*confirmStopped || *confirmID != *requestID {
			return fixed(output, "approval_required", 2)
		}
		count, err := hostaction.SetRetentionEvidenceHold(*vaultDir, *requestID, *mode == "hold")
		if err != nil {
			return fixed(output, "state_unavailable", 5)
		}
		_, _ = fmt.Fprintf(output, "status=succeeded holds=%d restart_required=1\n", count)
		return 0
	default:
		return fixed(output, "configuration_error", 2)
	}
}

func fixed(output io.Writer, status string, code int) int {
	_, _ = fmt.Fprintf(output, "status=%s\n", status)
	return code
}
