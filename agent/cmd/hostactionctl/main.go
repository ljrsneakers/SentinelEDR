// Command hostactionctl is a local-only M4.377a acceptance tool. It is not
// built into the production Agent or connected to Center command delivery.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sentineledr/agent/internal/response/hostaction"
)

const maxRequestFileBytes = 16 << 10

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, output io.Writer) int {
	flags := flag.NewFlagSet("hostactionctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "dry-run", "dry-run or execute")
	requestFile := flags.String("request-file", "", "local request JSON")
	rootID := flags.String("root-id", "", "local managed root ID")
	rootPath := flags.String("root-path", "", "local managed root path")
	vaultDir := flags.String("vault-dir", "", "local quarantine vault")
	keyFile := flags.String("key-file", "", "local 0600 32-byte master key")
	maxFileBytes := flags.Int64("max-file-bytes", hostaction.HardMaxFileBytes, "local file size limit")
	approve := flags.Bool("approve-file-quarantine", false, "explicit local execute approval")
	confirmID := flags.String("confirm-request-id", "", "exact request ID confirmation")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*mode != "dry-run" && *mode != "execute") ||
		*requestFile == "" || *rootID == "" || *rootPath == "" || *vaultDir == "" || *keyFile == "" {
		return fixed(output, "configuration_error", 2)
	}
	requestBytes, err := readLocalFile(*requestFile, maxRequestFileBytes, false)
	if err != nil {
		return fixed(output, "request_unavailable", 2)
	}
	var request hostaction.FileRequest
	decoder := json.NewDecoder(bytes.NewReader(requestBytes))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		return fixed(output, "request_invalid", 2)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return fixed(output, "request_invalid", 2)
	}
	if request.RootID != *rootID {
		return fixed(output, "request_invalid", 2)
	}
	if *mode == "execute" && (!*approve || *confirmID != request.RequestID) {
		return fixed(output, "approval_required", 2)
	}
	key, err := readLocalFile(*keyFile, 32, true)
	if err != nil || len(key) != 32 {
		return fixed(output, "key_unavailable", 2)
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	policy := hostaction.Policy{
		FileQuarantineEnabled: true,
		MaxFileBytes:          *maxFileBytes,
		AllowedRootIDs:        map[string]struct{}{*rootID: {}},
	}
	executor, err := hostaction.OpenFileExecutor(hostaction.FileExecutorConfig{
		Policy: policy, Roots: map[string]string{*rootID: *rootPath}, VaultDir: *vaultDir, MasterKey: key,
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
	default:
		return 5
	}
}

func fixed(output io.Writer, status string, code int) int {
	_, _ = fmt.Fprintf(output, "status=%s\n", status)
	return code
}
