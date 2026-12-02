//go:build !linux

package hostaction

type ProcessExecutor struct{}

func OpenProcessExecutor(ProcessExecutorConfig) (*ProcessExecutor, error) {
	return nil, ErrExecutorUnavailable
}

func (*ProcessExecutor) DryRun(req ProcessRequest) ProcessResult {
	return ProcessResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*ProcessExecutor) Execute(req ProcessRequest) ProcessResult {
	return ProcessResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*ProcessExecutor) Close() error { return nil }
