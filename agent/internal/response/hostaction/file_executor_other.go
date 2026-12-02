//go:build !linux

package hostaction

type FileExecutor struct{}

func OpenFileExecutor(FileExecutorConfig) (*FileExecutor, error) {
	return nil, ErrExecutorUnavailable
}

func OpenMigrationPreflightInspector(string, []byte) (*FileExecutor, error) {
	return nil, ErrExecutorUnavailable
}

func OpenQuarantineMigrationExecutor(string, []byte) (*FileExecutor, error) {
	return nil, ErrExecutorUnavailable
}

func OpenQuarantineActiveKeySwitcher(string, []byte, []byte) (*FileExecutor, error) {
	return nil, ErrExecutorUnavailable
}

func (*FileExecutor) DryRun(req FileRequest) FileResult {
	return FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) Execute(req FileRequest) FileResult {
	return FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) RestoreDryRun(req RestoreFileRequest) FileResult {
	return FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) Restore(req RestoreFileRequest) FileResult {
	return FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) RetentionDryRun(_ QuarantineRetentionPolicy, req QuarantineRetentionRequest) FileResult {
	return FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) PurgeQuarantine(_ QuarantineRetentionPolicy, req QuarantineRetentionRequest) FileResult {
	return FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
}

func (*FileExecutor) MigrationPreflight(
	QuarantineMigrationPolicy, []string,
) (QuarantineMigrationPreflightResult, error) {
	return QuarantineMigrationPreflightResult{}, ErrExecutorUnavailable
}

func (*FileExecutor) MigrateQuarantineV2Batch(
	QuarantineMigrationPolicy, []string, int,
) QuarantineMigrationBatchResult {
	return QuarantineMigrationBatchResult{Outcome: OutcomeRejected, Reason: QuarantineMigrationBatchBlocked}
}

func (*FileExecutor) SwitchActiveMasterKeyFiles(
	string, string, []string,
) QuarantineActiveSwitchResult {
	return QuarantineActiveSwitchResult{
		Outcome: OutcomeRejected,
		Reason:  QuarantineActiveSwitchBlocked,
	}
}

func (*FileExecutor) RollbackActiveMasterKeyFiles(
	string, string, []string,
) QuarantineActiveRollbackResult {
	return QuarantineActiveRollbackResult{
		Outcome: OutcomeRejected,
		Reason:  QuarantineActiveRollbackBlocked,
	}
}

func (*FileExecutor) RetirePreviousMasterKey(
	string, string, []string,
) QuarantinePreviousKeyRetirementResult {
	return QuarantinePreviousKeyRetirementResult{
		Outcome: OutcomeRejected,
		Reason:  QuarantinePreviousKeyRetirementBlocked,
	}
}

func (*FileExecutor) Close() error { return nil }
