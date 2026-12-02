package hostaction

const (
	QuarantineActiveRollbackPrepared = "rollback_prepared"
	QuarantineActiveRolledBack       = "rolled_back"

	QuarantineActiveRollbackCompleted        = "completed"
	QuarantineActiveRollbackReplayed         = "replayed"
	QuarantineActiveRollbackBlocked          = "blocked"
	QuarantineActiveRollbackExecutionUnknown = "execution_unknown"
	QuarantineActiveRollbackFailed           = "failed"
)

// QuarantineActiveRollbackResult exposes only the fixed rollback state and
// an identity-free authenticated inventory. It never carries paths, key
// identities, request IDs or dependency errors.
type QuarantineActiveRollbackResult struct {
	Outcome                string
	Reason                 string
	State                  string
	Replayed               bool
	Summary                QuarantineActiveSwitchSummary
	VaultEntries           int
	UntrackedVaultEntries  int
	UntrackedLedgerRecords int
}

func activeRollbackInventoryReady(result QuarantineActiveRollbackResult) bool {
	return activeSwitchInventoryReady(QuarantineActiveSwitchResult{
		Summary:                result.Summary,
		VaultEntries:           result.VaultEntries,
		UntrackedVaultEntries:  result.UntrackedVaultEntries,
		UntrackedLedgerRecords: result.UntrackedLedgerRecords,
	}, true)
}
