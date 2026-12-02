package hostaction

const (
	QuarantinePreviousKeyRetired = "retired"

	QuarantinePreviousKeyRetirementCompleted = "completed"
	QuarantinePreviousKeyRetirementReplayed  = "replayed"
	QuarantinePreviousKeyRetirementBlocked   = "blocked"
	QuarantinePreviousKeyRetirementFailed    = "failed"
)

// QuarantinePreviousKeyRetirementResult contains only a fixed terminal state
// and identity-free authenticated inventory aggregates.
type QuarantinePreviousKeyRetirementResult struct {
	Outcome                string
	Reason                 string
	State                  string
	Replayed               bool
	Summary                QuarantineActiveSwitchSummary
	VaultEntries           int
	UntrackedVaultEntries  int
	UntrackedLedgerRecords int
}

func previousKeyRetirementInventoryReady(result QuarantinePreviousKeyRetirementResult) bool {
	return activeSwitchInventoryReady(QuarantineActiveSwitchResult{
		Summary:                result.Summary,
		VaultEntries:           result.VaultEntries,
		UntrackedVaultEntries:  result.UntrackedVaultEntries,
		UntrackedLedgerRecords: result.UntrackedLedgerRecords,
	}, true) && result.Summary.PreviousV3 == 0
}
