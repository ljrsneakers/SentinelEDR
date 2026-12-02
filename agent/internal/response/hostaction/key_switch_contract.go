package hostaction

const (
	QuarantineActiveSwitchPrepared  = "prepared"
	QuarantineActiveSwitchActivated = "activated"

	QuarantineActiveSwitchCompleted        = "completed"
	QuarantineActiveSwitchReplayed         = "replayed"
	QuarantineActiveSwitchBlocked          = "blocked"
	QuarantineActiveSwitchExecutionUnknown = "execution_unknown"
	QuarantineActiveSwitchFailed           = "failed"
)

// QuarantineActiveSwitchSummary is an identity-free full inventory. ActiveV3
// means objects under the post-switch active key; PreviousV3 means objects
// still under the old active key. The two are mutually exclusive per record.
type QuarantineActiveSwitchSummary struct {
	TotalRecords         int
	ActiveV3             int
	PreviousV3           int
	RetiredWithoutObject int
	BlockedLegacy        int
	Conflicts            int
	UnknownIdentityV3    int
}

// QuarantineActiveSwitchResult deliberately exposes only fixed state and
// aggregate counts. It never returns paths, key identities, UUIDs or errors.
type QuarantineActiveSwitchResult struct {
	Outcome                string
	Reason                 string
	State                  string
	Replayed               bool
	Summary                QuarantineActiveSwitchSummary
	VaultEntries           int
	UntrackedVaultEntries  int
	UntrackedLedgerRecords int
}

func validActiveSwitchSummary(summary QuarantineActiveSwitchSummary) bool {
	values := []int{
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3,
	}
	for _, value := range values {
		if value < 0 || value > MaxQuarantineMigrationRecords {
			return false
		}
	}
	return summary.ActiveV3+summary.PreviousV3+summary.RetiredWithoutObject+
		summary.BlockedLegacy+summary.Conflicts+summary.UnknownIdentityV3 == summary.TotalRecords
}

func activeSwitchInventoryReady(result QuarantineActiveSwitchResult, allowActive bool) bool {
	if !validActiveSwitchSummary(result.Summary) || result.VaultEntries < 0 ||
		result.VaultEntries > MaxQuarantineVaultEntries || result.UntrackedVaultEntries < 0 ||
		result.UntrackedVaultEntries > result.VaultEntries || result.UntrackedLedgerRecords < 0 ||
		result.UntrackedLedgerRecords > 2*MaxQuarantineMigrationRecords ||
		result.Summary.BlockedLegacy != 0 || result.Summary.Conflicts != 0 ||
		result.Summary.UnknownIdentityV3 != 0 || result.UntrackedVaultEntries != 0 ||
		result.UntrackedLedgerRecords != 0 {
		return false
	}
	return allowActive || result.Summary.ActiveV3 == 0
}
