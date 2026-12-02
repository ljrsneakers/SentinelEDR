package hostaction

const (
	MaxQuarantineMigrationRecords = 16384
	MaxQuarantineVaultEntries     = 2*MaxQuarantineMigrationRecords + 8
	MaxQuarantineMigrationBatch   = 128

	migrationLedgerCopiedState    = "copied"
	migrationLedgerSucceededState = "succeeded"
	migrationLedgerStaleState     = "stale_or_unsafe"
	migrationRetentionPrepared    = "prepared"
	migrationRetentionSucceeded   = "succeeded"
	migrationRetentionStale       = "stale_or_unsafe"

	QuarantineMigrationAbsent          = ""
	QuarantineMigrationPrepared        = "prepared"
	QuarantineMigrationObjectCommitted = "object_committed"
	QuarantineMigrationLedgerCommitted = "ledger_committed"
	QuarantineMigrationSucceeded       = "succeeded"
	QuarantineMigrationStale           = "stale_or_unsafe"

	QuarantineMigrationActionNone            = "none"
	QuarantineMigrationActionPrepare         = "prepare"
	QuarantineMigrationActionWriteV3Object   = "write_v3_object"
	QuarantineMigrationActionCommitV3Ledger  = "commit_v3_ledger"
	QuarantineMigrationActionDeleteV2Object  = "delete_v2_object"
	QuarantineMigrationActionCommitSucceeded = "commit_succeeded"

	QuarantineMigrationReady                 = "ready"
	QuarantineMigrationDisabled              = "disabled"
	QuarantineMigrationExclusiveAccessNeeded = "exclusive_access_required"
	QuarantineMigrationSingleKeyNeeded       = "single_key_required"
	QuarantineMigrationInvalidFacts          = "invalid_facts"
	QuarantineMigrationLegacyV1              = "legacy_v1"
	QuarantineMigrationNonterminal           = "quarantine_nonterminal"
	QuarantineMigrationEvidenceHold          = "evidence_hold"
	QuarantineMigrationRetentionInFlight     = "retention_in_flight"
	QuarantineMigrationRetired               = "retired_without_object"
	QuarantineMigrationAuthenticationFailed  = "authentication_failed"
	QuarantineMigrationConflict              = "migration_conflict"
	QuarantineMigrationAlreadyV3             = "already_v3"

	QuarantineDualKeyReady             = "ready"
	QuarantineDualKeyInvalidSummary    = "invalid_summary"
	QuarantineDualKeyExclusiveRequired = "exclusive_access_required"
	QuarantineDualKeySingleKeyRequired = "single_key_required"
	QuarantineDualKeyLegacyBlocked     = "legacy_v1_blocked"
	QuarantineDualKeyV2Blocked         = "v2_object_blocked"
	QuarantineDualKeyHoldBlocked       = "evidence_hold_blocked"
	QuarantineDualKeyMigrationBlocked  = "migration_in_progress"
	QuarantineDualKeyConflictBlocked   = "migration_conflict"
	QuarantineDualKeyIdentityBlocked   = "unknown_v3_identity"

	QuarantineMigrationBatchCompleted = "completed"
	QuarantineMigrationBatchLimit     = "batch_limit_reached"
	QuarantineMigrationBatchBlocked   = "blocked"
	QuarantineMigrationBatchFailed    = "failed"
)

// QuarantineMigrationPolicy is local, stopped-Agent authority for planning a
// format migration. Neither bool may be supplied by Center, managed config or
// a network request. A future executor must prove exclusive vault/ledger
// ownership rather than trusting the operator confirmation alone.
type QuarantineMigrationPolicy struct {
	Enabled         bool
	ExclusiveAccess bool
	SingleKeyMode   bool
}

// QuarantineMigrationFacts is a path-free projection of one local quarantine
// record, its two possible object generations and its permanent migration
// tombstone. Authentication booleans must be derived under the one active key
// before this pure planner is called.
type QuarantineMigrationFacts struct {
	QuarantineRequestID           string
	LedgerVersion                 int
	LedgerState                   string
	LedgerKeyIdentity             string
	ActiveKeyIdentity             string
	MetadataAuthenticated         bool
	SourceV2ObjectPresent         bool
	SourceV2ObjectAuthenticated   bool
	DestinationV3ObjectPresent    bool
	DestinationV3Authenticated    bool
	LedgerReferencesDestinationV3 bool
	EvidenceHold                  bool
	RetentionState                string
	MigrationState                string
}

// QuarantineMigrationDecision contains only a fixed next action and reason.
// It never returns request identity, object names, paths, hashes or key bytes.
type QuarantineMigrationDecision struct {
	Action string
	Reason string
}

// PlanQuarantineV2Migration freezes a crash-recoverable order: authenticate
// V2, durably prepare, write and authenticate V3, atomically switch the main
// ledger, then delete V2 and commit a permanent tombstone. V2 is never deleted
// while the main ledger still references it.
func PlanQuarantineV2Migration(
	policy QuarantineMigrationPolicy, facts QuarantineMigrationFacts,
) QuarantineMigrationDecision {
	if !policy.Enabled {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationDisabled)
	}
	if !policy.ExclusiveAccess {
		return quarantineMigrationDecision(
			QuarantineMigrationActionNone, QuarantineMigrationExclusiveAccessNeeded,
		)
	}
	if !policy.SingleKeyMode {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationSingleKeyNeeded)
	}
	if !validQuarantineMigrationFacts(facts) {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationInvalidFacts)
	}
	if facts.LedgerState != migrationLedgerSucceededState {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationNonterminal)
	}
	if facts.RetentionState == migrationRetentionPrepared || facts.RetentionState == migrationRetentionStale {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationRetentionInFlight)
	}
	if facts.RetentionState == migrationRetentionSucceeded {
		if facts.SourceV2ObjectPresent || facts.DestinationV3ObjectPresent ||
			facts.MigrationState != QuarantineMigrationAbsent &&
				facts.MigrationState != QuarantineMigrationSucceeded {
			return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
		}
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationRetired)
	}
	if facts.LedgerVersion == 1 {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationLegacyV1)
	}
	if facts.EvidenceHold && facts.SourceV2ObjectPresent {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationEvidenceHold)
	}

	switch facts.MigrationState {
	case QuarantineMigrationAbsent:
		return planUnstartedMigration(facts)
	case QuarantineMigrationPrepared:
		return planPreparedMigration(facts)
	case QuarantineMigrationObjectCommitted:
		return planObjectCommittedMigration(facts)
	case QuarantineMigrationLedgerCommitted:
		return planLedgerCommittedMigration(facts)
	case QuarantineMigrationSucceeded:
		if validCompletedMigration(facts) {
			return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationAlreadyV3)
		}
	case QuarantineMigrationStale:
	}
	return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
}

func planUnstartedMigration(facts QuarantineMigrationFacts) QuarantineMigrationDecision {
	if facts.LedgerVersion == QuarantineKeyIdentityRecordVersion {
		if validCompletedMigration(facts) {
			return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationAlreadyV3)
		}
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
	}
	if facts.LedgerVersion != 2 || !facts.MetadataAuthenticated ||
		!facts.SourceV2ObjectPresent || !facts.SourceV2ObjectAuthenticated {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationAuthenticationFailed)
	}
	if facts.DestinationV3ObjectPresent || facts.DestinationV3Authenticated {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
	}
	return quarantineMigrationDecision(QuarantineMigrationActionPrepare, QuarantineMigrationReady)
}

func planPreparedMigration(facts QuarantineMigrationFacts) QuarantineMigrationDecision {
	if !validAuthenticatedV2Source(facts) {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationAuthenticationFailed)
	}
	if !facts.DestinationV3ObjectPresent {
		return quarantineMigrationDecision(QuarantineMigrationActionWriteV3Object, QuarantineMigrationReady)
	}
	if !facts.DestinationV3Authenticated {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
	}
	return quarantineMigrationDecision(QuarantineMigrationActionCommitV3Ledger, QuarantineMigrationReady)
}

func planObjectCommittedMigration(facts QuarantineMigrationFacts) QuarantineMigrationDecision {
	if facts.LedgerVersion == 2 && validAuthenticatedV2Source(facts) &&
		facts.DestinationV3ObjectPresent && facts.DestinationV3Authenticated {
		return quarantineMigrationDecision(QuarantineMigrationActionCommitV3Ledger, QuarantineMigrationReady)
	}
	if validSwitchedMigration(facts) && facts.SourceV2ObjectPresent && facts.SourceV2ObjectAuthenticated {
		return quarantineMigrationDecision(QuarantineMigrationActionDeleteV2Object, QuarantineMigrationReady)
	}
	return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
}

func planLedgerCommittedMigration(facts QuarantineMigrationFacts) QuarantineMigrationDecision {
	if !validSwitchedMigration(facts) {
		return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationConflict)
	}
	if facts.SourceV2ObjectPresent {
		if !facts.SourceV2ObjectAuthenticated {
			return quarantineMigrationDecision(QuarantineMigrationActionNone, QuarantineMigrationAuthenticationFailed)
		}
		return quarantineMigrationDecision(QuarantineMigrationActionDeleteV2Object, QuarantineMigrationReady)
	}
	return quarantineMigrationDecision(QuarantineMigrationActionCommitSucceeded, QuarantineMigrationReady)
}

func validAuthenticatedV2Source(facts QuarantineMigrationFacts) bool {
	return facts.LedgerVersion == 2 && facts.LedgerKeyIdentity == "" &&
		facts.MetadataAuthenticated && facts.SourceV2ObjectPresent && facts.SourceV2ObjectAuthenticated &&
		!facts.LedgerReferencesDestinationV3
}

func validSwitchedMigration(facts QuarantineMigrationFacts) bool {
	return facts.LedgerVersion == QuarantineKeyIdentityRecordVersion &&
		facts.LedgerKeyIdentity == facts.ActiveKeyIdentity && facts.MetadataAuthenticated &&
		facts.DestinationV3ObjectPresent && facts.DestinationV3Authenticated &&
		facts.LedgerReferencesDestinationV3
}

func validCompletedMigration(facts QuarantineMigrationFacts) bool {
	return validSwitchedMigration(facts) && !facts.SourceV2ObjectPresent &&
		!facts.SourceV2ObjectAuthenticated
}

func validQuarantineMigrationFacts(facts QuarantineMigrationFacts) bool {
	if !validUUID(facts.QuarantineRequestID) || !validQuarantineKeyIdentity(facts.ActiveKeyIdentity) ||
		facts.SourceV2ObjectAuthenticated && !facts.SourceV2ObjectPresent ||
		facts.DestinationV3Authenticated && !facts.DestinationV3ObjectPresent {
		return false
	}
	switch facts.LedgerVersion {
	case 1, 2:
		if facts.LedgerKeyIdentity != "" || facts.LedgerReferencesDestinationV3 {
			return false
		}
	case QuarantineKeyIdentityRecordVersion:
		if !validQuarantineKeyIdentity(facts.LedgerKeyIdentity) ||
			!facts.LedgerReferencesDestinationV3 {
			return false
		}
	default:
		return false
	}
	if facts.LedgerState != migrationLedgerSucceededState &&
		facts.LedgerState != migrationLedgerCopiedState && facts.LedgerState != migrationLedgerStaleState {
		return false
	}
	if facts.RetentionState != "" && facts.RetentionState != migrationRetentionPrepared &&
		facts.RetentionState != migrationRetentionSucceeded && facts.RetentionState != migrationRetentionStale {
		return false
	}
	return facts.MigrationState == QuarantineMigrationAbsent ||
		facts.MigrationState == QuarantineMigrationPrepared ||
		facts.MigrationState == QuarantineMigrationObjectCommitted ||
		facts.MigrationState == QuarantineMigrationLedgerCommitted ||
		facts.MigrationState == QuarantineMigrationSucceeded ||
		facts.MigrationState == QuarantineMigrationStale
}

func quarantineMigrationDecision(action, reason string) QuarantineMigrationDecision {
	return QuarantineMigrationDecision{Action: action, Reason: reason}
}

// QuarantineDualKeyPreflightSummary is an aggregate, identity-free inventory
// produced while the Agent is stopped and the vault is exclusively held. Its
// categories are disjoint and must add up exactly to TotalRecords.
type QuarantineDualKeyPreflightSummary struct {
	ExclusiveAccess      bool
	SingleKeyMode        bool
	TotalRecords         int
	ActiveV3             int
	RetiredWithoutObject int
	BlockedLegacyV1      int
	BlockedV2            int
	BlockedHeldV2        int
	MigrationInProgress  int
	MigrationConflicts   int
	UnknownIdentityV3    int
}

type QuarantineDualKeyPreflightDecision struct {
	Ready  bool
	Reason string
}

// QuarantineMigrationPreflightResult is a local aggregate-only projection of
// a real ledger/vault scan. Counts never expose request identities, object
// names, paths, hashes or key identities. Untracked facts block readiness but
// are intentionally kept outside TotalRecords, whose eight categories remain
// an exact partition of the main quarantine ledger.
type QuarantineMigrationPreflightResult struct {
	Summary                QuarantineDualKeyPreflightSummary
	Decision               QuarantineDualKeyPreflightDecision
	VaultEntries           int
	UntrackedVaultEntries  int
	UntrackedLedgerRecords int
}

// QuarantineMigrationBatchResult exposes aggregate progress only. Candidate
// UUIDs, object names, paths, hashes and key identities never leave the local
// executor. A partial result is durable and may be resumed with another batch.
type QuarantineMigrationBatchResult struct {
	Outcome   string
	Reason    string
	Scanned   int
	Eligible  int
	Attempted int
	Succeeded int
	Replayed  int
	Remaining int
	Complete  bool
}

// EvaluateQuarantineDualKeyPreflight permits entering the first dual-key
// window only when every live object is V3 under the current active identity.
// Permanently purged records without objects are allowed to remain historical.
func EvaluateQuarantineDualKeyPreflight(
	summary QuarantineDualKeyPreflightSummary,
) QuarantineDualKeyPreflightDecision {
	counts := []int{
		summary.ActiveV3, summary.RetiredWithoutObject, summary.BlockedLegacyV1,
		summary.BlockedV2, summary.BlockedHeldV2, summary.MigrationInProgress,
		summary.MigrationConflicts, summary.UnknownIdentityV3,
	}
	total := 0
	for _, count := range counts {
		if count < 0 || count > MaxQuarantineMigrationRecords {
			return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyInvalidSummary}
		}
		total += count
	}
	if summary.TotalRecords < 0 || summary.TotalRecords > MaxQuarantineMigrationRecords ||
		total != summary.TotalRecords {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyInvalidSummary}
	}
	if !summary.ExclusiveAccess {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyExclusiveRequired}
	}
	if !summary.SingleKeyMode {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeySingleKeyRequired}
	}
	if summary.BlockedLegacyV1 > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyLegacyBlocked}
	}
	if summary.BlockedHeldV2 > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyHoldBlocked}
	}
	if summary.BlockedV2 > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyV2Blocked}
	}
	if summary.MigrationInProgress > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyMigrationBlocked}
	}
	if summary.MigrationConflicts > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyConflictBlocked}
	}
	if summary.UnknownIdentityV3 > 0 {
		return QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyIdentityBlocked}
	}
	return QuarantineDualKeyPreflightDecision{Ready: true, Reason: QuarantineDualKeyReady}
}
