package hostaction

const (
	// MinQuarantineRetentionSeconds prevents an operator typo from turning
	// local retention into immediate destruction. This contract is not wired
	// to configuration or a deletion executor yet.
	MinQuarantineRetentionSeconds int64 = 30 * 24 * 60 * 60
	MaxQuarantineRetentionSeconds int64 = 10 * 366 * 24 * 60 * 60
	MaxRetentionSweepBatch              = 128
	// RetentionQuarantineVersion is the oldest restorable authenticated
	// metadata version. V3 adds key identity without weakening the existing V2
	// retention proof; V1 and unknown future versions remain ineligible.
	RetentionQuarantineVersion         = 2
	RetentionQuarantineIdentityVersion = QuarantineKeyIdentityRecordVersion

	RetentionEligible             = "eligible"
	RetentionDisabled             = "disabled"
	RetentionInvalidPolicy        = "invalid_policy"
	RetentionInvalidFacts         = "invalid_facts"
	RetentionLegacyObject         = "legacy_object"
	RetentionQuarantineIncomplete = "quarantine_incomplete"
	RetentionRestoreIncomplete    = "restore_incomplete"
	RetentionEvidenceHold         = "evidence_hold"
	RetentionUnauthenticated      = "unauthenticated"
	RetentionClockInvalid         = "clock_invalid"
	RetentionNotDue               = "not_due"
)

// QuarantineRetentionPolicy contains only future local maintenance authority.
// It is deliberately separate from Policy so Center and current Agent config
// cannot enable object deletion through an existing host-response switch.
type QuarantineRetentionPolicy struct {
	Enabled          bool
	RetentionSeconds int64
}

// QuarantineRetentionRequest contains only local ledger identities and a
// local evidence-hold fact. It must never be decoded from Center wire, an API
// request or managed configuration. Time is read by the executor itself.
type QuarantineRetentionRequest struct {
	QuarantineRequestID string
	RestoreRequestID    string
	EvidenceHold        bool
}

// RetentionMaintenanceConfig is immutable startup authority. EvidenceHoldIDs
// and the local vault registry are merged and cloned when the maintainer opens;
// neither is updated from Center or the config watcher. Operators must stop,
// update and restart the Agent to change a hold.
type RetentionMaintenanceConfig struct {
	Policy          QuarantineRetentionPolicy
	EvidenceHoldIDs []string
	BatchSize       int
}

// RetentionSweepResult contains bounded aggregate counters only. It never
// exposes request identities, paths, object names or diagnostics.
type RetentionSweepResult struct {
	Scanned  int
	Purged   int
	Retained int
	Failed   int
}

// QuarantineRetentionFacts is a path-free projection of facts that a future
// local executor must derive from authenticated ledgers and the pinned vault.
// Boolean verification results are not remote inputs and must never be accepted
// from Center, an API request or a managed configuration document.
type QuarantineRetentionFacts struct {
	QuarantineRequestID        string
	RestoreRequestID           string
	RestoreQuarantineRequestID string
	QuarantineVersion          int
	QuarantineState            string
	RestoreState               string
	QuarantineUpdatedUnix      int64
	RestoreUpdatedUnix         int64
	NowUnix                    int64
	MetadataAuthenticated      bool
	ObjectAuthenticated        bool
	EvidenceHold               bool
}

// QuarantineRetentionDecision contains only a fixed reason category. It never
// returns a request identity, path, object name, digest or ledger diagnostic.
type QuarantineRetentionDecision struct {
	Eligible bool
	Reason   string
}

// EvaluateQuarantineRetention is side-effect free. Eligibility does not delete
// anything: a future Linux executor still needs a separately reviewed,
// crash-safe tombstone and pinned-vault unlink protocol.
func EvaluateQuarantineRetention(policy QuarantineRetentionPolicy,
	facts QuarantineRetentionFacts,
) QuarantineRetentionDecision {
	if !policy.Enabled {
		return retentionDecision(RetentionDisabled)
	}
	if policy.RetentionSeconds < MinQuarantineRetentionSeconds ||
		policy.RetentionSeconds > MaxQuarantineRetentionSeconds {
		return retentionDecision(RetentionInvalidPolicy)
	}
	if !validUUID(facts.QuarantineRequestID) || !validUUID(facts.RestoreRequestID) ||
		!validUUID(facts.RestoreQuarantineRequestID) ||
		facts.QuarantineRequestID == facts.RestoreRequestID ||
		facts.RestoreQuarantineRequestID != facts.QuarantineRequestID {
		return retentionDecision(RetentionInvalidFacts)
	}
	if facts.QuarantineVersion != RetentionQuarantineVersion &&
		facts.QuarantineVersion != RetentionQuarantineIdentityVersion {
		return retentionDecision(RetentionLegacyObject)
	}
	if facts.QuarantineState != OutcomeSucceeded {
		return retentionDecision(RetentionQuarantineIncomplete)
	}
	if facts.RestoreState != OutcomeSucceeded {
		return retentionDecision(RetentionRestoreIncomplete)
	}
	if facts.EvidenceHold {
		return retentionDecision(RetentionEvidenceHold)
	}
	if !facts.MetadataAuthenticated || !facts.ObjectAuthenticated {
		return retentionDecision(RetentionUnauthenticated)
	}
	if facts.QuarantineUpdatedUnix <= 0 || facts.RestoreUpdatedUnix <= 0 || facts.NowUnix <= 0 ||
		facts.RestoreUpdatedUnix < facts.QuarantineUpdatedUnix || facts.NowUnix < facts.RestoreUpdatedUnix {
		return retentionDecision(RetentionClockInvalid)
	}
	if facts.NowUnix-facts.RestoreUpdatedUnix < policy.RetentionSeconds {
		return retentionDecision(RetentionNotDue)
	}
	return QuarantineRetentionDecision{Eligible: true, Reason: RetentionEligible}
}

func retentionDecision(reason string) QuarantineRetentionDecision {
	return QuarantineRetentionDecision{Reason: reason}
}
