package hostaction

import "testing"

func validQuarantineMigration() (QuarantineMigrationPolicy, QuarantineMigrationFacts) {
	active := DeriveQuarantineKeyIdentity(make([]byte, QuarantineMasterKeyBytes))
	return QuarantineMigrationPolicy{Enabled: true, ExclusiveAccess: true, SingleKeyMode: true},
		QuarantineMigrationFacts{
			QuarantineRequestID: testQuarantineRequestID,
			LedgerVersion:       2, LedgerState: migrationLedgerSucceededState, ActiveKeyIdentity: active,
			MetadataAuthenticated: true, SourceV2ObjectPresent: true,
			SourceV2ObjectAuthenticated: true,
		}
}

func TestPlanQuarantineV2MigrationHappyPathAndCrashRecovery(t *testing.T) {
	policy, facts := validQuarantineMigration()
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionPrepare)

	facts.MigrationState = QuarantineMigrationPrepared
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionWriteV3Object)

	facts.DestinationV3ObjectPresent = true
	facts.DestinationV3Authenticated = true
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionCommitV3Ledger)

	facts.MigrationState = QuarantineMigrationObjectCommitted
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionCommitV3Ledger)

	facts.LedgerVersion = QuarantineKeyIdentityRecordVersion
	facts.LedgerKeyIdentity = facts.ActiveKeyIdentity
	facts.LedgerReferencesDestinationV3 = true
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionDeleteV2Object)

	facts.MigrationState = QuarantineMigrationLedgerCommitted
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionDeleteV2Object)

	facts.SourceV2ObjectPresent = false
	facts.SourceV2ObjectAuthenticated = false
	assertMigrationDecision(t, policy, facts, QuarantineMigrationActionCommitSucceeded)

	facts.MigrationState = QuarantineMigrationSucceeded
	decision := PlanQuarantineV2Migration(policy, facts)
	if decision != (QuarantineMigrationDecision{
		Action: QuarantineMigrationActionNone, Reason: QuarantineMigrationAlreadyV3,
	}) {
		t.Fatalf("completed decision = %#v", decision)
	}
}

func TestPlanQuarantineV2MigrationNeverDeletesBeforeLedgerSwitch(t *testing.T) {
	policy, facts := validQuarantineMigration()
	for _, state := range []string{
		QuarantineMigrationAbsent, QuarantineMigrationPrepared, QuarantineMigrationObjectCommitted,
	} {
		facts.MigrationState = state
		facts.DestinationV3ObjectPresent = state != QuarantineMigrationAbsent
		facts.DestinationV3Authenticated = facts.DestinationV3ObjectPresent
		decision := PlanQuarantineV2Migration(policy, facts)
		if decision.Action == QuarantineMigrationActionDeleteV2Object {
			t.Fatalf("state %q selected premature delete", state)
		}
	}
}

func TestPlanQuarantineV2MigrationFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(*QuarantineMigrationPolicy, *QuarantineMigrationFacts)
		want string
	}{
		{name: "disabled", edit: func(p *QuarantineMigrationPolicy, _ *QuarantineMigrationFacts) { p.Enabled = false }, want: QuarantineMigrationDisabled},
		{name: "no exclusive access", edit: func(p *QuarantineMigrationPolicy, _ *QuarantineMigrationFacts) { p.ExclusiveAccess = false }, want: QuarantineMigrationExclusiveAccessNeeded},
		{name: "dual key already active", edit: func(p *QuarantineMigrationPolicy, _ *QuarantineMigrationFacts) { p.SingleKeyMode = false }, want: QuarantineMigrationSingleKeyNeeded},
		{name: "bad request", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) { f.QuarantineRequestID = "bad" }, want: QuarantineMigrationInvalidFacts},
		{name: "copied", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.LedgerState = migrationLedgerCopiedState
		}, want: QuarantineMigrationNonterminal},
		{name: "legacy v1", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) { f.LedgerVersion = 1 }, want: QuarantineMigrationLegacyV1},
		{name: "evidence hold", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) { f.EvidenceHold = true }, want: QuarantineMigrationEvidenceHold},
		{name: "retention prepared", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.RetentionState = migrationRetentionPrepared
		}, want: QuarantineMigrationRetentionInFlight},
		{name: "retention stale", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.RetentionState = migrationRetentionStale
		}, want: QuarantineMigrationRetentionInFlight},
		{name: "metadata unauthenticated", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) { f.MetadataAuthenticated = false }, want: QuarantineMigrationAuthenticationFailed},
		{name: "source missing", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.SourceV2ObjectPresent = false
			f.SourceV2ObjectAuthenticated = false
		}, want: QuarantineMigrationAuthenticationFailed},
		{name: "orphan destination", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.DestinationV3ObjectPresent = true
			f.DestinationV3Authenticated = true
		}, want: QuarantineMigrationConflict},
		{name: "unknown version", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) { f.LedgerVersion = 4 }, want: QuarantineMigrationInvalidFacts},
		{name: "unknown identity", edit: func(_ *QuarantineMigrationPolicy, f *QuarantineMigrationFacts) {
			f.LedgerVersion = 3
			f.LedgerKeyIdentity = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
			f.LedgerReferencesDestinationV3 = true
			f.SourceV2ObjectPresent = false
			f.SourceV2ObjectAuthenticated = false
			f.DestinationV3ObjectPresent = true
			f.DestinationV3Authenticated = true
		}, want: QuarantineMigrationConflict},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy, facts := validQuarantineMigration()
			tc.edit(&policy, &facts)
			decision := PlanQuarantineV2Migration(policy, facts)
			if decision.Action != QuarantineMigrationActionNone || decision.Reason != tc.want {
				t.Fatalf("decision = %#v, want %q", decision, tc.want)
			}
		})
	}
}

func TestPlanQuarantineV2MigrationAllowsOnlyProvenRetiredRecord(t *testing.T) {
	policy, facts := validQuarantineMigration()
	facts.RetentionState = migrationRetentionSucceeded
	facts.SourceV2ObjectPresent = false
	facts.SourceV2ObjectAuthenticated = false
	decision := PlanQuarantineV2Migration(policy, facts)
	if decision != (QuarantineMigrationDecision{
		Action: QuarantineMigrationActionNone, Reason: QuarantineMigrationRetired,
	}) {
		t.Fatalf("retired decision = %#v", decision)
	}
	facts.SourceV2ObjectPresent = true
	facts.SourceV2ObjectAuthenticated = true
	decision = PlanQuarantineV2Migration(policy, facts)
	if decision.Reason != QuarantineMigrationConflict {
		t.Fatalf("retired object conflict = %#v", decision)
	}
}

func TestEvaluateQuarantineDualKeyPreflight(t *testing.T) {
	ready := QuarantineDualKeyPreflightSummary{
		ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 5,
		ActiveV3: 3, RetiredWithoutObject: 2,
	}
	if got := EvaluateQuarantineDualKeyPreflight(ready); got != (QuarantineDualKeyPreflightDecision{
		Ready: true, Reason: QuarantineDualKeyReady,
	}) {
		t.Fatalf("ready = %#v", got)
	}
	tests := []struct {
		name string
		edit func(*QuarantineDualKeyPreflightSummary)
		want string
	}{
		{name: "bad total", edit: func(s *QuarantineDualKeyPreflightSummary) { s.TotalRecords++ }, want: QuarantineDualKeyInvalidSummary},
		{name: "negative", edit: func(s *QuarantineDualKeyPreflightSummary) { s.ActiveV3 = -1 }, want: QuarantineDualKeyInvalidSummary},
		{name: "no exclusive", edit: func(s *QuarantineDualKeyPreflightSummary) { s.ExclusiveAccess = false }, want: QuarantineDualKeyExclusiveRequired},
		{name: "not single key", edit: func(s *QuarantineDualKeyPreflightSummary) { s.SingleKeyMode = false }, want: QuarantineDualKeySingleKeyRequired},
		{name: "v1", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.BlockedLegacyV1 }), want: QuarantineDualKeyLegacyBlocked},
		{name: "held v2", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.BlockedHeldV2 }), want: QuarantineDualKeyHoldBlocked},
		{name: "v2", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.BlockedV2 }), want: QuarantineDualKeyV2Blocked},
		{name: "in progress", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.MigrationInProgress }), want: QuarantineDualKeyMigrationBlocked},
		{name: "conflict", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.MigrationConflicts }), want: QuarantineDualKeyConflictBlocked},
		{name: "unknown identity", edit: movePreflightRecord(func(s *QuarantineDualKeyPreflightSummary) *int { return &s.UnknownIdentityV3 }), want: QuarantineDualKeyIdentityBlocked},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			summary := ready
			tc.edit(&summary)
			got := EvaluateQuarantineDualKeyPreflight(summary)
			if got.Ready || got.Reason != tc.want {
				t.Fatalf("decision = %#v, want %q", got, tc.want)
			}
		})
	}
}

func assertMigrationDecision(t *testing.T, policy QuarantineMigrationPolicy,
	facts QuarantineMigrationFacts, action string,
) {
	t.Helper()
	decision := PlanQuarantineV2Migration(policy, facts)
	if decision.Action != action || decision.Reason != QuarantineMigrationReady {
		t.Fatalf("decision = %#v, want action %q", decision, action)
	}
}

func movePreflightRecord(field func(*QuarantineDualKeyPreflightSummary) *int) func(*QuarantineDualKeyPreflightSummary) {
	return func(summary *QuarantineDualKeyPreflightSummary) {
		summary.ActiveV3--
		*field(summary)++
	}
}
