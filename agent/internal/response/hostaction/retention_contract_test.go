package hostaction

import "testing"

const testRestoreRequestID = "55555555-5555-4555-8555-555555555555"

func validQuarantineRetention() (QuarantineRetentionPolicy, QuarantineRetentionFacts) {
	const quarantineAt int64 = 1_800_000_000
	const restoreAt int64 = quarantineAt + 600
	policy := QuarantineRetentionPolicy{
		Enabled: true, RetentionSeconds: MinQuarantineRetentionSeconds,
	}
	facts := QuarantineRetentionFacts{
		QuarantineRequestID: testQuarantineRequestID, RestoreRequestID: testRestoreRequestID,
		RestoreQuarantineRequestID: testQuarantineRequestID,
		QuarantineVersion:          RetentionQuarantineVersion, QuarantineState: OutcomeSucceeded,
		RestoreState: OutcomeSucceeded, QuarantineUpdatedUnix: quarantineAt,
		RestoreUpdatedUnix: restoreAt, NowUnix: restoreAt + MinQuarantineRetentionSeconds,
		MetadataAuthenticated: true, ObjectAuthenticated: true,
	}
	return policy, facts
}

func TestEvaluateQuarantineRetentionEligibleOnlyAfterSuccessfulRestoreHold(t *testing.T) {
	policy, facts := validQuarantineRetention()
	for _, version := range []int{RetentionQuarantineVersion, RetentionQuarantineIdentityVersion} {
		facts.QuarantineVersion = version
		decision := EvaluateQuarantineRetention(policy, facts)
		if !decision.Eligible || decision.Reason != RetentionEligible {
			t.Fatalf("version %d decision = %#v", version, decision)
		}
	}
}

func TestEvaluateQuarantineRetentionFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		edit func(*QuarantineRetentionPolicy, *QuarantineRetentionFacts)
		want string
	}{
		{name: "disabled", edit: func(p *QuarantineRetentionPolicy, _ *QuarantineRetentionFacts) { p.Enabled = false }, want: RetentionDisabled},
		{name: "short retention", edit: func(p *QuarantineRetentionPolicy, _ *QuarantineRetentionFacts) { p.RetentionSeconds-- }, want: RetentionInvalidPolicy},
		{name: "excessive retention", edit: func(p *QuarantineRetentionPolicy, _ *QuarantineRetentionFacts) {
			p.RetentionSeconds = MaxQuarantineRetentionSeconds + 1
		}, want: RetentionInvalidPolicy},
		{name: "bad quarantine id", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.QuarantineRequestID = "bad" }, want: RetentionInvalidFacts},
		{name: "same request id", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) {
			f.RestoreRequestID = f.QuarantineRequestID
		}, want: RetentionInvalidFacts},
		{name: "wrong source", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) {
			f.RestoreQuarantineRequestID = testRequestID
		}, want: RetentionInvalidFacts},
		{name: "legacy v1", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.QuarantineVersion = 1 }, want: RetentionLegacyObject},
		{name: "unknown v4", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.QuarantineVersion = 4 }, want: RetentionLegacyObject},
		{name: "copied quarantine", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.QuarantineState = "copied" }, want: RetentionQuarantineIncomplete},
		{name: "no restore", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.RestoreState = "" }, want: RetentionRestoreIncomplete},
		{name: "stale restore", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.RestoreState = OutcomeStaleOrUnsafe }, want: RetentionRestoreIncomplete},
		{name: "evidence hold", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.EvidenceHold = true }, want: RetentionEvidenceHold},
		{name: "metadata unverified", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.MetadataAuthenticated = false }, want: RetentionUnauthenticated},
		{name: "object unverified", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.ObjectAuthenticated = false }, want: RetentionUnauthenticated},
		{name: "restore predates quarantine", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) {
			f.RestoreUpdatedUnix = f.QuarantineUpdatedUnix - 1
		}, want: RetentionClockInvalid},
		{name: "clock rollback", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.NowUnix = f.RestoreUpdatedUnix - 1 }, want: RetentionClockInvalid},
		{name: "not due", edit: func(_ *QuarantineRetentionPolicy, f *QuarantineRetentionFacts) { f.NowUnix-- }, want: RetentionNotDue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy, facts := validQuarantineRetention()
			tc.edit(&policy, &facts)
			decision := EvaluateQuarantineRetention(policy, facts)
			if decision.Eligible || decision.Reason != tc.want {
				t.Fatalf("decision = %#v, want reason %q", decision, tc.want)
			}
		})
	}
}

func TestQuarantineRetentionDecisionContainsNoTargetIdentity(t *testing.T) {
	policy, facts := validQuarantineRetention()
	decision := EvaluateQuarantineRetention(policy, facts)
	if decision != (QuarantineRetentionDecision{Eligible: true, Reason: RetentionEligible}) {
		t.Fatalf("decision = %#v", decision)
	}
}
