package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleAcceptedSSHEvidence() SSHEventEvidence {
	return SSHEventEvidence{EventID: "42", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC),
		Kind: SSHEventKindAcceptedLogin, SourceIP: "45.9.148.99", Method: "publickey", SourcePort: 55222}
}

func sampleBruteSSHEvidence() SSHEventEvidence {
	invalid := true
	return SSHEventEvidence{EventID: "43", CreatedAt: time.Date(2026, 8, 22, 9, 1, 0, 0, time.UTC),
		Kind: SSHEventKindBruteForce, SourceIP: "10.0.0.8", FailCount: 10,
		WindowSeconds: 300, InvalidUser: &invalid, Recommendation: SSHRecommendationBlockIP}
}

func TestValidateSSHEventEvidenceAcceptsStrictUnionAndPrivateObservation(t *testing.T) {
	for _, item := range []SSHEventEvidence{sampleAcceptedSSHEvidence(), sampleBruteSSHEvidence()} {
		if err := ValidateSSHEventEvidence(item); err != nil {
			t.Fatalf("valid evidence %+v: %v", item, err)
		}
	}
}

func TestValidateSSHEventEvidenceRejectsMalformedOrMixedShapes(t *testing.T) {
	accepted := sampleAcceptedSSHEvidence()
	brute := sampleBruteSSHEvidence()
	for name, item := range map[string]SSHEventEvidence{
		"identity":        func() SSHEventEvidence { v := accepted; v.EventID = "01"; return v }(),
		"noncanonical ip": func() SSHEventEvidence { v := accepted; v.SourceIP = "::ffff:45.9.148.99"; return v }(),
		"method":          func() SSHEventEvidence { v := accepted; v.Method = "hostbased"; return v }(),
		"port":            func() SSHEventEvidence { v := accepted; v.SourcePort = 65536; return v }(),
		"mixed":           func() SSHEventEvidence { v := accepted; v.FailCount = 1; return v }(),
		"count":           func() SSHEventEvidence { v := brute; v.FailCount = MaxSSHEventFailCount + 1; return v }(),
		"window":          func() SSHEventEvidence { v := brute; v.WindowSeconds = MaxSSHEventWindowSeconds + 1; return v }(),
		"missing flag":    func() SSHEventEvidence { v := brute; v.InvalidUser = nil; return v }(),
		"recommendation":  func() SSHEventEvidence { v := brute; v.Recommendation = "run_shell"; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateSSHEventEvidence(item), ErrInvalidSSHEventEvidence) {
				t.Fatalf("unsafe evidence accepted: %+v", item)
			}
		})
	}
}

func TestCloneSSHEventEvidenceFreezesPointerField(t *testing.T) {
	in := sampleBruteSSHEvidence()
	out := CloneSSHEventEvidence(in)
	*in.InvalidUser = false
	if out.InvalidUser == nil || !*out.InvalidUser {
		t.Fatal("clone retained mutable invalid_user pointer")
	}
}
