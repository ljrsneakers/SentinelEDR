package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleNetworkEvidence() NetworkEventEvidence {
	return NetworkEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC),
		Kind: NetworkEventKindOutbound, Rule: NetworkRuleC2Port, AttackType: "c2",
		Protocol: "tcp", LocalIP: "10.0.0.8", LocalPort: 43120,
		RemoteIP: "45.9.148.99", RemotePort: 4444, State: "ESTABLISHED",
		UID: 1000, PID: 4242, ProcessName: "bash", ExecutablePath: "/usr/bin/bash",
		Evidence: "outbound connection to known C2 port",
	}
}

func TestValidateNetworkEventEvidenceAcceptsCanonicalRuleMappings(t *testing.T) {
	for rule, spec := range networkRuleSpecs {
		item := sampleNetworkEvidence()
		item.Rule, item.Kind, item.AttackType, item.Evidence = rule, spec.kind, spec.attackType, spec.evidence
		if spec.kind == NetworkEventKindListener {
			item.RemoteIP, item.RemotePort, item.State = "", 0, "LISTEN"
		}
		if err := ValidateNetworkEventEvidence(item); err != nil {
			t.Fatalf("rule %s rejected: %v", rule, err)
		}
	}

	for _, remote := range []string{"10.0.0.8", "2001:db8::8"} {
		item := sampleNetworkEvidence()
		item.RemoteIP, item.Protocol = remote, "tcp6"
		if err := ValidateNetworkEventEvidence(item); err != nil {
			t.Fatalf("evidence remote %q rejected: %v", remote, err)
		}
	}

	item := sampleNetworkEvidence()
	item.PID, item.ProcessName, item.ExecutablePath, item.State = 0, "", "", "SYN_SENT"
	if err := ValidateNetworkEventEvidence(item); err != nil {
		t.Fatalf("valid optional-empty evidence rejected: %v", err)
	}
}

func TestValidateNetworkEventEvidenceRejectsMalformedOrMismatchedValues(t *testing.T) {
	base := sampleNetworkEvidence()
	for name, item := range map[string]NetworkEventEvidence{
		"identity":          func() NetworkEventEvidence { v := base; v.EventID = "01"; return v }(),
		"rule":              func() NetworkEventEvidence { v := base; v.Rule = "future"; return v }(),
		"kind":              func() NetworkEventEvidence { v := base; v.Kind = NetworkEventKindListener; return v }(),
		"attack":            func() NetworkEventEvidence { v := base; v.AttackType = "backdoor"; return v }(),
		"evidence":          func() NetworkEventEvidence { v := base; v.Evidence = "raw packet bytes"; return v }(),
		"protocol":          func() NetworkEventEvidence { v := base; v.Protocol = "udp"; return v }(),
		"local ip":          func() NetworkEventEvidence { v := base; v.LocalIP = "2001:0db8::1"; return v }(),
		"local port":        func() NetworkEventEvidence { v := base; v.LocalPort = 0; return v }(),
		"uid":               func() NetworkEventEvidence { v := base; v.UID = MaxNetworkEventUID + 1; return v }(),
		"pid":               func() NetworkEventEvidence { v := base; v.PID = MaxNetworkEventPID + 1; return v }(),
		"pid zero metadata": func() NetworkEventEvidence { v := base; v.PID = 0; return v }(),
		"relative exe":      func() NetworkEventEvidence { v := base; v.ExecutablePath = "tmp/bash"; return v }(),
		"unclean exe":       func() NetworkEventEvidence { v := base; v.ExecutablePath = "/tmp/../bin/bash"; return v }(),
		"control process":   func() NetworkEventEvidence { v := base; v.ProcessName = "ba\u0085sh"; return v }(),
		"oversized process": func() NetworkEventEvidence {
			v := base
			v.ProcessName = strings.Repeat("x", MaxNetworkEventProcessBytes+1)
			return v
		}(),
		"state": func() NetworkEventEvidence { v := base; v.State = "LISTEN"; return v }(),
		"remote unspecified": func() NetworkEventEvidence {
			v := base
			v.RemoteIP = "0.0.0.0"
			return v
		}(),
		"remote loopback":  func() NetworkEventEvidence { v := base; v.RemoteIP = "127.0.0.1"; return v }(),
		"remote linklocal": func() NetworkEventEvidence { v := base; v.RemoteIP = "169.254.2.3"; return v }(),
		"remote port":      func() NetworkEventEvidence { v := base; v.RemotePort = 0; return v }(),
		"listener remote": func() NetworkEventEvidence {
			v := base
			v.Rule, v.Kind, v.AttackType = NetworkRuleBackdoorListener, NetworkEventKindListener, "backdoor"
			v.State, v.Evidence = "LISTEN", "shell-like process owns a listening socket"
			return v
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateNetworkEventEvidence(item), ErrInvalidNetworkEventEvidence) {
				t.Fatalf("unsafe network evidence accepted: %+v", item)
			}
		})
	}
}
