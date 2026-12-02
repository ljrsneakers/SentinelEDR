package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleProcessEvidence() ProcessEventEvidence {
	return ProcessEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC),
		Rule: ProcessRuleMiner, AttackType: "cryptominer", ProcessName: "xmrig",
		PID: 4242, PPID: 1, ParentProcessName: "systemd", UID: 1000,
		ExecutablePath: "/usr/local/bin/xmrig", State: "R", HasCmdline: true,
		RSSKB: "8192", Evidence: "cryptominer signature matched",
	}
}

func TestValidateProcessEventEvidenceAcceptsAllCanonicalRuleMappings(t *testing.T) {
	for rule, spec := range processRuleSpecs {
		item := sampleProcessEvidence()
		item.Rule, item.AttackType, item.Evidence = rule, spec.attackType, spec.evidence
		if err := ValidateProcessEventEvidence(item); err != nil {
			t.Fatalf("rule %s rejected: %v", rule, err)
		}
	}
	item := sampleProcessEvidence()
	item.ProcessName, item.ParentProcessName, item.ExecutablePath, item.RSSKB = "", "", "", ""
	item.PPID, item.UID = 0, 0
	if err := ValidateProcessEventEvidence(item); err != nil {
		t.Fatalf("valid optional-empty evidence rejected: %v", err)
	}
}

func TestValidateProcessEventEvidenceRejectsMalformedOrMismatchedValues(t *testing.T) {
	base := sampleProcessEvidence()
	for name, item := range map[string]ProcessEventEvidence{
		"identity":         func() ProcessEventEvidence { v := base; v.EventID = "01"; return v }(),
		"rule":             func() ProcessEventEvidence { v := base; v.Rule = "future"; return v }(),
		"attack":           func() ProcessEventEvidence { v := base; v.AttackType = "reverse_shell"; return v }(),
		"evidence":         func() ProcessEventEvidence { v := base; v.Evidence = "raw argv"; return v }(),
		"pid zero":         func() ProcessEventEvidence { v := base; v.PID = 0; return v }(),
		"pid high":         func() ProcessEventEvidence { v := base; v.PID = MaxProcessEventPID + 1; return v }(),
		"ppid negative":    func() ProcessEventEvidence { v := base; v.PPID = -1; return v }(),
		"uid high":         func() ProcessEventEvidence { v := base; v.UID = MaxProcessEventUID + 1; return v }(),
		"state":            func() ProcessEventEvidence { v := base; v.State = "running"; return v }(),
		"rss zero":         func() ProcessEventEvidence { v := base; v.RSSKB = "0"; return v }(),
		"rss noncanonical": func() ProcessEventEvidence { v := base; v.RSSKB = "01"; return v }(),
		"relative exe":     func() ProcessEventEvidence { v := base; v.ExecutablePath = "tmp/x"; return v }(),
		"unclean exe":      func() ProcessEventEvidence { v := base; v.ExecutablePath = "/tmp/../x"; return v }(),
		"control name":     func() ProcessEventEvidence { v := base; v.ProcessName = "x\u0085y"; return v }(),
		"trimmed parent":   func() ProcessEventEvidence { v := base; v.ParentProcessName = " systemd"; return v }(),
		"oversized process": func() ProcessEventEvidence {
			v := base
			v.ProcessName = strings.Repeat("x", MaxProcessNameBytes+1)
			return v
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateProcessEventEvidence(item), ErrInvalidProcessEventEvidence) {
				t.Fatalf("unsafe process evidence accepted: %+v", item)
			}
		})
	}
}
