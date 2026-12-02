package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleWebLogEventEvidence() WebLogEventEvidence {
	logTime := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	return WebLogEventEvidence{EventID: "42", CreatedAt: logTime, AttackType: "rce",
		Matched: []string{"rce", "lfi"}, SourceIP: "45.9.148.99", Method: "GET",
		Status: 200, ResponseBytes: 512, LogTime: &logTime}
}

func TestValidateWebLogEventEvidenceAcceptsPriorityOrderedMetadata(t *testing.T) {
	if err := ValidateWebLogEventEvidence(sampleWebLogEventEvidence()); err != nil {
		t.Fatal(err)
	}
}

func TestValidateWebLogEventEvidenceRejectsUnsafeShapes(t *testing.T) {
	base := sampleWebLogEventEvidence()
	for name, item := range map[string]WebLogEventEvidence{
		"ip":      func() WebLogEventEvidence { v := base; v.SourceIP = "host:443"; return v }(),
		"method":  func() WebLogEventEvidence { v := base; v.Method = "GET RAW"; return v }(),
		"primary": func() WebLogEventEvidence { v := base; v.AttackType = "lfi"; return v }(),
		"order": func() WebLogEventEvidence {
			v := base
			v.Matched = []string{"lfi", "rce"}
			v.AttackType = "lfi"
			return v
		}(),
		"duplicate": func() WebLogEventEvidence { v := base; v.Matched = []string{"rce", "rce"}; return v }(),
		"unknown":   func() WebLogEventEvidence { v := base; v.Matched = []string{"rce", "future"}; return v }(),
		"nil":       func() WebLogEventEvidence { v := base; v.Matched = nil; return v }(),
		"bytes":     func() WebLogEventEvidence { v := base; v.ResponseBytes = -1; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateWebLogEventEvidence(item), ErrInvalidWebLogEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}

func TestCloneWebLogEventEvidenceDeepCopies(t *testing.T) {
	item := sampleWebLogEventEvidence()
	clone := CloneWebLogEventEvidence(item)
	clone.Matched[0] = "scan"
	*clone.LogTime = clone.LogTime.Add(time.Hour)
	if item.Matched[0] != "rce" || clone.LogTime.Equal(*item.LogTime) {
		t.Fatal("clone shares mutable values")
	}
}
