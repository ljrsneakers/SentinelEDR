package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleWebShellEventEvidence() WebShellEventEvidence {
	return WebShellEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 23, 15, 0, 0, 0, time.UTC),
		Kind: WebShellEventKindSignature, AttackType: "php_webshell",
		FilePath: "/var/www/html/shell.php", RuleIDs: []string{"eval_user_input", "eval_call"},
		Obfuscated: true, DecodedLayers: 2, ScannedBytes: 4096, MatchCount: 2,
	}
}

func TestValidateWebShellEventEvidenceAcceptsSignatureAndObfuscationOnly(t *testing.T) {
	signature := sampleWebShellEventEvidence()
	obfuscation := signature
	obfuscation.EventID = "43"
	obfuscation.Kind = WebShellEventKindObfuscationOnly
	obfuscation.RuleIDs = []string{}
	obfuscation.MatchCount = 0
	for _, item := range []WebShellEventEvidence{signature, obfuscation} {
		if err := ValidateWebShellEventEvidence(item); err != nil {
			t.Fatalf("kind %s rejected: %v", item.Kind, err)
		}
	}
}

func TestValidateWebShellEventEvidenceRejectsUnsafeOrMixedShapes(t *testing.T) {
	base := sampleWebShellEventEvidence()
	cases := map[string]WebShellEventEvidence{
		"identity":       func() WebShellEventEvidence { v := base; v.EventID = "01"; return v }(),
		"relative path":  func() WebShellEventEvidence { v := base; v.FilePath = "shell.php"; return v }(),
		"attack type":    func() WebShellEventEvidence { v := base; v.AttackType = "webshell"; return v }(),
		"unknown rule":   func() WebShellEventEvidence { v := base; v.RuleIDs = []string{"future_rule", "eval_call"}; return v }(),
		"duplicate rule": func() WebShellEventEvidence { v := base; v.RuleIDs = []string{"eval_call", "eval_call"}; return v }(),
		"count":          func() WebShellEventEvidence { v := base; v.MatchCount = 1; return v }(),
		"layers":         func() WebShellEventEvidence { v := base; v.DecodedLayers = 4; return v }(),
		"bytes":          func() WebShellEventEvidence { v := base; v.ScannedBytes = 0; return v }(),
		"empty signature": func() WebShellEventEvidence {
			v := base
			v.RuleIDs, v.MatchCount = []string{}, 0
			return v
		}(),
		"plain obfuscation": func() WebShellEventEvidence {
			v := base
			v.Kind, v.RuleIDs, v.MatchCount, v.Obfuscated = WebShellEventKindObfuscationOnly, []string{}, 0, false
			return v
		}(),
		"nil rules": func() WebShellEventEvidence { v := base; v.RuleIDs = nil; v.MatchCount = 0; return v }(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateWebShellEventEvidence(item), ErrInvalidWebShellEventEvidence) {
				t.Fatalf("item accepted: %+v", item)
			}
		})
	}
}

func TestCloneWebShellEventEvidenceDeepCopiesRules(t *testing.T) {
	item := sampleWebShellEventEvidence()
	clone := CloneWebShellEventEvidence(item)
	clone.RuleIDs[0] = "eval_call"
	if item.RuleIDs[0] != "eval_user_input" {
		t.Fatal("clone mutated source rules")
	}
}
