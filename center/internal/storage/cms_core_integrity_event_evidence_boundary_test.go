package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleCMSCoreIntegrityEventEvidence() CMSCoreIntegrityEventEvidence {
	return CMSCoreIntegrityEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 2, 0, 0, 0, time.UTC),
		Product: CMSCoreIntegrityProductWordPress, Version: "6.8.1", Issue: "modified",
		Rule: "core_checksum_modified", Category: CMSCoreIntegrityCategory, AttackType: CMSCoreIntegrityAttackType,
		ChecksumSchema: CMSCoreIntegritySchema, FilePath: "/srv/site/wp-includes/version.php",
	}
}

func TestValidateCMSCoreIntegrityEventEvidenceAcceptsEightFixedVariants(t *testing.T) {
	for rule, identity := range cmsCoreIntegrityRuleIdentities {
		item := sampleCMSCoreIntegrityEventEvidence()
		item.Rule, item.Product, item.Issue = rule, identity.product, identity.issue
		if identity.product == CMSCoreIntegrityProductEyouCMS {
			item.Version, item.FilePath = "1.6.7+build", "/srv/eyou/core/library/think/App.php"
		}
		item.Truncated = identity.issue == "unexpected"
		if err := ValidateCMSCoreIntegrityEventEvidence(item); err != nil {
			t.Fatalf("rule=%s err=%v", rule, err)
		}
	}
}

func TestValidateCMSCoreIntegrityEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleCMSCoreIntegrityEventEvidence()
	for name, item := range map[string]CMSCoreIntegrityEventEvidence{
		"rule":     func() CMSCoreIntegrityEventEvidence { v := base; v.Rule = "future_rule"; return v }(),
		"product":  func() CMSCoreIntegrityEventEvidence { v := base; v.Product = "eyoucms"; return v }(),
		"issue":    func() CMSCoreIntegrityEventEvidence { v := base; v.Issue = "hashes"; return v }(),
		"version":  func() CMSCoreIntegrityEventEvidence { v := base; v.Version = "../../manifest"; return v }(),
		"path":     func() CMSCoreIntegrityEventEvidence { v := base; v.FilePath = "../wp-config.php"; return v }(),
		"schema":   func() CMSCoreIntegrityEventEvidence { v := base; v.ChecksumSchema = "future"; return v }(),
		"category": func() CMSCoreIntegrityEventEvidence { v := base; v.Category = "webshell"; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateCMSCoreIntegrityEventEvidence(item), ErrInvalidCMSCoreIntegrityEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}
