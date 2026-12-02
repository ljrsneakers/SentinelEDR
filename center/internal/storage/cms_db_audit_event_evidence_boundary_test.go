package storage

import (
	"errors"
	"testing"
	"time"
)

func cmsDBBool(value bool) *bool { return &value }

func sampleCMSDBAuditAccountEvidence() CMSDBAuditEventEvidence {
	return CMSDBAuditEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 3, 0, 0, 0, time.UTC),
		Kind: CMSDBAuditKindAccount, CMS: CMSDBAuditCMSWordPress, Classification: CMSDBAuditObserved,
		AttackType: "cms_db_account_inventory", SiteRoot: "/srv/site", MatchesExpectedSet: false,
		Account: "site-owner", Role: "administrator", Enabled: cmsDBBool(true),
	}
}

func TestValidateCMSDBAuditEventEvidenceAcceptsFourProducerShapes(t *testing.T) {
	observedAccount := sampleCMSDBAuditAccountEvidence()
	unexpectedAccount := observedAccount
	unexpectedAccount.Classification = CMSDBAuditUnexpected
	unexpectedAccount.AttackType = "rogue_account"
	eyouAccount := observedAccount
	eyouAccount.CMS = CMSDBAuditCMSEyouCMS
	eyouAccount.Role = "role:2"
	eyouAccount.Enabled = cmsDBBool(false)
	plugin := CMSDBAuditEventEvidence{
		EventID: "43", CreatedAt: observedAccount.CreatedAt, Kind: CMSDBAuditKindActivePlugin,
		CMS: CMSDBAuditCMSWordPress, Classification: CMSDBAuditObserved,
		AttackType: "cms_active_plugin_inventory", SiteRoot: "/srv/site",
		Plugin: "akismet/akismet.php", MatchesExpectedSet: false,
	}
	unexpectedPlugin := plugin
	unexpectedPlugin.Classification = CMSDBAuditUnexpected
	for name, item := range map[string]CMSDBAuditEventEvidence{
		"observed-account-expected-false": observedAccount,
		"unexpected-account":              unexpectedAccount,
		"disabled-eyou-account":           eyouAccount,
		"observed-plugin-expected-false":  plugin,
		"unexpected-plugin":               unexpectedPlugin,
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateCMSDBAuditEventEvidence(item); err != nil {
				t.Fatalf("ValidateCMSDBAuditEventEvidence(%+v) = %v", item, err)
			}
		})
	}
}

func TestValidateCMSDBAuditEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleCMSDBAuditAccountEvidence()
	for name, item := range map[string]CMSDBAuditEventEvidence{
		"missing-enabled": func() CMSDBAuditEventEvidence { v := base; v.Enabled = nil; return v }(),
		"unexpected-match": func() CMSDBAuditEventEvidence {
			v := base
			v.Classification = CMSDBAuditUnexpected
			v.AttackType = "rogue_account"
			v.MatchesExpectedSet = true
			return v
		}(),
		"wrong-wordpress-role": func() CMSDBAuditEventEvidence { v := base; v.Role = "super_admin"; return v }(),
		"unsafe-account":       func() CMSDBAuditEventEvidence { v := base; v.Account = "admin\nRAW_PASSWORD"; return v }(),
		"plugin-on-account":    func() CMSDBAuditEventEvidence { v := base; v.Plugin = "x/x.php"; return v }(),
		"unsafe-root":          func() CMSDBAuditEventEvidence { v := base; v.SiteRoot = "../db"; return v }(),
		"bad-role": func() CMSDBAuditEventEvidence {
			v := base
			v.CMS = CMSDBAuditCMSEyouCMS
			v.Role = "role:2147483648"
			return v
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateCMSDBAuditEventEvidence(item), ErrInvalidCMSDBAuditEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}
