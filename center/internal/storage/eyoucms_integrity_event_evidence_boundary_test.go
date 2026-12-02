package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleEyouCMSIntegrityEventEvidence() EyouCMSIntegrityEventEvidence {
	return EyouCMSIntegrityEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC),
		Category: EyouCMSIntegrityCategoryCore, Rule: "ey_core_injection", AttackType: "backdoor",
		SiteRoot: "/srv/eyou", EyouCMSVersion: "1.6.7", ArtifactPath: "/srv/eyou/core/library/think/App.php",
	}
}

func TestValidateEyouCMSIntegrityEventEvidenceAcceptsProducerRules(t *testing.T) {
	base := sampleEyouCMSIntegrityEventEvidence()
	boolFalse := false
	cases := map[string]EyouCMSIntegrityEventEvidence{
		"core injection": base,
		"root php": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Rule, v.AttackType, v.ArtifactPath = "ey_root_php", "webshell", "/srv/eyou/shell.php"
			return v
		}(),
		"installer": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Rule, v.AttackType, v.ArtifactPath = "ey_installer_present", "config_exposure", "/srv/eyou/install/index.php"
			return v
		}(),
		"uploads php": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryContent, "ey_uploads_php", "webshell"
			v.ArtifactPath = "/srv/eyou/public/static/shell.php"
			return v
		}(),
		"uploads disguised": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryContent, "ey_uploads_disguised", "webshell"
			v.ArtifactPath = "/srv/eyou/uploads/photo.php.jpg"
			return v
		}(),
		"htaccess": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryContent, "ey_uploads_htaccess_exec", "webshell"
			v.ArtifactPath = "/srv/eyou/public/uploads/.htaccess"
			return v
		}(),
		"weapp": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.ArtifactPath = EyouCMSIntegrityCategoryExtension, "ey_weapp_backdoor", "/srv/eyou/data/weapp/demo/run.php"
			return v
		}(),
		"runtime": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.ArtifactPath = EyouCMSIntegrityCategoryExtension, "ey_runtime_backdoor", "/srv/eyou/data/runtime/temp/cache.php"
			return v
		}(),
		"hook": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryExtension, "ey_app_hook_injection", "webshell"
			v.ArtifactPath = "/srv/eyou/application/common.php"
			return v
		}(),
		"template": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryExtension, "ey_template_php", "webshell"
			v.ArtifactPath = "/srv/eyou/template/pc/index.htm"
			return v
		}(),
		"config backup": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryConfig, "ey_config_backup_exposed", "config_exposure"
			v.ArtifactPath = "/srv/eyou/application/database.php.bak"
			return v
		}(),
		"config injection": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.ArtifactPath = EyouCMSIntegrityCategoryConfig, "ey_config_injection", "/srv/eyou/application/database.php"
			return v
		}(),
		"sql backup": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryConfig, "ey_sql_backup_exposed", "config_exposure"
			v.ArtifactPath = "/srv/eyou/data/sqldata/backup.sql"
			return v
		}(),
		"debug": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryConfig, "ey_debug_enabled", "config_exposure"
			v.ArtifactPath, v.AppTraceEnabled = "/srv/eyou/application/config.php", &boolFalse
			return v
		}(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateEyouCMSIntegrityEventEvidence(item); err != nil {
				t.Fatalf("ValidateEyouCMSIntegrityEventEvidence(%+v) = %v", item, err)
			}
		})
	}
}

func TestValidateEyouCMSIntegrityEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleEyouCMSIntegrityEventEvidence()
	boolTrue := true
	cases := map[string]EyouCMSIntegrityEventEvidence{
		"outside site": func() EyouCMSIntegrityEventEvidence { v := base; v.ArtifactPath = "/etc/passwd"; return v }(),
		"category":     func() EyouCMSIntegrityEventEvidence { v := base; v.Category = "config"; return v }(),
		"attack":       func() EyouCMSIntegrityEventEvidence { v := base; v.AttackType = "webshell"; return v }(),
		"scope": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.ArtifactPath = "/srv/eyou/application/App.php"
			return v
		}(),
		"unknown":     func() EyouCMSIntegrityEventEvidence { v := base; v.Rule = "RAW_SECRET_RULE"; return v }(),
		"trace extra": func() EyouCMSIntegrityEventEvidence { v := base; v.AppTraceEnabled = &boolTrue; return v }(),
		"debug missing trace": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType = EyouCMSIntegrityCategoryConfig, "ey_debug_enabled", "config_exposure"
			v.ArtifactPath = "/srv/eyou/application/config.php"
			return v
		}(),
		"bad version": func() EyouCMSIntegrityEventEvidence { v := base; v.EyouCMSVersion = "1.6\nRAW"; return v }(),
		"root site":   func() EyouCMSIntegrityEventEvidence { v := base; v.SiteRoot = "/"; return v }(),
		"whitelist root": func() EyouCMSIntegrityEventEvidence {
			v := base
			v.Rule, v.AttackType, v.ArtifactPath = "ey_root_php", "webshell", "/srv/eyou/index.php"
			return v
		}(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateEyouCMSIntegrityEventEvidence(item), ErrInvalidEyouCMSIntegrityEventEvidence) {
				t.Fatalf("unsafe item accepted: %+v", item)
			}
		})
	}
}
