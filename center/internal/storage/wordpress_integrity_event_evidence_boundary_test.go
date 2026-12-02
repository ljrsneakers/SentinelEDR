package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleWordPressIntegrityEventEvidence() WordPressIntegrityEventEvidence {
	return WordPressIntegrityEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 4, 0, 0, 0, time.UTC),
		Category: WordPressIntegrityCategoryCore, Rule: "core_injection", AttackType: "backdoor",
		SiteRoot: "/srv/wp", WordPressVersion: "6.8.2", ArtifactPath: "/srv/wp/wp-includes/load.php",
	}
}

func TestValidateWordPressIntegrityEventEvidenceAcceptsProducerRules(t *testing.T) {
	base := sampleWordPressIntegrityEventEvidence()
	cases := map[string]WordPressIntegrityEventEvidence{
		"core injection": base,
		"known ioc": func() WordPressIntegrityEventEvidence {
			v := base
			v.Rule = "core_known_ioc"
			v.ArtifactPath = "/srv/wp/wp-includes/wp-vcd.php"
			return v
		}(),
		"root php": func() WordPressIntegrityEventEvidence {
			v := base
			v.Rule = "core_root_php"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/loader.php"
			return v
		}(),
		"uploads location": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryContent
			v.Rule = "uploads_php"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/wp-content/uploads/shell.php"
			v.Basis = WordPressIntegrityBasisLocation
			return v
		}(),
		"uploads content": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryContent
			v.Rule = "uploads_php"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/wp-content/blogs.dir/2/files/shell.phtml"
			v.Basis = WordPressIntegrityBasisLocationContent
			return v
		}(),
		"disguised": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryContent
			v.Rule = "uploads_disguised"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/wp-content/uploads/avatar.php.jpg"
			return v
		}(),
		"htaccess": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryContent
			v.Rule = "uploads_htaccess_exec"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/wp-content/uploads/.htaccess"
			return v
		}(),
		"mu plugin": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryExtension
			v.Rule = "muplugin_backdoor"
			v.ArtifactPath = "/srv/wp/wp-content/mu-plugins/loader.php"
			return v
		}(),
		"dropin": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryExtension
			v.Rule = "dropin_backdoor"
			v.ArtifactPath = "/srv/wp/wp-content/object-cache.php"
			return v
		}(),
		"theme": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryExtension
			v.Rule = "theme_functions_injection"
			v.AttackType = "webshell"
			v.ArtifactPath = "/srv/wp/wp-content/themes/news/functions.php"
			return v
		}(),
		"hidden admin": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryExtension
			v.Rule = "hidden_admin_code"
			v.AttackType = "rogue_account"
			v.ArtifactPath = "/srv/wp/wp-content/plugins/clean/clean.php"
			return v
		}(),
		"config backup": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryConfig
			v.Rule = "config_backup_exposed"
			v.AttackType = "config_exposure"
			v.ArtifactPath = "/srv/wp/wp-config.php.bak"
			return v
		}(),
		"config injection": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryConfig
			v.Rule = "config_injection"
			v.ArtifactPath = "/srv/wp/wp-config.php"
			return v
		}(),
		"debug enabled": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryConfig
			v.Rule = "config_debug_enabled"
			v.AttackType = "config_exposure"
			v.ArtifactPath = "/srv/wp/wp-config.php"
			return v
		}(),
		"file editor": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryConfig
			v.Rule = "config_file_edit_allowed"
			v.AttackType = "config_exposure"
			v.ArtifactPath = "/srv/wp/wp-config.php"
			return v
		}(),
		"debug log": func() WordPressIntegrityEventEvidence {
			v := base
			v.Category = WordPressIntegrityCategoryConfig
			v.Rule = "debug_log_present"
			v.AttackType = "config_exposure"
			v.ArtifactPath = "/srv/wp/wp-content/debug.log"
			return v
		}(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateWordPressIntegrityEventEvidence(item); err != nil {
				t.Fatalf("ValidateWordPressIntegrityEventEvidence(%+v) = %v", item, err)
			}
		})
	}
}

func TestValidateWordPressIntegrityEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleWordPressIntegrityEventEvidence()
	cases := map[string]WordPressIntegrityEventEvidence{
		"outside site": func() WordPressIntegrityEventEvidence { v := base; v.ArtifactPath = "/etc/passwd"; return v }(),
		"category":     func() WordPressIntegrityEventEvidence { v := base; v.Category = "config"; return v }(),
		"attack":       func() WordPressIntegrityEventEvidence { v := base; v.AttackType = "webshell"; return v }(),
		"scope": func() WordPressIntegrityEventEvidence {
			v := base
			v.ArtifactPath = "/srv/wp/wp-content/evil.php"
			return v
		}(),
		"unknown":     func() WordPressIntegrityEventEvidence { v := base; v.Rule = "RAW_SECRET_RULE"; return v }(),
		"basis extra": func() WordPressIntegrityEventEvidence { v := base; v.Basis = "location"; return v }(),
		"bad version": func() WordPressIntegrityEventEvidence { v := base; v.WordPressVersion = "6.8\nRAW"; return v }(),
		"root site":   func() WordPressIntegrityEventEvidence { v := base; v.SiteRoot = "/"; return v }(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateWordPressIntegrityEventEvidence(item), ErrInvalidWordPressIntegrityEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}
