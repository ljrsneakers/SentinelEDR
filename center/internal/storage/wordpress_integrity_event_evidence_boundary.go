package storage

import (
	"errors"
	"path"
	"strings"
)

var ErrInvalidWordPressIntegrityEventEvidence = errors.New("invalid wordpress integrity event evidence")

type wordPressIntegrityRuleIdentity struct {
	category   string
	attackType string
}

var wordPressIntegrityRuleIdentities = map[string]wordPressIntegrityRuleIdentity{
	"core_injection":            {WordPressIntegrityCategoryCore, "backdoor"},
	"core_known_ioc":            {WordPressIntegrityCategoryCore, "backdoor"},
	"core_root_php":             {WordPressIntegrityCategoryCore, "webshell"},
	"uploads_php":               {WordPressIntegrityCategoryContent, "webshell"},
	"uploads_disguised":         {WordPressIntegrityCategoryContent, "webshell"},
	"uploads_htaccess_exec":     {WordPressIntegrityCategoryContent, "webshell"},
	"muplugin_backdoor":         {WordPressIntegrityCategoryExtension, "backdoor"},
	"dropin_backdoor":           {WordPressIntegrityCategoryExtension, "backdoor"},
	"theme_functions_injection": {WordPressIntegrityCategoryExtension, "webshell"},
	"hidden_admin_code":         {WordPressIntegrityCategoryExtension, "rogue_account"},
	"config_backup_exposed":     {WordPressIntegrityCategoryConfig, "config_exposure"},
	"config_injection":          {WordPressIntegrityCategoryConfig, "backdoor"},
	"config_debug_enabled":      {WordPressIntegrityCategoryConfig, "config_exposure"},
	"config_file_edit_allowed":  {WordPressIntegrityCategoryConfig, "config_exposure"},
	"debug_log_present":         {WordPressIntegrityCategoryConfig, "config_exposure"},
}

var wordPressKnownCoreIOCNames = map[string]struct{}{
	"class.wp.php": {}, "wp-cache.php": {}, "wp-conf.php": {}, "wp-feed.php": {}, "wp-tmp.php": {}, "wp-vcd.php": {},
}

var wordPressDropInNames = map[string]struct{}{
	"object-cache.php": {}, "advanced-cache.php": {}, "db.php": {}, "sunrise.php": {},
	"maintenance.php": {}, "wp-cache-config.php": {},
}

var wordPressConfigBackupNames = map[string]struct{}{
	"wp-config.php.bak": {}, "wp-config.php~": {}, "wp-config.php.save": {}, "wp-config.php.old": {},
	"wp-config.php.orig": {}, "wp-config.php.swp": {}, ".wp-config.php.swp": {}, "wp-config.php.txt": {},
	"wp-config.txt": {}, "wp-config.php.1": {}, "wp-config.php.dist~": {}, "wp-config-backup.php": {},
	"wp-config.bak": {}, "wp-config.old": {}, "wp-config.php.disabled": {},
}

func ValidateWordPressIntegrityEventEvidence(item WordPressIntegrityEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		!validFIMPath(item.SiteRoot) || item.SiteRoot == "/" || !validFIMPath(item.ArtifactPath) ||
		!wordPressPathWithin(item.SiteRoot, item.ArtifactPath) ||
		(item.WordPressVersion != "" && !validCMSCoreVersion(item.WordPressVersion)) {
		return ErrInvalidWordPressIntegrityEventEvidence
	}
	identity, ok := wordPressIntegrityRuleIdentities[item.Rule]
	if !ok || item.Category != identity.category || item.AttackType != identity.attackType ||
		!validWordPressArtifactForRule(item.Rule, item.SiteRoot, item.ArtifactPath) {
		return ErrInvalidWordPressIntegrityEventEvidence
	}
	if item.Rule == "uploads_php" {
		if item.Basis != WordPressIntegrityBasisLocation && item.Basis != WordPressIntegrityBasisLocationContent {
			return ErrInvalidWordPressIntegrityEventEvidence
		}
	} else if item.Basis != "" {
		return ErrInvalidWordPressIntegrityEventEvidence
	}
	return nil
}

func wordPressPathWithin(root, target string) bool {
	return target != root && strings.HasPrefix(target, root+"/")
}

func validWordPressArtifactForRule(rule, root, target string) bool {
	rel := strings.TrimPrefix(target, root+"/")
	switch rule {
	case "core_injection":
		return (strings.HasPrefix(rel, "wp-admin/") || strings.HasPrefix(rel, "wp-includes/")) && wordPressPHPFile(rel)
	case "core_known_ioc":
		_, ok := wordPressKnownCoreIOCNames[strings.ToLower(path.Base(rel))]
		return ok && path.Dir(rel) == "wp-includes"
	case "core_root_php":
		return !strings.Contains(rel, "/") && wordPressPHPFile(rel) && rel != "wp-config.php"
	case "uploads_php":
		return wordPressMediaPath(rel) && wordPressPHPFile(rel)
	case "uploads_disguised":
		lower := strings.ToLower(path.Base(rel))
		return wordPressMediaPath(rel) && !wordPressPHPFile(rel) && wordPressDisguisedPHPName(lower)
	case "uploads_htaccess_exec":
		return wordPressMediaPath(rel) && strings.EqualFold(path.Base(rel), ".htaccess")
	case "muplugin_backdoor":
		return strings.HasPrefix(rel, "wp-content/mu-plugins/") && wordPressPHPFile(rel)
	case "dropin_backdoor":
		_, ok := wordPressDropInNames[strings.ToLower(path.Base(rel))]
		return ok && path.Dir(rel) == "wp-content"
	case "theme_functions_injection":
		return strings.HasPrefix(rel, "wp-content/themes/") && strings.EqualFold(path.Base(rel), "functions.php")
	case "hidden_admin_code":
		return validWordPressHiddenAdminPath(rel)
	case "config_backup_exposed":
		_, ok := wordPressConfigBackupNames[path.Base(rel)]
		return ok && !strings.Contains(rel, "/")
	case "config_injection", "config_debug_enabled", "config_file_edit_allowed":
		return rel == "wp-config.php"
	case "debug_log_present":
		return rel == "wp-content/debug.log"
	default:
		return false
	}
}

func wordPressPHPFile(value string) bool {
	switch strings.ToLower(path.Ext(value)) {
	case ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".pht", ".phps":
		return true
	default:
		return false
	}
}

// wordPressDisguisedPHPTokens 与 Agent wordpress uplPHPTokens（M4.417a）及 0107 View 的
// php_token 集合同步：任一 PHP 系扩展后紧跟另一个扩展即为伪装双扩展名。
var wordPressDisguisedPHPTokens = []string{
	".php.", ".php3.", ".php4.", ".php5.", ".php7.", ".phtml.", ".phar.", ".pht.", ".phps.",
}

func wordPressDisguisedPHPName(lower string) bool {
	for _, token := range wordPressDisguisedPHPTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func wordPressMediaPath(rel string) bool {
	return strings.HasPrefix(rel, "wp-content/uploads/") || strings.HasPrefix(rel, "wp-content/blogs.dir/")
}

func validWordPressHiddenAdminPath(rel string) bool {
	if strings.HasPrefix(rel, "wp-content/mu-plugins/") && wordPressPHPFile(rel) {
		return true
	}
	if strings.HasPrefix(rel, "wp-content/themes/") && strings.EqualFold(path.Base(rel), "functions.php") {
		return true
	}
	if strings.HasPrefix(rel, "wp-content/plugins/") && wordPressPHPFile(rel) {
		pluginRel := strings.TrimPrefix(rel, "wp-content/plugins/")
		return strings.Count(pluginRel, "/") <= 1
	}
	_, ok := wordPressDropInNames[strings.ToLower(path.Base(rel))]
	return ok && path.Dir(rel) == "wp-content"
}
