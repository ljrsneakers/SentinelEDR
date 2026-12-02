package storage

import (
	"errors"
	"path"
	"strings"
)

var ErrInvalidEyouCMSIntegrityEventEvidence = errors.New("invalid eyoucms integrity event evidence")

type eyouCMSIntegrityRuleIdentity struct {
	category   string
	attackType string
}

var eyouCMSIntegrityRuleIdentities = map[string]eyouCMSIntegrityRuleIdentity{
	"ey_core_injection":        {EyouCMSIntegrityCategoryCore, "backdoor"},
	"ey_root_php":              {EyouCMSIntegrityCategoryCore, "webshell"},
	"ey_installer_present":     {EyouCMSIntegrityCategoryCore, "config_exposure"},
	"ey_uploads_php":           {EyouCMSIntegrityCategoryContent, "webshell"},
	"ey_uploads_disguised":     {EyouCMSIntegrityCategoryContent, "webshell"},
	"ey_uploads_htaccess_exec": {EyouCMSIntegrityCategoryContent, "webshell"},
	"ey_weapp_backdoor":        {EyouCMSIntegrityCategoryExtension, "backdoor"},
	"ey_runtime_backdoor":      {EyouCMSIntegrityCategoryExtension, "backdoor"},
	"ey_app_hook_injection":    {EyouCMSIntegrityCategoryExtension, "webshell"},
	"ey_template_php":          {EyouCMSIntegrityCategoryExtension, "webshell"},
	"ey_config_backup_exposed": {EyouCMSIntegrityCategoryConfig, "config_exposure"},
	"ey_config_injection":      {EyouCMSIntegrityCategoryConfig, "backdoor"},
	"ey_sql_backup_exposed":    {EyouCMSIntegrityCategoryConfig, "config_exposure"},
	"ey_debug_enabled":         {EyouCMSIntegrityCategoryConfig, "config_exposure"},
}

var eyouCMSConfigBackupNames = map[string]struct{}{
	"config.php.bak": {}, "config.php.bak.php": {}, "config.php.old": {}, "database.bak": {},
	"database.php.bak": {}, "database.php.old": {}, "database.php.orig": {}, "database.php.save": {},
	"database.php.swp": {}, "database.php.txt": {}, "database.php~": {},
}

var eyouCMSDumpExtensions = map[string]struct{}{
	".sql": {}, ".gz": {}, ".zip": {}, ".tar": {}, ".bak": {},
}

func ValidateEyouCMSIntegrityEventEvidence(item EyouCMSIntegrityEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		!validFIMPath(item.SiteRoot) || item.SiteRoot == "/" || !validFIMPath(item.ArtifactPath) ||
		!eyouCMSPathWithin(item.SiteRoot, item.ArtifactPath) ||
		(item.EyouCMSVersion != "" && !validCMSCoreVersion(item.EyouCMSVersion)) {
		return ErrInvalidEyouCMSIntegrityEventEvidence
	}
	identity, ok := eyouCMSIntegrityRuleIdentities[item.Rule]
	if !ok || item.Category != identity.category || item.AttackType != identity.attackType ||
		!validEyouCMSArtifactForRule(item.Rule, item.SiteRoot, item.ArtifactPath) {
		return ErrInvalidEyouCMSIntegrityEventEvidence
	}
	if item.Rule == "ey_debug_enabled" {
		if item.AppTraceEnabled == nil {
			return ErrInvalidEyouCMSIntegrityEventEvidence
		}
	} else if item.AppTraceEnabled != nil {
		return ErrInvalidEyouCMSIntegrityEventEvidence
	}
	return nil
}

func eyouCMSPathWithin(root, target string) bool {
	return target != root && strings.HasPrefix(target, root+"/")
}

func validEyouCMSArtifactForRule(rule, root, target string) bool {
	rel := strings.TrimPrefix(target, root+"/")
	switch rule {
	case "ey_core_injection":
		return strings.HasPrefix(rel, "core/") && eyouCMSExecutablePHP(rel)
	case "ey_root_php":
		base := strings.ToLower(path.Base(rel))
		return !strings.Contains(rel, "/") && eyouCMSExecutablePHP(rel) &&
			base != "index.php" && base != "login.php" && base != "admin.php"
	case "ey_installer_present":
		return rel == "install" || rel == "install/index.php"
	case "ey_uploads_php":
		return eyouCMSStaticPath(rel) && eyouCMSExecutablePHP(rel)
	case "ey_uploads_disguised":
		return eyouCMSStaticPath(rel) && !eyouCMSExecutablePHP(rel) && validEyouCMSDisguisedName(path.Base(rel))
	case "ey_uploads_htaccess_exec":
		return eyouCMSStaticPath(rel) && strings.EqualFold(path.Base(rel), ".htaccess")
	case "ey_weapp_backdoor":
		return (strings.HasPrefix(rel, "weapp/") || strings.HasPrefix(rel, "data/weapp/") ||
			strings.HasPrefix(rel, "application/plugins/")) && eyouCMSExecutablePHP(rel)
	case "ey_runtime_backdoor":
		return strings.HasPrefix(rel, "data/runtime/") && eyouCMSExecutablePHP(rel)
	case "ey_app_hook_injection":
		return rel == "application/common.php" || rel == "application/tags.php" ||
			rel == "application/function.php" || rel == "extend/function.php"
	case "ey_template_php":
		ext := strings.ToLower(path.Ext(rel))
		return strings.HasPrefix(rel, "template/") && (ext == ".htm" || ext == ".html")
	case "ey_config_backup_exposed":
		_, ok := eyouCMSConfigBackupNames[path.Base(rel)]
		return ok && path.Dir(rel) == "application"
	case "ey_config_injection":
		return rel == "application/database.php" || rel == "application/config.php"
	case "ey_sql_backup_exposed":
		_, ok := eyouCMSDumpExtensions[strings.ToLower(path.Ext(rel))]
		return ok && (strings.HasPrefix(rel, "data/sqldata/") || strings.HasPrefix(rel, "data/backup/"))
	case "ey_debug_enabled":
		return rel == "application/config.php"
	default:
		return false
	}
}

// eyouCMSExecutablePHP 复刻 M4.421a 采集器 isPHPFile：先去掉末尾任意个点或空格再判定扩展名，
// shell.php.、c.php 、b.php... 在 Apache mod_mime 与丢弃末尾点的文件系统上按 PHP 执行；
// photo.jpg.、x.php.jpg 不受影响。与 0107 View 的 `\.(php|…|phps)[. ]*$` 同口径。
// eyouCMSPHPFile 本身不裁剪，因为 validEyouCMSDisguisedName 按分段复用它。
func eyouCMSExecutablePHP(rel string) bool {
	return eyouCMSPHPFile(strings.TrimRight(rel, ". "))
}

func eyouCMSPHPFile(value string) bool {
	switch strings.ToLower(path.Ext(value)) {
	case ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".pht", ".phps":
		return true
	default:
		return false
	}
}

func eyouCMSStaticPath(rel string) bool {
	return strings.HasPrefix(rel, "uploads/") || strings.HasPrefix(rel, "public/static/") ||
		strings.HasPrefix(rel, "public/upload/") || strings.HasPrefix(rel, "public/uploads/")
}

func validEyouCMSDisguisedName(value string) bool {
	parts := strings.Split(strings.ToLower(value), ".")
	if len(parts) < 3 || parts[len(parts)-1] == "" || eyouCMSPHPFile("x."+parts[len(parts)-1]) {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		if eyouCMSPHPFile("x." + part) {
			return true
		}
	}
	return false
}
