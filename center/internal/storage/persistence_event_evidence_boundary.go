package storage

import (
	"errors"
	"path"
	"strings"
)

const MaxPersistenceLineNumber = 1_048_577

var ErrInvalidPersistenceEventEvidence = errors.New("invalid persistence event evidence")

type persistenceRuleIdentity struct {
	category   string
	attackType string
}

var persistenceRuleIdentities = map[string]persistenceRuleIdentity{
	"rogue_uid0":          {PersistenceCategoryAccount, "rogue_account"},
	"empty_password":      {PersistenceCategoryAccount, "empty_password_account"},
	"ld_so_preload":       {PersistenceCategoryPreload, "ld_preload"},
	"ld_preload_env":      {PersistenceCategoryPreload, "ld_preload"},
	"cron_command":        {PersistenceCategorySchedule, "cron_persistence"},
	"cron_script_command": {PersistenceCategorySchedule, "cron_persistence"},
	"systemd_exec":        {PersistenceCategorySchedule, "systemd_persistence"},
	"rc_local_command":    {PersistenceCategoryStartup, "boot_persistence"},
	"shell_init_command":  {PersistenceCategoryStartup, "profile_persistence"},
}

var persistenceSignals = map[string]struct{}{
	"reverse shell via /dev/tcp":                      {},
	"netcat reverse shell (-e)":                       {},
	"mkfifo/netcat reverse shell":                     {},
	"interactive shell redirected to a socket":        {},
	"download piped into a shell":                     {},
	"download executed via command substitution/eval": {},
	"base64-decoded body piped into a shell":          {},
	"inline scripting-language reverse shell":         {},
}

func ValidatePersistenceEventEvidence(item PersistenceEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) || !validFIMPath(item.FilePath) {
		return ErrInvalidPersistenceEventEvidence
	}
	identity, ok := persistenceRuleIdentities[item.Rule]
	if !ok || item.Category != identity.category || item.AttackType != identity.attackType ||
		!validPersistencePathForRule(item.Rule, item.FilePath) {
		return ErrInvalidPersistenceEventEvidence
	}
	switch item.Rule {
	case "rogue_uid0", "empty_password":
		if !validPersistenceAccount(item.Account) || item.LineNumber != nil || item.Signal != "" || item.LibraryCount != nil {
			return ErrInvalidPersistenceEventEvidence
		}
	case "ld_so_preload":
		if item.Account != "" || item.LineNumber != nil || item.Signal != "" || item.LibraryCount == nil ||
			*item.LibraryCount < 1 || *item.LibraryCount > maxFIMSafeInteger {
			return ErrInvalidPersistenceEventEvidence
		}
	case "ld_preload_env":
		if item.Account != "" || item.LineNumber != nil || item.Signal != "" || item.LibraryCount != nil {
			return ErrInvalidPersistenceEventEvidence
		}
	default:
		_, signalOK := persistenceSignals[item.Signal]
		if item.Account != "" || item.LibraryCount != nil || item.LineNumber == nil ||
			*item.LineNumber < 1 || *item.LineNumber > MaxPersistenceLineNumber || !signalOK {
			return ErrInvalidPersistenceEventEvidence
		}
	}
	return nil
}

func validPersistenceAccount(value string) bool {
	// 与 0107 后 View 的 `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$` 逐字同口径（与 0060 一致）：
	// 可选结尾 $ 之外的主体为 1..127 字节，首字节为大小写字母、数字或下划线，其后只允许
	// 大小写字母、数字、下划线、点与连字符。Root、1backdoor 一类反取证命名因此可读。
	body := value
	if len(body) > 1 && body[len(body)-1] == '$' {
		body = body[:len(body)-1]
	}
	if body == "" || len(body) > 127 {
		return false
	}
	for index := 0; index < len(body); index++ {
		char := body[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' ||
			(char == '.' || char == '-') && index > 0 {
			continue
		}
		return false
	}
	return true
}

func validPersistencePathForRule(rule, value string) bool {
	switch rule {
	case "rogue_uid0":
		return value == "/etc/passwd"
	case "empty_password":
		return value == "/etc/shadow"
	case "ld_so_preload":
		return value == "/etc/ld.so.preload"
	case "ld_preload_env":
		return value == "/etc/environment"
	case "cron_command":
		return value == "/etc/crontab" || pathWithinPersistenceRoot(value, "/etc/cron.d") ||
			pathWithinPersistenceRoot(value, "/var/spool/cron")
	case "cron_script_command":
		for _, root := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
			if pathWithinPersistenceRoot(value, root) {
				return true
			}
		}
		return false
	case "systemd_exec":
		if path.Dir(value) == "/etc/systemd/system" {
			return strings.HasSuffix(value, ".service") || strings.HasSuffix(value, ".socket") || strings.HasSuffix(value, ".timer")
		}
		return strings.HasPrefix(path.Dir(value), "/etc/systemd/system/") && strings.HasSuffix(path.Dir(value), ".d") && strings.HasSuffix(value, ".conf")
	case "rc_local_command":
		return value == "/etc/rc.local" || value == "/etc/rc.d/rc.local"
	case "shell_init_command":
		return value == "/etc/profile" || value == "/etc/bash.bashrc" ||
			path.Dir(value) == "/etc/profile.d" && strings.HasSuffix(value, ".sh")
	default:
		return false
	}
}

func pathWithinPersistenceRoot(value, root string) bool {
	return value != root && strings.HasPrefix(value, root+"/")
}
