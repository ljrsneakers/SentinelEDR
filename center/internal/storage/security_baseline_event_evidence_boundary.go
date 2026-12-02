package storage

import (
	"errors"
	"strconv"
	"strings"
)

var ErrInvalidSecurityBaselineEventEvidence = errors.New("invalid security baseline event evidence")

type securityBaselineRuleIdentity struct {
	category string
	service  string
}

var securityBaselineRuleIdentities = map[string]securityBaselineRuleIdentity{
	"sshd_permit_root_login":         {SecurityBaselineCategorySSH, "sshd"},
	"sshd_permit_empty_passwords":    {SecurityBaselineCategorySSH, "sshd"},
	"sshd_password_auth":             {SecurityBaselineCategorySSH, "sshd"},
	"sshd_protocol_1":                {SecurityBaselineCategorySSH, "sshd"},
	"sshd_gateway_ports":             {SecurityBaselineCategorySSH, "sshd"},
	"sshd_x11_forwarding":            {SecurityBaselineCategorySSH, "sshd"},
	"sshd_permit_user_environment":   {SecurityBaselineCategorySSH, "sshd"},
	"sshd_max_auth_tries":            {SecurityBaselineCategorySSH, "sshd"},
	"redis_no_auth_exposed":          {SecurityBaselineCategoryDatastore, "redis"},
	"redis_no_auth_local":            {SecurityBaselineCategoryDatastore, "redis"},
	"redis_protected_mode_off":       {SecurityBaselineCategoryDatastore, "redis"},
	"redis_weak_password":            {SecurityBaselineCategoryDatastore, "redis"},
	"mysql_skip_grant_tables":        {SecurityBaselineCategoryDatastore, "mysql"},
	"mysql_bind_all":                 {SecurityBaselineCategoryDatastore, "mysql"},
	"mysql_local_infile":             {SecurityBaselineCategoryDatastore, "mysql"},
	"shadow_world_accessible":        {SecurityBaselineCategoryPerms, "filesystem"},
	"passwd_world_writable":          {SecurityBaselineCategoryPerms, "filesystem"},
	"sudoers_world_accessible":       {SecurityBaselineCategoryPerms, "filesystem"},
	"crontab_world_writable":         {SecurityBaselineCategoryPerms, "filesystem"},
	"ssh_host_key_exposed":           {SecurityBaselineCategoryPerms, "filesystem"},
	"authorized_keys_world_writable": {SecurityBaselineCategoryPerms, "filesystem"},
}

var securityBaselineRedisPaths = map[string]struct{}{
	"/etc/redis/redis.conf": {}, "/etc/redis.conf": {},
}

var securityBaselineMySQLPaths = map[string]struct{}{
	"/etc/mysql/my.cnf": {}, "/etc/my.cnf": {}, "/etc/mysql/mysql.conf.d/mysqld.cnf": {},
}

func ValidateSecurityBaselineEventEvidence(item SecurityBaselineEventEvidence) error {
	identity, ok := securityBaselineRuleIdentities[item.Rule]
	if !ok || !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		item.Category != identity.category || item.Service != identity.service ||
		item.AttackType != "misconfig" || !validFIMPath(item.TargetPath) ||
		!validSecurityBaselineTarget(item.Rule, item.TargetPath) {
		return ErrInvalidSecurityBaselineEventEvidence
	}
	if item.Category == SecurityBaselineCategoryPerms {
		if !validSecurityBaselineMode(item.Rule, item.Mode) {
			return ErrInvalidSecurityBaselineEventEvidence
		}
	} else if item.Mode != "" {
		return ErrInvalidSecurityBaselineEventEvidence
	}
	return nil
}

func validSecurityBaselineTarget(rule, target string) bool {
	switch {
	case strings.HasPrefix(rule, "sshd_"):
		return target == "/etc/ssh/sshd_config"
	case strings.HasPrefix(rule, "redis_"):
		_, ok := securityBaselineRedisPaths[target]
		return ok
	case strings.HasPrefix(rule, "mysql_"):
		_, ok := securityBaselineMySQLPaths[target]
		return ok
	}
	switch rule {
	case "shadow_world_accessible":
		return target == "/etc/shadow" || target == "/etc/gshadow" ||
			target == "/etc/shadow-" || target == "/etc/gshadow-"
	case "passwd_world_writable":
		return target == "/etc/passwd" || target == "/etc/group"
	case "sudoers_world_accessible":
		return target == "/etc/sudoers" || securityBaselineDirectChild(target, "/etc/sudoers.d/")
	case "crontab_world_writable":
		return target == "/etc/crontab" || securityBaselineDirectChild(target, "/etc/cron.d/")
	case "ssh_host_key_exposed":
		name := strings.TrimPrefix(target, "/etc/ssh/")
		return name != target && strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key") &&
			validSecurityBaselineSegment(name)
	case "authorized_keys_world_writable":
		if target == "/root/.ssh/authorized_keys" {
			return true
		}
		parts := strings.Split(strings.TrimPrefix(target, "/home/"), "/")
		return len(parts) == 3 && validSecurityBaselineSegment(parts[0]) &&
			parts[1] == ".ssh" && parts[2] == "authorized_keys"
	default:
		return false
	}
}

func securityBaselineDirectChild(target, prefix string) bool {
	name := strings.TrimPrefix(target, prefix)
	return name != target && validSecurityBaselineSegment(name)
}

// validSecurityBaselineSegment 与 0107 后 View 四处路径段正则 `^[A-Za-z0-9._+~@-]{1,255}$` 同口径；
// ~ 与 @ 覆盖 drop-in 备份名与带域后缀的家目录用户名。
func validSecurityBaselineSegment(value string) bool {
	if value == "" || value == "." || value == ".." || len(value) > 255 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+' ||
			c == '~' || c == '@' {
			continue
		}
		return false
	}
	return true
}

func validSecurityBaselineMode(rule, value string) bool {
	if len(value) != 4 {
		return false
	}
	parsed, err := strconv.ParseUint(value, 8, 16)
	if err != nil || parsed > 0o777 {
		return false
	}
	switch rule {
	case "shadow_world_accessible", "sudoers_world_accessible":
		return parsed&0o006 != 0
	case "passwd_world_writable", "crontab_world_writable", "authorized_keys_world_writable":
		return parsed&0o002 != 0
	case "ssh_host_key_exposed":
		return parsed&0o026 != 0
	default:
		return false
	}
}
