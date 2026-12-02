package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleSecurityBaselineEventEvidence() SecurityBaselineEventEvidence {
	return SecurityBaselineEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC),
		Category: SecurityBaselineCategorySSH, Rule: "sshd_permit_root_login",
		AttackType: "misconfig", Service: "sshd", TargetPath: "/etc/ssh/sshd_config",
	}
}

func TestValidateSecurityBaselineEventEvidenceAcceptsAllProducerRules(t *testing.T) {
	base := sampleSecurityBaselineEventEvidence()
	cases := map[string]SecurityBaselineEventEvidence{}
	for _, rule := range []string{"sshd_permit_root_login", "sshd_permit_empty_passwords", "sshd_password_auth",
		"sshd_protocol_1", "sshd_gateway_ports", "sshd_x11_forwarding", "sshd_permit_user_environment", "sshd_max_auth_tries"} {
		v := base
		v.Rule = rule
		cases[rule] = v
	}
	for _, rule := range []string{"redis_no_auth_exposed", "redis_no_auth_local", "redis_protected_mode_off", "redis_weak_password"} {
		v := base
		v.Category, v.Rule, v.Service, v.TargetPath = SecurityBaselineCategoryDatastore, rule, "redis", "/etc/redis/redis.conf"
		cases[rule] = v
	}
	for _, rule := range []string{"mysql_skip_grant_tables", "mysql_bind_all", "mysql_local_infile"} {
		v := base
		v.Category, v.Rule, v.Service, v.TargetPath = SecurityBaselineCategoryDatastore, rule, "mysql", "/etc/mysql/my.cnf"
		cases[rule] = v
	}
	for rule, target := range map[string]string{
		"shadow_world_accessible": "/etc/shadow", "passwd_world_writable": "/etc/passwd",
		"sudoers_world_accessible": "/etc/sudoers.d/tenant", "crontab_world_writable": "/etc/cron.d/tenant",
		"ssh_host_key_exposed": "/etc/ssh/ssh_host_ed25519_key", "authorized_keys_world_writable": "/home/ops/.ssh/authorized_keys",
	} {
		v := base
		v.Category, v.Rule, v.Service, v.TargetPath, v.Mode = SecurityBaselineCategoryPerms, rule, "filesystem", target, "0666"
		cases[rule] = v
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateSecurityBaselineEventEvidence(item); err != nil {
				t.Fatalf("ValidateSecurityBaselineEventEvidence(%+v) = %v", item, err)
			}
		})
	}
}

func TestValidateSecurityBaselineEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleSecurityBaselineEventEvidence()
	perms := base
	perms.Category, perms.Rule, perms.Service, perms.TargetPath, perms.Mode = SecurityBaselineCategoryPerms,
		"shadow_world_accessible", "filesystem", "/etc/shadow", "0644"
	cases := map[string]SecurityBaselineEventEvidence{
		"unknown rule":   func() SecurityBaselineEventEvidence { v := base; v.Rule = "site_inventory"; return v }(),
		"wrong service":  func() SecurityBaselineEventEvidence { v := base; v.Service = "redis"; return v }(),
		"wrong attack":   func() SecurityBaselineEventEvidence { v := base; v.AttackType = "cve"; return v }(),
		"arbitrary path": func() SecurityBaselineEventEvidence { v := base; v.TargetPath = "/tmp/sshd_config"; return v }(),
		"config mode":    func() SecurityBaselineEventEvidence { v := base; v.Mode = "0600"; return v }(),
		"safe mode":      func() SecurityBaselineEventEvidence { v := perms; v.Mode = "0640"; return v }(),
		"bad mode":       func() SecurityBaselineEventEvidence { v := perms; v.Mode = "RAW"; return v }(),
		"nested dropin": func() SecurityBaselineEventEvidence {
			v := perms
			v.Rule, v.TargetPath, v.Mode = "sudoers_world_accessible", "/etc/sudoers.d/a/b", "0644"
			return v
		}(),
		"unsafe username": func() SecurityBaselineEventEvidence {
			v := perms
			v.Rule, v.TargetPath, v.Mode = "authorized_keys_world_writable", "/home/a b/.ssh/authorized_keys", "0666"
			return v
		}(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateSecurityBaselineEventEvidence(item), ErrInvalidSecurityBaselineEventEvidence) {
				t.Fatalf("item=%+v", item)
			}
		})
	}
}
