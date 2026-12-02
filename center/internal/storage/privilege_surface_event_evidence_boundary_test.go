package storage

import (
	"errors"
	"testing"
	"time"
)

func samplePrivilegeSurfaceEventEvidence() PrivilegeSurfaceEventEvidence {
	return PrivilegeSurfaceEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC),
		Category: PrivilegeSurfaceCategorySUID, Rule: "suid_suspicious_path",
		AttackType: "suid_suspicious_path", TargetPath: "/tmp/rootbash", Mode: "4755", PathClass: "temporary",
	}
}

func TestValidatePrivilegeSurfaceEventEvidenceAcceptsProducerUnion(t *testing.T) {
	base := samplePrivilegeSurfaceEventEvidence()
	cases := map[string]PrivilegeSurfaceEventEvidence{"suid suspicious": base}
	for rule, mode := range map[string]string{"suid_shell": "4755", "suid_unexpected": "6755"} {
		v := base
		v.Rule, v.Mode, v.PathClass = rule, mode, ""
		if rule == "suid_unexpected" {
			v.AttackType = "suid_unexpected"
			v.TargetPath = "/usr/local/bin/weird"
		} else {
			v.TargetPath = "/usr/bin/bash"
		}
		cases[rule] = v
	}
	for rule, pathClass := range map[string]string{"sgid_suspicious_path": "web_root", "sgid_unexpected": ""} {
		v := base
		v.Rule, v.AttackType, v.Mode, v.PathClass = rule, "sgid_unexpected", "2755", pathClass
		if rule == "sgid_suspicious_path" {
			v.TargetPath = "/www/tool"
		} else {
			v.TargetPath = "/usr/local/bin/foo"
		}
		cases[rule] = v
	}
	for rule, pathClass := range map[string]string{"cap_dangerous": "", "cap_unexpected": "hidden_path", "cap_suspicious_path": "user_home"} {
		v := base
		v.Category, v.Rule, v.AttackType, v.Mode, v.PathClass = PrivilegeSurfaceCategoryCapability, rule, "capability_escalation", "0755", pathClass
		switch rule {
		case "cap_dangerous":
			v.TargetPath = "/usr/local/bin/helper"
			v.Capabilities = []string{"cap_net_raw", "cap_sys_admin"}
		case "cap_unexpected":
			v.TargetPath = "/opt/.cache/helper"
			v.Capabilities = []string{"cap_sys_time"}
		default:
			v.TargetPath = "/home/u/helper"
			v.Capabilities = []string{"cap_net_raw"}
		}
		cases[rule] = v
	}
	for rule, commandClass := range map[string]string{"sudo_nopasswd_all": "all", "sudo_nopasswd_primitive": "interpreter"} {
		v := base
		v.Category, v.Rule, v.AttackType, v.TargetPath = PrivilegeSurfaceCategorySudo, rule, "sudo_privilege_escalation", "/etc/sudoers.d/ops"
		v.Mode, v.PathClass, v.SubjectClass, v.CommandClass, v.SourceLine = "", "", "group", commandClass, 17
		cases[rule] = v
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePrivilegeSurfaceEventEvidence(item); err != nil {
				t.Fatalf("item=%+v err=%v", item, err)
			}
		})
	}
}

func TestValidatePrivilegeSurfaceEventEvidenceRejectsMixedAndUnsafeShapes(t *testing.T) {
	base := samplePrivilegeSurfaceEventEvidence()
	capItem := base
	capItem.Category, capItem.Rule, capItem.AttackType, capItem.Mode, capItem.PathClass = PrivilegeSurfaceCategoryCapability, "cap_dangerous", "capability_escalation", "0755", ""
	capItem.TargetPath = "/usr/local/bin/helper"
	capItem.Capabilities = []string{"cap_setuid", "cap_sys_admin"}
	sudoItem := base
	sudoItem.Category, sudoItem.Rule, sudoItem.AttackType, sudoItem.TargetPath = PrivilegeSurfaceCategorySudo, "sudo_nopasswd_all", "sudo_privilege_escalation", "/etc/sudoers"
	sudoItem.Mode, sudoItem.PathClass, sudoItem.SubjectClass, sudoItem.CommandClass, sudoItem.SourceLine = "", "", "user", "all", 9
	cases := map[string]PrivilegeSurfaceEventEvidence{
		"unknown rule":       func() PrivilegeSurfaceEventEvidence { v := base; v.Rule = "raw_policy"; return v }(),
		"relative path":      func() PrivilegeSurfaceEventEvidence { v := base; v.TargetPath = "tmp/rootbash"; return v }(),
		"suid missing bit":   func() PrivilegeSurfaceEventEvidence { v := base; v.Mode = "0755"; return v }(),
		"suid class absent":  func() PrivilegeSurfaceEventEvidence { v := base; v.PathClass = ""; return v }(),
		"unknown path class": func() PrivilegeSurfaceEventEvidence { v := base; v.PathClass = "RAW_SECRET"; return v }(),
		"wrong path class":   func() PrivilegeSurfaceEventEvidence { v := base; v.PathClass = "web_root"; return v }(),
		"cap duplicate": func() PrivilegeSurfaceEventEvidence {
			v := capItem
			v.Capabilities = []string{"cap_setuid", "cap_setuid"}
			return v
		}(),
		"cap bad token": func() PrivilegeSurfaceEventEvidence {
			v := capItem
			v.Capabilities = []string{"cap_setuid;secret"}
			return v
		}(),
		"dangerous benign only": func() PrivilegeSurfaceEventEvidence {
			v := capItem
			v.Capabilities = []string{"cap_net_raw"}
			return v
		}(),
		"unexpected dangerous": func() PrivilegeSurfaceEventEvidence {
			v := capItem
			v.Rule = "cap_unexpected"
			return v
		}(),
		"sudo wrong class":  func() PrivilegeSurfaceEventEvidence { v := sudoItem; v.CommandClass = "shell"; return v }(),
		"sudo raw subject":  func() PrivilegeSurfaceEventEvidence { v := sudoItem; v.SubjectClass = "alice"; return v }(),
		"sudo mode smuggle": func() PrivilegeSurfaceEventEvidence { v := sudoItem; v.Mode = "0440"; return v }(),
		"sudo huge line":    func() PrivilegeSurfaceEventEvidence { v := sudoItem; v.SourceLine = 262145; return v }(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidatePrivilegeSurfaceEventEvidence(item), ErrInvalidPrivilegeSurfaceEventEvidence) {
				t.Fatalf("item=%+v", item)
			}
		})
	}
}
