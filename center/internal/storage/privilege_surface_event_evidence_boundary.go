package storage

import (
	"errors"
	"strconv"
	"strings"
)

var ErrInvalidPrivilegeSurfaceEventEvidence = errors.New("invalid privilege surface event evidence")

type privilegeSurfaceRuleIdentity struct {
	category   string
	attackType string
}

var privilegeSurfaceRuleIdentities = map[string]privilegeSurfaceRuleIdentity{
	"suid_suspicious_path":    {PrivilegeSurfaceCategorySUID, "suid_suspicious_path"},
	"suid_shell":              {PrivilegeSurfaceCategorySUID, "suid_suspicious_path"},
	"suid_unexpected":         {PrivilegeSurfaceCategorySUID, "suid_unexpected"},
	"sgid_suspicious_path":    {PrivilegeSurfaceCategorySUID, "sgid_unexpected"},
	"sgid_unexpected":         {PrivilegeSurfaceCategorySUID, "sgid_unexpected"},
	"cap_dangerous":           {PrivilegeSurfaceCategoryCapability, "capability_escalation"},
	"cap_unexpected":          {PrivilegeSurfaceCategoryCapability, "capability_escalation"},
	"cap_suspicious_path":     {PrivilegeSurfaceCategoryCapability, "capability_escalation"},
	"sudo_nopasswd_all":       {PrivilegeSurfaceCategorySudo, "sudo_privilege_escalation"},
	"sudo_nopasswd_primitive": {PrivilegeSurfaceCategorySudo, "sudo_privilege_escalation"},
}

var privilegeSurfaceSubjectClasses = map[string]struct{}{
	"user": {}, "group": {}, "netgroup": {}, "all": {}, "alias": {}, "list": {},
}

var privilegeSurfaceCommandClasses = map[string]struct{}{
	"all": {}, "directory": {}, "command_glob": {}, "shell": {}, "interpreter": {},
	"command": {}, "editor": {}, "service": {}, "container": {}, "package": {},
	"archive": {}, "mount": {}, "file_write": {},
}

var privilegeSurfaceDangerousCapabilities = map[string]struct{}{
	"cap_setuid": {}, "cap_setgid": {}, "cap_setfcap": {}, "cap_setpcap": {},
	"cap_dac_override": {}, "cap_dac_read_search": {}, "cap_fowner": {}, "cap_chown": {},
	"cap_mknod": {}, "cap_sys_admin": {}, "cap_sys_module": {}, "cap_sys_ptrace": {},
	"cap_sys_rawio": {}, "cap_sys_boot": {}, "cap_bpf": {}, "cap_perfmon": {},
	"cap_syslog": {}, "cap_net_admin": {}, "cap_mac_admin": {}, "cap_mac_override": {},
	"cap_audit_control": {}, "cap_linux_immutable": {}, "cap_checkpoint_restore": {},
}

var privilegeSurfaceBenignCapabilities = map[string]struct{}{
	"cap_net_raw": {}, "cap_net_bind_service": {}, "cap_net_broadcast": {}, "cap_ipc_lock": {},
	"cap_wake_alarm": {}, "cap_audit_write": {}, "cap_sys_nice": {},
}

func ValidatePrivilegeSurfaceEventEvidence(item PrivilegeSurfaceEventEvidence) error {
	identity, ok := privilegeSurfaceRuleIdentities[item.Rule]
	if !ok || !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		item.Category != identity.category || item.AttackType != identity.attackType ||
		!validFIMPath(item.TargetPath) {
		return ErrInvalidPrivilegeSurfaceEventEvidence
	}

	valid := false
	switch item.Category {
	case PrivilegeSurfaceCategorySUID:
		valid = validPrivilegeSurfaceSUID(item)
	case PrivilegeSurfaceCategoryCapability:
		valid = validPrivilegeSurfaceCapability(item)
	case PrivilegeSurfaceCategorySudo:
		valid = validPrivilegeSurfaceSudo(item)
	}
	if !valid {
		return ErrInvalidPrivilegeSurfaceEventEvidence
	}
	return nil
}

func validPrivilegeSurfaceSUID(item PrivilegeSurfaceEventEvidence) bool {
	if len(item.Capabilities) != 0 || item.SubjectClass != "" || item.CommandClass != "" ||
		item.SourceLine != 0 || !validPrivilegeSurfaceMode(item.Mode) {
		return false
	}
	mode, err := strconv.ParseUint(item.Mode, 8, 16)
	if err != nil {
		return false
	}
	setuid, setgid := mode&0o4000 != 0, mode&0o2000 != 0
	expectedPathClass := privilegeSurfacePathClass(item.TargetPath)
	switch item.Rule {
	case "suid_suspicious_path":
		return setuid && expectedPathClass != "" && item.PathClass == expectedPathClass
	case "suid_shell", "suid_unexpected":
		return setuid && expectedPathClass == "" && item.PathClass == ""
	case "sgid_suspicious_path":
		return !setuid && setgid && expectedPathClass != "" && item.PathClass == expectedPathClass
	case "sgid_unexpected":
		return !setuid && setgid && expectedPathClass == "" && item.PathClass == ""
	default:
		return false
	}
}

func validPrivilegeSurfaceCapability(item PrivilegeSurfaceEventEvidence) bool {
	if !validPrivilegeSurfaceMode(item.Mode) || item.SubjectClass != "" || item.CommandClass != "" ||
		item.SourceLine != 0 || !validPrivilegeSurfaceCapabilities(item.Capabilities) {
		return false
	}
	dangerous, unexpected := 0, 0
	for _, capability := range item.Capabilities {
		if _, ok := privilegeSurfaceDangerousCapabilities[capability]; ok {
			dangerous++
			continue
		}
		if _, ok := privilegeSurfaceBenignCapabilities[capability]; !ok {
			unexpected++
		}
	}
	expectedPathClass := privilegeSurfacePathClass(item.TargetPath)
	switch item.Rule {
	case "cap_suspicious_path":
		return dangerous == 0 && unexpected == 0 && expectedPathClass != "" && item.PathClass == expectedPathClass
	case "cap_dangerous":
		return dangerous > 0 && item.PathClass == expectedPathClass
	case "cap_unexpected":
		return dangerous == 0 && unexpected > 0 && item.PathClass == expectedPathClass
	default:
		return false
	}
}

func validPrivilegeSurfaceSudo(item PrivilegeSurfaceEventEvidence) bool {
	if item.Mode != "" || item.PathClass != "" || len(item.Capabilities) != 0 ||
		item.SourceLine < 1 || item.SourceLine > 262144 {
		return false
	}
	if _, ok := privilegeSurfaceSubjectClasses[item.SubjectClass]; !ok {
		return false
	}
	if _, ok := privilegeSurfaceCommandClasses[item.CommandClass]; !ok {
		return false
	}
	if item.Rule == "sudo_nopasswd_all" {
		return item.CommandClass == "all"
	}
	return item.Rule == "sudo_nopasswd_primitive" && item.CommandClass != "all"
}

func validPrivilegeSurfaceMode(value string) bool {
	if len(value) != 4 {
		return false
	}
	_, err := strconv.ParseUint(value, 8, 16)
	return err == nil
}

func privilegeSurfacePathClass(target string) string {
	for _, item := range []struct {
		prefix string
		class  string
	}{
		{"/tmp", "temporary"}, {"/var/tmp", "temporary"},
		{"/dev/shm", "shared_memory"}, {"/home", "user_home"},
		{"/root", "root_home"}, {"/www", "web_root"},
		{"/var/www", "web_root"}, {"/srv/www", "web_root"},
		{"/mnt", "mounted_filesystem"}, {"/media", "removable_media"},
	} {
		if target == item.prefix || strings.HasPrefix(target, item.prefix+"/") {
			return item.class
		}
	}
	for _, segment := range strings.Split(target, "/") {
		if len(segment) > 1 && segment[0] == '.' && segment != ".." {
			return "hidden_path"
		}
	}
	return ""
}

func validPrivilegeSurfaceCapabilities(values []string) bool {
	if len(values) < 1 || len(values) > 64 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if len(value) < 5 || len(value) > 32 || !strings.HasPrefix(value, "cap_") {
			return false
		}
		if _, ok := seen[value]; ok {
			return false
		}
		for _, c := range value[4:] {
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
				continue
			}
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}
