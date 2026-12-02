package storage

import (
	"errors"
	"path"
	"strconv"
	"strings"
)

const MaxSSHResidencyKeyCount = 200_000

var ErrInvalidSSHResidencyEventEvidence = errors.New("invalid ssh residency event evidence")

type sshResidencyRuleIdentity struct {
	category   string
	attackType string
	technique  string
}

var sshResidencyRuleIdentities = map[string]sshResidencyRuleIdentity{
	"ssh_authkeys_system_account": {SSHResidencyCategoryKey, "ssh_authorized_keys", "T1098.004"},
	"ssh_authkeys_writable":       {SSHResidencyCategoryKey, "ssh_authorized_keys_tamper", "T1098.004"},
	"ssh_sshdir_writable":         {SSHResidencyCategoryKey, "ssh_authorized_keys_tamper", "T1098.004"},
	"ssh_forced_command_shell":    {SSHResidencyCategoryKey, "ssh_forced_command", "T1098.004"},
	"ssh_root_key_unrestricted":   {SSHResidencyCategoryKey, "ssh_authorized_keys", "T1098.004"},
	"pam_exec_module":             {SSHResidencyCategoryPAM, "pam_module_backdoor", "T1556.003"},
	"pam_module_untrusted_path":   {SSHResidencyCategoryPAM, "pam_module_backdoor", "T1556.003"},
	"pam_unknown_module":          {SSHResidencyCategoryPAM, "pam_module_backdoor", "T1556.003"},
}

var sshResidencyKeyTypes = map[string]struct{}{
	"ssh-rsa": {}, "ssh-dss": {}, "ssh-ed25519": {},
	"ssh-rsa-cert-v01@openssh.com": {}, "ssh-ed25519-cert-v01@openssh.com": {},
	"ecdsa-sha2-nistp256": {}, "ecdsa-sha2-nistp384": {}, "ecdsa-sha2-nistp521": {},
	"sk-ssh-ed25519@openssh.com": {}, "sk-ecdsa-sha2-nistp256@openssh.com": {},
	"ecdsa-sha2-unknown": {}, "sk-ssh-unknown": {}, "sk-ecdsa-unknown": {}, "unknown": {},
}

func ValidateSSHResidencyEventEvidence(item SSHResidencyEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) || !validFIMPath(item.FilePath) {
		return ErrInvalidSSHResidencyEventEvidence
	}
	identity, ok := sshResidencyRuleIdentities[item.Rule]
	if !ok || item.Category != identity.category || item.AttackType != identity.attackType || item.Technique != identity.technique {
		return ErrInvalidSSHResidencyEventEvidence
	}
	switch item.Rule {
	case "ssh_authkeys_system_account":
		if !validSSHResidencyAccount(item.Account) || item.UID == nil || *item.UID < 0 || *item.UID >= 1000 ||
			item.KeyCount == nil || *item.KeyCount < 1 || *item.KeyCount > MaxSSHResidencyKeyCount ||
			item.Mode != "" || item.KeyType != "" || item.Fingerprint != "" || item.Service != "" || item.DirectiveFingerprint != "" {
			return ErrInvalidSSHResidencyEventEvidence
		}
	case "ssh_authkeys_writable", "ssh_sshdir_writable":
		if !validSSHResidencyAccount(item.Account) || !validWritableMode(item.Mode) || item.UID != nil || item.KeyCount != nil ||
			item.KeyType != "" || item.Fingerprint != "" || item.Service != "" || item.DirectiveFingerprint != "" {
			return ErrInvalidSSHResidencyEventEvidence
		}
	case "ssh_forced_command_shell", "ssh_root_key_unrestricted":
		_, keyTypeOK := sshResidencyKeyTypes[item.KeyType]
		if !validSSHResidencyAccount(item.Account) || !keyTypeOK || !validOpenSSHFingerprint(item.Fingerprint) ||
			item.UID != nil || item.KeyCount != nil || item.Mode != "" || item.Service != "" || item.DirectiveFingerprint != "" {
			return ErrInvalidSSHResidencyEventEvidence
		}
	case "pam_exec_module", "pam_module_untrusted_path", "pam_unknown_module":
		if item.Account != "" || item.UID != nil || item.KeyCount != nil || item.Mode != "" || item.KeyType != "" || item.Fingerprint != "" ||
			!validPAMService(item.Service) || item.FilePath != "/etc/pam.d/"+item.Service || !validLowerHexDigest(item.DirectiveFingerprint) {
			return ErrInvalidSSHResidencyEventEvidence
		}
	default:
		return ErrInvalidSSHResidencyEventEvidence
	}
	return nil
}

func validSSHResidencyAccount(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' ||
			(char == '.' || char == '-') && index > 0 || char == '$' && index == len(value)-1 && index > 0 {
			continue
		}
		return false
	}
	return true
}

func validWritableMode(value string) bool {
	if len(value) != 4 {
		return false
	}
	parsed, err := strconv.ParseUint(value, 8, 16)
	return err == nil && parsed <= 0o7777 && parsed&0o022 != 0
}

func validOpenSSHFingerprint(value string) bool {
	const prefix = "SHA256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+43 {
		return false
	}
	for index := len(prefix); index < len(value); index++ {
		char := value[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '+' || char == '/' {
			continue
		}
		return false
	}
	return true
}

// validPAMService 与 0107 后 View 的 `^[A-Za-z0-9_.@~-]{1,128}$` 同口径；~ 覆盖 /etc/pam.d 下的备份副本名。
func validPAMService(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." || path.Base(value) != value {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' ||
			char == '_' || char == '.' || char == '-' || char == '@' || char == '~' {
			continue
		}
		return false
	}
	return true
}

func validLowerHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= '0' && char <= '9' || char >= 'a' && char <= 'f' {
			continue
		}
		return false
	}
	return true
}
