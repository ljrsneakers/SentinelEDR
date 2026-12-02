package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleSSHResidencyEventEvidence() SSHResidencyEventEvidence {
	return SSHResidencyEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC),
		Category: SSHResidencyCategoryKey, Rule: "ssh_forced_command_shell", AttackType: "ssh_forced_command",
		Technique: "T1098.004", FilePath: "/root/.ssh/authorized_keys", Account: "root",
		KeyType: "ssh-ed25519", Fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789",
	}
}

func TestValidateSSHResidencyEventEvidenceAcceptsStrictVariants(t *testing.T) {
	uid, count := 998, 2
	for name, item := range map[string]SSHResidencyEventEvidence{
		"key": sampleSSHResidencyEventEvidence(),
		"system_account": {
			EventID: "42", CreatedAt: time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC), Category: SSHResidencyCategoryKey,
			Rule: "ssh_authkeys_system_account", AttackType: "ssh_authorized_keys", Technique: "T1098.004",
			FilePath: "/srv/app/.ssh/authorized_keys", Account: "app-user", UID: &uid, KeyCount: &count,
		},
		"mode": {
			EventID: "42", CreatedAt: time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC), Category: SSHResidencyCategoryKey,
			Rule: "ssh_authkeys_writable", AttackType: "ssh_authorized_keys_tamper", Technique: "T1098.004",
			FilePath: "/home/alice/.ssh/authorized_keys", Account: "alice", Mode: "0664",
		},
		"pam": {
			EventID: "42", CreatedAt: time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC), Category: SSHResidencyCategoryPAM,
			Rule: "pam_exec_module", AttackType: "pam_module_backdoor", Technique: "T1556.003",
			FilePath: "/etc/pam.d/sshd", Service: "sshd",
			DirectiveFingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateSSHResidencyEventEvidence(item); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateSSHResidencyEventEvidenceRejectsMixedOrUnsafeShapes(t *testing.T) {
	base := sampleSSHResidencyEventEvidence()
	for name, item := range map[string]SSHResidencyEventEvidence{
		"rule":        func() SSHResidencyEventEvidence { v := base; v.Rule = "future_rule"; return v }(),
		"category":    func() SSHResidencyEventEvidence { v := base; v.Category = SSHResidencyCategoryPAM; return v }(),
		"path":        func() SSHResidencyEventEvidence { v := base; v.FilePath = "../../secret"; return v }(),
		"account":     func() SSHResidencyEventEvidence { v := base; v.Account = "root\nSECRET"; return v }(),
		"fingerprint": func() SSHResidencyEventEvidence { v := base; v.Fingerprint = "RAW_KEY_BLOB"; return v }(),
		"key_type":    func() SSHResidencyEventEvidence { v := base; v.KeyType = "ssh-future-secret"; return v }(),
		"mixed":       func() SSHResidencyEventEvidence { v := base; v.Mode = "0666"; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateSSHResidencyEventEvidence(item), ErrInvalidSSHResidencyEventEvidence) {
				t.Fatalf("accepted %+v", item)
			}
		})
	}
}

func TestCloneSSHResidencyEventEvidenceCopiesPointers(t *testing.T) {
	uid, count := 10, 2
	item := SSHResidencyEventEvidence{UID: &uid, KeyCount: &count}
	clone := CloneSSHResidencyEventEvidence(item)
	*clone.UID, *clone.KeyCount = 20, 3
	if *item.UID == *clone.UID || *item.KeyCount == *clone.KeyCount {
		t.Fatal("clone shares numeric pointers")
	}
}
