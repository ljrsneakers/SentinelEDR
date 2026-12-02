package storage

import "time"

const (
	SSHResidencyCategoryKey = "sshkey"
	SSHResidencyCategoryPAM = "pam"
)

// SSHResidencyEventEvidence 是 sshkeys collector 的固定只读投影。原始
// authorized_keys/PAM 正文、key blob、注释、forced-command 与模块参数不在模型中。
type SSHResidencyEventEvidence struct {
	EventID              string    `json:"event_id"`
	CreatedAt            time.Time `json:"created_at"`
	Category             string    `json:"category"`
	Rule                 string    `json:"rule"`
	AttackType           string    `json:"attack_type"`
	Technique            string    `json:"technique"`
	FilePath             string    `json:"file_path"`
	Account              string    `json:"account,omitempty"`
	UID                  *int      `json:"uid,omitempty"`
	KeyCount             *int      `json:"key_count,omitempty"`
	Mode                 string    `json:"mode,omitempty"`
	KeyType              string    `json:"key_type,omitempty"`
	Fingerprint          string    `json:"fingerprint,omitempty"`
	Service              string    `json:"service,omitempty"`
	DirectiveFingerprint string    `json:"directive_fingerprint,omitempty"`
}

func CloneSSHResidencyEventEvidence(item SSHResidencyEventEvidence) SSHResidencyEventEvidence {
	if item.UID != nil {
		value := *item.UID
		item.UID = &value
	}
	if item.KeyCount != nil {
		value := *item.KeyCount
		item.KeyCount = &value
	}
	return item
}
