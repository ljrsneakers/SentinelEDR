package storage

import "time"

const (
	CMSCoreIntegrityProductWordPress = "wordpress"
	CMSCoreIntegrityProductEyouCMS   = "eyoucms"
	CMSCoreIntegrityCategory         = "core"
	CMSCoreIntegrityAttackType       = "core_integrity"
	CMSCoreIntegritySchema           = "sentineledr-core-checksum-v1"
)

// CMSCoreIntegrityEventEvidence 是 WordPress/EyouCMS 逐版本本地清单校验的
// 最小只读投影。预期/实际摘要、manifest 文件列表与目标文件正文不在模型中。
type CMSCoreIntegrityEventEvidence struct {
	EventID        string    `json:"event_id"`
	CreatedAt      time.Time `json:"created_at"`
	Product        string    `json:"product"`
	Version        string    `json:"version"`
	Issue          string    `json:"issue"`
	Rule           string    `json:"rule"`
	Category       string    `json:"category"`
	AttackType     string    `json:"attack_type"`
	ChecksumSchema string    `json:"checksum_schema"`
	FilePath       string    `json:"file_path"`
	Truncated      bool      `json:"truncated"`
}
