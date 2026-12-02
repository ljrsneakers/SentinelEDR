package storage

import "time"

// WebShell 专项读面只表达分类器元数据。PHP 正文、动态 evidence/message、
// 通用 detail/entities 与任何文件操作入口均不在契约内。
const (
	WebShellEventKindSignature       = "signature"
	WebShellEventKindObfuscationOnly = "obfuscation_only"
)

type WebShellEventEvidence struct {
	EventID       string    `json:"event_id"`
	CreatedAt     time.Time `json:"created_at"`
	Kind          string    `json:"kind"`
	AttackType    string    `json:"attack_type"`
	FilePath      string    `json:"file_path"`
	RuleIDs       []string  `json:"rule_ids"`
	Obfuscated    bool      `json:"obfuscated"`
	DecodedLayers int       `json:"decoded_layers"`
	ScannedBytes  int64     `json:"scanned_bytes"`
	MatchCount    int       `json:"match_count"`
}

func CloneWebShellEventEvidence(item WebShellEventEvidence) WebShellEventEvidence {
	item.RuleIDs = append([]string(nil), item.RuleIDs...)
	if item.RuleIDs == nil {
		item.RuleIDs = []string{}
	}
	return item
}
