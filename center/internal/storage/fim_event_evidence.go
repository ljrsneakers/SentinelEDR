package storage

// FIM 专项读面只表达一次完整扫描产生的基线摘要或文件变更元数据。
// 文件路径只是不可操作的证据文本；正文、监控根清单和实时内核通知均不在契约内。

import "time"

const (
	FIMEventKindBaseline = "baseline"
	FIMEventKindChange   = "change"

	FIMOperationAdded    = "added"
	FIMOperationModified = "modified"
	FIMOperationDeleted  = "deleted"
	// FIMOperationAttributes 是 M4.418a 起内容不变、仅权限或属主变化的周期扫描事实（0107）。
	FIMOperationAttributes = "attributes"
)

type FIMEventEvidence struct {
	EventID      string    `json:"event_id"`
	CreatedAt    time.Time `json:"created_at"`
	Kind         string    `json:"kind"`
	FileCount    *int      `json:"file_count,omitempty"`
	Operation    string    `json:"operation,omitempty"`
	FilePath     string    `json:"file_path,omitempty"`
	Hash         *string   `json:"hash,omitempty"`
	PreviousHash *string   `json:"previous_hash,omitempty"`
	HashSkipped  *bool     `json:"hash_skipped,omitempty"`
	Sensitive    *bool     `json:"sensitive,omitempty"`
	SizeBytes    *int64    `json:"size_bytes,omitempty"`
	Mode         *uint32   `json:"mode,omitempty"`
	UID          *uint32   `json:"uid,omitempty"`
	GID          *uint32   `json:"gid,omitempty"`
	Inode        string    `json:"inode,omitempty"`
	MTimeUnix    *int64    `json:"mtime_unix,omitempty"`
}
