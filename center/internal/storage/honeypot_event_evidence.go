package storage

// 蜜罐专项读面只表达 stat(2) 元数据建立的基线、可见性退化或诱饵触发事实。
// 诱饵正文、配置目录、自由文本 evidence/message 与文件操作入口均不在契约内。

import "time"

const (
	HoneypotEventKindBaseline           = "baseline"
	HoneypotEventKindVisibilityDegraded = "visibility_degraded"
	HoneypotEventKindRead               = "read"
	HoneypotEventKindModified           = "modified"
	HoneypotEventKindDeleted            = "deleted"
	HoneypotEventKindIntruder           = "intruder"
	// HoneypotEventKindCapacityExceeded 是 M4.418a 起暖扫描遍历预算耗尽的运维可见性退化（0107）。
	HoneypotEventKindCapacityExceeded = "capacity_exceeded"
)

type HoneypotEventEvidence struct {
	EventID                  string    `json:"event_id"`
	CreatedAt                time.Time `json:"created_at"`
	Kind                     string    `json:"kind"`
	DecoyCount               *int      `json:"decoy_count,omitempty"`
	UnreadableDirectoryCount *int      `json:"unreadable_directory_count,omitempty"`
	CarriedForward           *int      `json:"carried_forward,omitempty"`
	Rule                     string    `json:"rule,omitempty"`
	AttackType               string    `json:"attack_type,omitempty"`
	DecoyKind                string    `json:"decoy_kind,omitempty"`
	FilePath                 string    `json:"file_path,omitempty"`
	OldATimeUnix             *int64    `json:"old_atime_unix,omitempty"`
	NewATimeUnix             *int64    `json:"new_atime_unix,omitempty"`
	OldSizeBytes             *int64    `json:"old_size_bytes,omitempty"`
	NewSizeBytes             *int64    `json:"new_size_bytes,omitempty"`
	OldMTimeUnix             *int64    `json:"old_mtime_unix,omitempty"`
	NewMTimeUnix             *int64    `json:"new_mtime_unix,omitempty"`
	OldCTimeUnix             *int64    `json:"old_ctime_unix,omitempty"`
	NewCTimeUnix             *int64    `json:"new_ctime_unix,omitempty"`
	OldMode                  *uint32   `json:"old_mode,omitempty"`
	NewMode                  *uint32   `json:"new_mode,omitempty"`
	InodeChanged             *bool     `json:"inode_changed,omitempty"`
	LastSizeBytes            *int64    `json:"last_size_bytes,omitempty"`
	LastMTimeUnix            *int64    `json:"last_mtime_unix,omitempty"`
	// MaxEntries/MaxDecoys 只属于 capacity_exceeded：采集器当次触达的遍历与诱饵上限。
	MaxEntries *int `json:"max_entries,omitempty"`
	MaxDecoys  *int `json:"max_decoys,omitempty"`
}
