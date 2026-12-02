package storage

import (
	"context"
	"time"
)

// VulnerabilityFactInput 是 Worker 从本地情报匹配出的当前事实。稳定身份由
// Source+AdvisoryID+Component+InstanceKey 构成；系统包的 InstanceKey 为空，
// CMS 使用站点根区分同机多个相同版本实例。Version 可随升级原地刷新。
type VulnerabilityFactInput struct {
	Source      string
	AdvisoryID  string
	CVE         string
	Category    string
	Component   string
	InstanceKey string
	SiteID      string
	// SiteDocRootProof 是 Worker resolver 本拍实际命中的规范 doc_root。它只用于
	// ReplaceVulnerabilities 在同一事务内重验可选 Site 归属，不写入数据库。
	// SiteID 为空时该证明也必须为空；系统包事实始终不携带这两个字段。
	SiteDocRootProof string
	Version          string
	FixedVersion     string
	Severity         string
	Summary          string
	Aliases          []string
}

// VulnerabilityReplaceResult 描述本次原子替换的最小完成事实。Site 归属只是漏洞
// 事实的可选富化；证明过期时 Store 仍提交漏洞本身并把对应 site_id 降级为 NULL。
type VulnerabilityReplaceResult struct {
	SiteLineageDowngraded bool
}

// Vulnerability 是管理 API 返回的漏洞事实投影。
type Vulnerability struct {
	ID           string         `json:"id"`
	ServerID     string         `json:"server_id"`
	SiteID       string         `json:"site_id,omitempty"`
	Source       string         `json:"source"`
	AdvisoryID   string         `json:"advisory_id"`
	Category     string         `json:"category"`
	Component    string         `json:"component,omitempty"`
	InstanceKey  string         `json:"instance_key,omitempty"`
	Version      string         `json:"version,omitempty"`
	CVE          string         `json:"cve,omitempty"`
	FixedVersion string         `json:"fixed_version,omitempty"`
	Severity     string         `json:"severity"`
	Detail       map[string]any `json:"detail,omitempty"`
	Fixed        bool           `json:"fixed"`
	CreatedAt    time.Time      `json:"created_at"`
	LastSeenAt   time.Time      `json:"last_seen_at"`
	FixedAt      *time.Time     `json:"fixed_at,omitempty"`
}

// VulnerabilityQuery 过滤并分页漏洞列表。Fixed=nil 表示全部；API 默认传 false，
// 仅展示当前未修复事实。资产集合规模有限，使用 LIMIT/OFFSET。
type VulnerabilityQuery struct {
	OrgID    string
	ServerID string
	Severity []string
	Fixed    *bool
	Limit    int
	Offset   int
}

const (
	DefaultVulnerabilityLimit = 50
	MaxVulnerabilityLimit     = 200
)

// ClampVulnerabilityLimit 应用漏洞列表分页边界。
func ClampVulnerabilityLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultVulnerabilityLimit
	case n > MaxVulnerabilityLimit:
		return MaxVulnerabilityLimit
	default:
		return n
	}
}

// VulnerabilityStore 是 Worker 的原子快照写入面。
type VulnerabilityStore interface {
	// ReplaceVulnerabilities 原子 upsert 本次命中。complete=true 时，先把该服务器
	// 同 source 的既有活动事实标为 fixed，再由本次命中重新打开；不完整快照绝不
	// 关闭缺失项。调用方只应在情报明确覆盖该 ecosystem 时调用。
	ReplaceVulnerabilities(ctx context.Context, orgID, serverID, source string, complete bool, facts []VulnerabilityFactInput) (VulnerabilityReplaceResult, error)
}

// VulnerabilityReader 是管理 API 的只读面。
type VulnerabilityReader interface {
	ListVulnerabilities(ctx context.Context, query VulnerabilityQuery) ([]Vulnerability, error)
}
