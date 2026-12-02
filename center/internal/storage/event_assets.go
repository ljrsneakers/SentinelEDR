package storage

// 原始事件管理读面只暴露不可变索引与资产血缘。events.data、trace_key 和
// agent_seq 刻意不进入本契约；分类证据须由后续独立白名单投影开放。

import (
	"context"
	"time"
)

// EventAsset 是控制台可见的原始事件安全索引。ID 在 PostgreSQL 中是 BIGINT，
// 以十进制字符串传给浏览器，避免 JavaScript Number 精度破坏稳定身份。
type EventAsset struct {
	ID         string    `json:"id"`
	ServerID   string    `json:"server_id"`
	Hostname   string    `json:"hostname"`
	SiteID     string    `json:"site_id,omitempty"`
	SiteDomain string    `json:"site_domain,omitempty"`
	Type       string    `json:"type"`
	Severity   string    `json:"severity"`
	Score      int       `json:"score"`
	Title      string    `json:"title"`
	CreatedAt  time.Time `json:"created_at"`
}

// EventAssetQuery 使用(created_at,id)复合游标；From 为闭区间，Until 为开区间。
type EventAssetQuery struct {
	OrgID    string
	ServerID string
	SiteID   string
	Type     string
	From     time.Time
	Until    time.Time
	Before   time.Time
	BeforeID string
	Limit    int
}

const (
	DefaultEventAssetLimit = 50
	MaxEventAssetLimit     = 200
)

func ClampEventAssetLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultEventAssetLimit
	case n > MaxEventAssetLimit:
		return MaxEventAssetLimit
	default:
		return n
	}
}

// EventAssetReader 是 viewer 管理面的最小原始事件索引契约。
type EventAssetReader interface {
	ListEventAssets(ctx context.Context, q EventAssetQuery) ([]EventAsset, error)
	GetEventAsset(ctx context.Context, orgID, eventID string, createdAt time.Time) (EventAsset, error)
}

// SSHEventEvidenceReader 是 SSH 专项证据的独立白名单读面；不扩大通用 EventAsset。
type SSHEventEvidenceReader interface {
	GetSSHEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SSHEventEvidence, error)
}

// ProcessEventEvidenceReader 是进程专项证据的独立白名单读面；不读取通用正文。
type ProcessEventEvidenceReader interface {
	GetProcessEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (ProcessEventEvidence, error)
}

// NetworkEventEvidenceReader 是网络专项证据的独立白名单读面；不读取包内容或通用正文。
type NetworkEventEvidenceReader interface {
	GetNetworkEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (NetworkEventEvidence, error)
}

// FIMEventEvidenceReader 是文件完整性专项证据的独立白名单读面；不读取文件正文或通用事件正文。
type FIMEventEvidenceReader interface {
	GetFIMEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (FIMEventEvidence, error)
}

// HoneypotEventEvidenceReader 是诱饵文件专项证据的独立白名单读面；不读取诱饵正文或配置目录。
type HoneypotEventEvidenceReader interface {
	GetHoneypotEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (HoneypotEventEvidence, error)
}

// WebShellEventEvidenceReader 是内容分类器专项证据的独立白名单读面；不读取脚本正文或动态 evidence。
type WebShellEventEvidenceReader interface {
	GetWebShellEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WebShellEventEvidence, error)
}

// WebLogEventEvidenceReader 只开放固定攻击分类与请求结果元数据；不读取目标、查询、UA或原始日志。
type WebLogEventEvidenceReader interface {
	GetWebLogEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WebLogEventEvidence, error)
}

// PersistenceEventEvidenceReader 只开放 persist producer 的固定机制元数据；不读取命令、配置正文或通用事件正文。
type PersistenceEventEvidenceReader interface {
	GetPersistenceEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (PersistenceEventEvidence, error)
}

// SSHResidencyEventEvidenceReader 只开放 sshkeys producer 的固定脱敏元数据；不读取密钥、命令或 PAM 正文。
type SSHResidencyEventEvidenceReader interface {
	GetSSHResidencyEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SSHResidencyEventEvidence, error)
}

// CMSCoreIntegrityEventEvidenceReader 只开放本地逐版本校验的固定元数据；不读取摘要、manifest 或文件正文。
type CMSCoreIntegrityEventEvidenceReader interface {
	GetCMSCoreIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (CMSCoreIntegrityEventEvidence, error)
}

// CMSDBAuditEventEvidenceReader only exposes metadata from the explicit local read-only audit; credentials and raw DB values remain unreachable.
type CMSDBAuditEventEvidenceReader interface {
	GetCMSDBAuditEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (CMSDBAuditEventEvidence, error)
}

type WordPressIntegrityEventEvidenceReader interface {
	GetWordPressIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WordPressIntegrityEventEvidence, error)
}

type EyouCMSIntegrityEventEvidenceReader interface {
	GetEyouCMSIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (EyouCMSIntegrityEventEvidence, error)
}

type SecurityBaselineEventEvidenceReader interface {
	GetSecurityBaselineEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SecurityBaselineEventEvidence, error)
}

type SiteIsolationEventEvidenceReader interface {
	GetSiteIsolationEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SiteIsolationEventEvidence, error)
}

type PrivilegeSurfaceEventEvidenceReader interface {
	GetPrivilegeSurfaceEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (PrivilegeSurfaceEventEvidence, error)
}

type InventorySnapshotEventEvidenceReader interface {
	GetInventorySnapshotEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (InventorySnapshotEventEvidence, error)
}
