package storage

// 站点资产管理读面与 Worker 的 SiteStore 清册写/解析面刻意分离。管理 API 只能读取
// 已冻结的公开资产字段，不能读取 labels，也不能借详情端点取得清册替换能力。

import (
	"context"
	"time"
)

// SiteAsset 是控制台可见的活跃站点投影。Hostname 来自父 Server，作为人工研判的
// 归属提示；ServerID 才是稳定关联身份。
type SiteAsset struct {
	ID         string    `json:"id"`
	ServerID   string    `json:"server_id"`
	Hostname   string    `json:"hostname"`
	Domain     string    `json:"domain"`
	DocRoot    string    `json:"doc_root"`
	SystemUser string    `json:"system_user,omitempty"`
	CMS        string    `json:"cms,omitempty"`
	PHPVersion string    `json:"php_version,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// SiteAssetQuery 为站点目录提供同父服务器过滤及兼容分页。新客户端必须成对使用
// Before/BeforeID；Offset 只为旧客户端保留，不能与游标混用。
type SiteAssetQuery struct {
	OrgID    string
	ServerID string
	Limit    int
	Offset   int
	Before   time.Time
	BeforeID string
}

const (
	DefaultSiteAssetLimit = 50
	MaxSiteAssetLimit     = 200
)

func ClampSiteAssetLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultSiteAssetLimit
	case n > MaxSiteAssetLimit:
		return MaxSiteAssetLimit
	default:
		return n
	}
}

func clampSiteAssetOffset(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// SiteAssetReader 是 viewer 管理面的最小站点读取契约。
type SiteAssetReader interface {
	ListSiteAssets(ctx context.Context, q SiteAssetQuery) ([]SiteAsset, error)
	GetSiteAsset(ctx context.Context, orgID, siteID string) (SiteAsset, error)
}
