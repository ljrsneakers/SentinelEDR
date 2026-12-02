package storage

import "errors"

const (
	MaxSiteAssetListBatchBytes = 2 << 20
	siteAssetFixedCost         = 256
)

// ErrInvalidSiteAssetResult 是站点管理读面遇到畸形/超量成功值时的固定类别。
var ErrInvalidSiteAssetResult = errors.New("invalid site asset result")

func ValidateSiteAssetPagination(q SiteAssetQuery) error {
	if !ValidLoginUUID(q.OrgID) ||
		(q.ServerID != "" && !ValidLoginUUID(q.ServerID)) ||
		q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) ||
			!ValidLoginUUID(q.BeforeID) || q.Offset != 0)) {
		return ErrInvalidSiteAssetResult
	}
	return nil
}

func ValidateSiteAsset(item SiteAsset) error {
	if _, ok := siteAssetCost(item); !ok {
		return ErrInvalidSiteAssetResult
	}
	return nil
}

func ValidateSiteAssetList(items []SiteAsset, limit int) error {
	limit = ClampSiteAssetLimit(limit)
	if len(items) > limit {
		return ErrInvalidSiteAssetResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := siteAssetCost(items[i])
		_, duplicate := seen[items[i].ID]
		if !ok || duplicate || cost > MaxSiteAssetListBatchBytes-used ||
			(i > 0 && !assetTupleBefore(items[i-1].CreatedAt, items[i-1].ID,
				items[i].CreatedAt, items[i].ID)) {
			return ErrInvalidSiteAssetResult
		}
		seen[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

func siteAssetCost(item SiteAsset) (int, bool) {
	if !ValidLoginUUID(item.ID) || !ValidLoginUUID(item.ServerID) ||
		!validAssetText(item.Hostname, MaxAssetHostnameBytes, false) ||
		!validSiteText(item.Domain, MaxSiteDomainBytes, false) ||
		!validSiteDocRoot(item.DocRoot) ||
		!validSiteText(item.SystemUser, MaxSiteSystemUserBytes, true) ||
		!validSiteText(item.CMS, MaxSiteCMSBytes, true) ||
		!validSiteText(item.PHPVersion, MaxSitePHPVersionBytes, true) ||
		!validFindingTime(item.CreatedAt) {
		return 0, false
	}
	return siteAssetFixedCost + len(item.ID) + len(item.ServerID) + len(item.Hostname) +
		len(item.Domain) + len(item.DocRoot) + len(item.SystemUser) + len(item.CMS) +
		len(item.PHPVersion), true
}
