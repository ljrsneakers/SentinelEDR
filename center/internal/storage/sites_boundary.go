package storage

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 站点清册是整份替换快照，Agent 与 Center 必须共享同一数量上限。字段预算以
// Linux PATH_MAX 和当前 siteguard 输出为基线；总成本再限制一个快照的聚合内存。
const (
	MaxSiteCensusRecords    = 128
	MaxSiteDocRootBytes     = 4 << 10
	MaxSiteDomainBytes      = 4 << 10 // 空 domain 会回退为 doc_root，故预算必须相同。
	MaxSiteSystemUserBytes  = 256
	MaxSiteCMSBytes         = 64
	MaxSitePHPVersionBytes  = 64
	MaxSiteCensusBatchBytes = 2 << 20
)

var (
	// ErrInvalidSiteCensus 表示 Agent/直接 Store 调用提供的替换快照不完整或超预算。
	ErrInvalidSiteCensus = errors.New("invalid site census")
	// ErrInvalidSiteRootResult 表示 PostgreSQL 或替代 SiteStore 返回了畸形成功值。
	ErrInvalidSiteRootResult = errors.New("invalid site root result")
	// ErrInvalidSiteLineage 表示父 Server 不存在、不属于声明组织，或其活跃 Site
	// 清册混入了其它组织。调用方不得把它降级为合法空清册。
	ErrInvalidSiteLineage = errors.New("invalid site lineage")
)

// NormalizeAndValidateSiteCensus 在任何事务或按输入长度分配前冻结替换快照。
// 空切片继续表示既有 no-op；重复 doc_root 保留 first-wins 收敛语义，但其它坏项
// 会令整批失败，禁止跳过一项后把残余误当完整清册。
func NormalizeAndValidateSiteCensus(items []SiteInput) ([]SiteInput, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) > MaxSiteCensusRecords {
		return nil, ErrInvalidSiteCensus
	}
	out := make([]SiteInput, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	used := 0
	for i := range items {
		if !validSiteRawText(items[i].Domain, MaxSiteDomainBytes) ||
			!validSiteRawText(items[i].DocRoot, MaxSiteDocRootBytes) ||
			!validSiteRawText(items[i].SystemUser, MaxSiteSystemUserBytes) ||
			!validSiteRawText(items[i].CMS, MaxSiteCMSBytes) ||
			!validSiteRawText(items[i].PHPVersion, MaxSitePHPVersionBytes) {
			return nil, ErrInvalidSiteCensus
		}
		item := SiteInput{
			Domain:     strings.TrimSpace(items[i].Domain),
			DocRoot:    strings.TrimSpace(items[i].DocRoot),
			SystemUser: strings.TrimSpace(items[i].SystemUser),
			CMS:        strings.TrimSpace(items[i].CMS),
			PHPVersion: strings.TrimSpace(items[i].PHPVersion),
		}
		if !validSiteDocRoot(item.DocRoot) {
			return nil, ErrInvalidSiteCensus
		}
		if item.Domain == "" {
			item.Domain = item.DocRoot
		}
		if !validSiteText(item.Domain, MaxSiteDomainBytes, false) ||
			!validSiteText(item.SystemUser, MaxSiteSystemUserBytes, true) ||
			!validSiteText(item.CMS, MaxSiteCMSBytes, true) ||
			!validSiteText(item.PHPVersion, MaxSitePHPVersionBytes, true) {
			return nil, ErrInvalidSiteCensus
		}
		cost := len(item.Domain) + len(item.DocRoot) + len(item.SystemUser) + len(item.CMS) + len(item.PHPVersion)
		if cost > MaxSiteCensusBatchBytes-used {
			return nil, ErrInvalidSiteCensus
		}
		used += cost
		if _, duplicate := seen[item.DocRoot]; duplicate {
			continue
		}
		seen[item.DocRoot] = struct{}{}
		out = append(out, item)
	}
	return out, nil
}

// ValidateSiteRootList 验证 Worker resolver 的完整成功值。重复根会让同一路径
// 对应多个站点身份，必须失败关闭，等待后续 census upsert 收敛旧库重复行。
func ValidateSiteRootList(items []SiteRoot) error {
	if len(items) > MaxSiteCensusRecords {
		return ErrInvalidSiteRootResult
	}
	seen := make(map[string]struct{}, len(items))
	used := 0
	for i := range items {
		item := items[i]
		if item.SiteID != strings.ToLower(item.SiteID) || !validFindingUUID(item.SiteID) || !validSiteDocRoot(item.DocRoot) ||
			!validSiteText(item.Domain, MaxSiteDomainBytes, false) {
			return ErrInvalidSiteRootResult
		}
		cost := len(item.SiteID) + len(item.DocRoot) + len(item.Domain)
		if cost > MaxSiteCensusBatchBytes-used {
			return ErrInvalidSiteRootResult
		}
		used += cost
		if _, duplicate := seen[item.DocRoot]; duplicate {
			return ErrInvalidSiteRootResult
		}
		seen[item.DocRoot] = struct{}{}
	}
	return nil
}

// CloneSiteRoots 冻结替代 Store 返回的可变切片；字符串值自身不可变。
func CloneSiteRoots(items []SiteRoot) []SiteRoot {
	if items == nil {
		return nil
	}
	return append([]SiteRoot(nil), items...)
}

func validSiteDocRoot(value string) bool {
	return validSiteText(value, MaxSiteDocRootBytes, false) && path.IsAbs(value) && path.Clean(value) == value
}

func validSiteText(value string, maximum int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maximum || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validSiteRawText(value string, maximum int) bool {
	if len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
