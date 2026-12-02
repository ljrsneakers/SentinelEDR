package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// 漏洞列表读取成功值预算。除 source 外的字段长度复用 M4.39 Worker Matcher 已冻结
// 的输入边界；本文件只保护读侧，不改变 ReplaceVulnerabilities 的重试语义。
const (
	MaxVulnerabilitySourceBytes     = 64
	MaxVulnerabilityAdvisoryBytes   = 256
	MaxVulnerabilityCVEBytes        = 128
	MaxVulnerabilityCategoryBytes   = 32
	MaxVulnerabilityComponentBytes  = 256
	MaxVulnerabilityInstanceBytes   = 1024
	MaxVulnerabilityVersionBytes    = 512
	MaxVulnerabilitySummaryBytes    = 1024
	MaxVulnerabilityAliases         = 32
	MaxVulnerabilityAliasBytes      = 256
	MaxVulnerabilityDetailJSONBytes = 16 << 10
	MaxVulnerabilityListBatchBytes  = 4 << 20
	vulnerabilityListItemFixedCost  = 320
)

// ErrInvalidVulnerabilityList 是 PostgreSQL 或替代 Store 返回畸形/超量漏洞页时的固定
// 类别。不得包装原字段、detail 正文或 JSON 解码错误。
var ErrInvalidVulnerabilityList = errors.New("invalid vulnerability list")

var validVulnerabilityCategories = map[string]struct{}{
	"system": {}, "web": {}, "service": {},
}

// ValidateVulnerabilityList 验证生效页大小、字段/detail 结构、整页动态成本及数据库
// 声明的稳定总序。任一异常整页失败，禁止截断、丢行或把前缀伪装为正常分页。
func ValidateVulnerabilityList(items []Vulnerability, limit int) error {
	limit = ClampVulnerabilityLimit(limit)
	if len(items) > limit {
		return ErrInvalidVulnerabilityList
	}
	used := 0
	seenIDs := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := vulnerabilityListItemCost(items[i])
		if !ok || cost > MaxVulnerabilityListBatchBytes-used {
			return ErrInvalidVulnerabilityList
		}
		if _, exists := seenIDs[items[i].ID]; exists {
			return ErrInvalidVulnerabilityList
		}
		if i > 0 && !vulnerabilityOrderedBefore(items[i-1], items[i]) {
			return ErrInvalidVulnerabilityList
		}
		seenIDs[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// vulnerabilityOrderedBefore 对齐 SQL 的稳定 OFFSET 总序：活动事实优先，随后按
// 严重度、最近命中时间和 UUID 倒序。末尾 UUID 严格关系同时排除完全相同的行。
func vulnerabilityOrderedBefore(previous, current Vulnerability) bool {
	if previous.Fixed != current.Fixed {
		return !previous.Fixed && current.Fixed
	}
	previousSeverity := vulnerabilitySeverityRank(previous.Severity)
	currentSeverity := vulnerabilitySeverityRank(current.Severity)
	if previousSeverity != currentSeverity {
		return previousSeverity > currentSeverity
	}
	if !previous.LastSeenAt.Equal(current.LastSeenAt) {
		return previous.LastSeenAt.After(current.LastSeenAt)
	}
	return previous.ID > current.ID
}

func vulnerabilitySeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func vulnerabilityListItemCost(item Vulnerability) (int, bool) {
	if !validFindingUUID(item.ID) || !validFindingUUID(item.ServerID) ||
		(item.SiteID != "" && !validFindingUUID(item.SiteID)) ||
		!validVulnerabilityText(item.Source, 1, MaxVulnerabilitySourceBytes) ||
		!validVulnerabilityText(item.AdvisoryID, 1, MaxVulnerabilityAdvisoryBytes) ||
		!validVulnerabilityText(item.Category, 1, MaxVulnerabilityCategoryBytes) ||
		!validVulnerabilityText(item.Component, 0, MaxVulnerabilityComponentBytes) ||
		!validVulnerabilityText(item.InstanceKey, 0, MaxVulnerabilityInstanceBytes) ||
		!validVulnerabilityText(item.Version, 0, MaxVulnerabilityVersionBytes) ||
		!validVulnerabilityText(item.CVE, 0, MaxVulnerabilityCVEBytes) ||
		!validVulnerabilityText(item.FixedVersion, 0, MaxVulnerabilityVersionBytes) ||
		!validFindingTime(item.CreatedAt) || !validFindingTime(item.LastSeenAt) ||
		item.CreatedAt.After(item.LastSeenAt) {
		return 0, false
	}
	if _, ok := validVulnerabilityCategories[item.Category]; !ok {
		return 0, false
	}
	if _, ok := validSeverities[item.Severity]; !ok {
		return 0, false
	}
	if item.FixedAt != nil && !validFindingTime(*item.FixedAt) {
		return 0, false
	}
	if !item.Fixed && item.FixedAt != nil {
		return 0, false
	}
	detailCost, ok := vulnerabilityDetailCost(item.Detail)
	if !ok {
		return 0, false
	}
	cost := vulnerabilityListItemFixedCost + len(item.ID) + len(item.ServerID) + len(item.SiteID) +
		len(item.Source) + len(item.AdvisoryID) + len(item.Category) + len(item.Component) +
		len(item.InstanceKey) + len(item.Version) + len(item.CVE) + len(item.FixedVersion) +
		len(item.Severity)
	if cost > MaxVulnerabilityListBatchBytes-detailCost {
		return 0, false
	}
	return cost + detailCost, true
}

func vulnerabilityDetailCost(detail map[string]any) (int, bool) {
	if len(detail) > 2 {
		return 0, false
	}
	used := 0
	for key, value := range detail {
		switch key {
		case "summary":
			summary, ok := value.(string)
			if !ok || !validVulnerabilityText(summary, 0, MaxVulnerabilitySummaryBytes) {
				return 0, false
			}
			used += len(summary)
		case "aliases":
			if value == nil {
				continue
			}
			aliases, ok := value.([]string)
			if !ok || len(aliases) > MaxVulnerabilityAliases {
				return 0, false
			}
			for _, alias := range aliases {
				if !validVulnerabilityText(alias, 1, MaxVulnerabilityAliasBytes) {
					return 0, false
				}
				used += len(alias)
			}
		default:
			return 0, false
		}
	}
	encoded, err := json.Marshal(detail)
	if err != nil || len(encoded) > MaxVulnerabilityDetailJSONBytes {
		return 0, false
	}
	return used, true
}

// decodeVulnerabilityDetail 严格接受 object 中的 summary:string 与 aliases:[]string|null；
// 兼容历史 `{}`、缺省字段和 writer 的 aliases:null，拒绝未知键、嵌套值及混合数组。
// 返回值只含重新构造的受控类型，绝不把通用 JSON 解码树交给 API。
func decodeVulnerabilityDetail(payload []byte) (map[string]any, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || len(trimmed) > MaxVulnerabilityDetailJSONBytes || trimmed[0] != '{' {
		return nil, ErrInvalidVulnerabilityList
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil || len(fields) > 2 {
		return nil, ErrInvalidVulnerabilityList
	}
	detail := make(map[string]any, len(fields))
	for key, raw := range fields {
		switch key {
		case "summary":
			var summary string
			if err := json.Unmarshal(raw, &summary); err != nil ||
				!validVulnerabilityText(summary, 0, MaxVulnerabilitySummaryBytes) {
				return nil, ErrInvalidVulnerabilityList
			}
			detail[key] = summary
		case "aliases":
			if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				detail[key] = nil
				continue
			}
			var aliases []string
			if err := json.Unmarshal(raw, &aliases); err != nil || len(aliases) > MaxVulnerabilityAliases {
				return nil, ErrInvalidVulnerabilityList
			}
			for _, alias := range aliases {
				if !validVulnerabilityText(alias, 1, MaxVulnerabilityAliasBytes) {
					return nil, ErrInvalidVulnerabilityList
				}
			}
			detail[key] = append([]string(nil), aliases...)
		default:
			return nil, ErrInvalidVulnerabilityList
		}
	}
	if _, ok := vulnerabilityDetailCost(detail); !ok {
		return nil, ErrInvalidVulnerabilityList
	}
	if len(detail) == 0 {
		return nil, nil
	}
	return detail, nil
}

func validVulnerabilityText(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}
