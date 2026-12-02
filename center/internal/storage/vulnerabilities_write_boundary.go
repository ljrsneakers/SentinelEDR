package storage

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	// MaxVulnerabilityFacts 与 Worker Matcher 的成功值数量边界一致。Store 仍须
	// 独立限制直接/替代调用，不能假定所有调用方都经过 Processor。
	MaxVulnerabilityFacts = 20_000

	// MaxVulnerabilityWriteBatchBytes 覆盖每条事实的动态字符串和固定结构成本。
	// 第一遍完整验证后才允许分配冻结切片或复制 aliases。
	MaxVulnerabilityWriteBatchBytes = 32 << 20
	vulnerabilityFactFixedCost      = 256
)

var (
	// ErrInvalidVulnerabilityFacts 是 ReplaceVulnerabilities 收到确定性畸形或超量
	// 输入时的固定类别。不得包装事实正文；普通数据库错误仍使用原有事务重试语义。
	ErrInvalidVulnerabilityFacts = errors.New("invalid vulnerability facts")
	// ErrInvalidVulnerabilityLineage 表示快照声明的父 Server 不存在，或在本次
	// 事务线性化点不属于声明组织。该状态可能由运维修复，调用方必须保留 PEL
	// 重试，不能把它当成确定性坏事实 ACK。
	ErrInvalidVulnerabilityLineage = errors.New("invalid vulnerability lineage")
)

func freezeVulnerabilityFacts(orgID, serverID, source string, facts []VulnerabilityFactInput) ([]VulnerabilityFactInput, error) {
	if err := validateVulnerabilityFactsWithBudget(
		orgID, serverID, source, facts, MaxVulnerabilityFacts, MaxVulnerabilityWriteBatchBytes,
	); err != nil {
		return nil, err
	}

	frozen := make([]VulnerabilityFactInput, len(facts))
	for i := range facts {
		frozen[i] = facts[i]
		frozen[i].Source = source
		frozen[i].Category, _ = normalizedVulnerabilityFactCategory(facts[i].Category)
		frozen[i].Severity, _ = normalizedVulnerabilityFactSeverity(facts[i].Severity)
		frozen[i].Aliases = append([]string(nil), facts[i].Aliases...)
	}
	return frozen, nil
}

// ValidateVulnerabilityFacts 让 Processor 在调用 Store 前复核即将提交的事实。
// 确定性坏输入可在已持久 inventory 的 best-effort 边界保留旧事实并 ACK；Store
// 仍会独立重验，不能把此函数当成直接调用的授权证明。
func ValidateVulnerabilityFacts(orgID, serverID, source string, facts []VulnerabilityFactInput) error {
	return validateVulnerabilityFactsWithBudget(
		orgID, serverID, source, facts, MaxVulnerabilityFacts, MaxVulnerabilityWriteBatchBytes,
	)
}

func validateVulnerabilityFactsWithBudget(
	orgID, serverID, source string,
	facts []VulnerabilityFactInput,
	maxFacts, budget int,
) error {
	if orgID != strings.ToLower(orgID) || !validFindingUUID(orgID) ||
		serverID != strings.ToLower(serverID) || !validFindingUUID(serverID) ||
		!validVulnerabilityText(source, 1, MaxVulnerabilitySourceBytes) ||
		maxFacts < 0 || budget < 0 || len(facts) > maxFacts {
		return ErrInvalidVulnerabilityFacts
	}

	used := 0
	for i := range facts {
		cost, valid := vulnerabilityFactInputCost(source, facts[i])
		if !valid || cost > budget-used {
			return ErrInvalidVulnerabilityFacts
		}
		used += cost
	}

	// 稳定身份必须在同一完整快照内唯一。outer org/server/source 对整批固定，
	// PostgreSQL 唯一键剩余的三列才是这里的身份；version/site/category/detail
	// 都是可变事实，绝不能加入 key 后把同一行的两份冲突值伪装成不同身份。
	// 只有首遍字段和总成本完整通过后才分配 bounded map，坏末项不得先制造
	// 身份集合；结构体 key 也避免动态字符串拼接和分隔符歧义。
	type factIdentity struct {
		advisoryID string
		component  string
		instance   string
	}
	seen := make(map[factIdentity]struct{}, len(facts))
	for i := range facts {
		identity := factIdentity{
			advisoryID: facts[i].AdvisoryID,
			component:  facts[i].Component,
			instance:   facts[i].InstanceKey,
		}
		if _, duplicate := seen[identity]; duplicate {
			return ErrInvalidVulnerabilityFacts
		}
		seen[identity] = struct{}{}
	}

	return nil
}

func vulnerabilityFactInputCost(source string, fact VulnerabilityFactInput) (int, bool) {
	category, categoryOK := normalizedVulnerabilityFactCategory(fact.Category)
	severity, severityOK := normalizedVulnerabilityFactSeverity(fact.Severity)
	if (fact.Source != "" && fact.Source != source) || !categoryOK || !severityOK ||
		!validVulnerabilityText(fact.AdvisoryID, 1, MaxVulnerabilityAdvisoryBytes) ||
		!validVulnerabilityText(fact.CVE, 0, MaxVulnerabilityCVEBytes) ||
		!validVulnerabilityText(fact.Component, 1, MaxVulnerabilityComponentBytes) ||
		!validVulnerabilityText(fact.InstanceKey, 0, MaxVulnerabilityInstanceBytes) ||
		!validVulnerabilityText(fact.Version, 0, MaxVulnerabilityVersionBytes) ||
		!validVulnerabilityText(fact.FixedVersion, 0, MaxVulnerabilityVersionBytes) ||
		!validVulnerabilityText(fact.Summary, 0, MaxVulnerabilitySummaryBytes) ||
		len(fact.Aliases) > MaxVulnerabilityAliases ||
		len(fact.SiteID) > MaxVulnerabilityWriteBatchBytes ||
		len(fact.SiteDocRootProof) > MaxVulnerabilityWriteBatchBytes {
		return 0, false
	}

	cost := vulnerabilityFactFixedCost + len(source) + len(fact.AdvisoryID) + len(fact.CVE) +
		len(category) + len(fact.Component) + len(fact.InstanceKey) + len(fact.SiteID) +
		len(fact.SiteDocRootProof) + len(fact.Version) + len(fact.FixedVersion) + len(severity) +
		len(fact.Summary)
	for _, alias := range fact.Aliases {
		if !validVulnerabilityText(alias, 1, MaxVulnerabilityAliasBytes) {
			return 0, false
		}
		cost += len(alias)
	}
	if vulnerabilityDetailEncodedSize(fact.Summary, fact.Aliases) > MaxVulnerabilityDetailJSONBytes {
		return 0, false
	}
	return cost, true
}

func normalizedVulnerabilityFactCategory(value string) (string, bool) {
	if value == "" {
		return "system", true
	}
	if !validVulnerabilityText(value, 1, MaxVulnerabilityCategoryBytes) {
		return "", false
	}
	_, ok := validVulnerabilityCategories[value]
	return value, ok
}

func normalizedVulnerabilityFactSeverity(value string) (string, bool) {
	if !validVulnerabilityText(value, 1, MaxVulnerabilityCategoryBytes) {
		return "", false
	}
	_, ok := validSeverities[value]
	return value, ok
}

// vulnerabilityDetailEncodedSize 对齐 encoding/json 的默认 HTML 转义语义，避免
// 为了判定 detail 上限而在第一遍为每条事实分配临时 JSON。输入已先证明 UTF-8。
func vulnerabilityDetailEncodedSize(summary string, aliases []string) int {
	size := len(`{"aliases":`) + len(`,"summary":`) + 1
	if aliases == nil {
		size += len("null")
	} else {
		size += 2 // []
		for i, alias := range aliases {
			if i > 0 {
				size++
			}
			size += jsonStringEncodedSize(alias)
		}
	}
	return size + jsonStringEncodedSize(summary)
}

func jsonStringEncodedSize(value string) int {
	size := 2 // quotes
	for _, r := range value {
		switch {
		case r == '\\' || r == '"' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
			size += 2
		case r < 0x20 || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029':
			size += 6
		default:
			size += utf8.RuneLen(r)
		}
	}
	return size
}
