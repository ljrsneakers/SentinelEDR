package storage

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/rules"
)

// 规则读侧预算复用写入口与 M4.38 Worker 已冻结的字段成本；conditions 的 16 KiB
// 是 SQL 物化前的完整 JSONB 文本上限。管理页与 Worker 批次分别计费，禁止截断成功。
const (
	MaxSecurityRuleNameBytes       = rules.MaxNameRunes * 4
	MaxSecurityRuleTokenBytes      = 64
	MaxSecurityRuleDataValueBytes  = 128 * 4
	MaxSecurityRuleConditionsBytes = 16 << 10
	MaxSecurityRuleListBatchBytes  = 2 << 20
	securityRuleFixedCost          = 256
)

// ValidateSecurityRuleList 验证管理页。任一坏行使整页失败，不跳行、不截断。
func ValidateSecurityRuleList(items []rules.Rule, limit int) error {
	limit = ClampSecurityRuleLimit(limit)
	if len(items) > limit {
		return ErrInvalidSecurityRuleResult
	}
	return validateSecurityRuleBatch(items, MaxSecurityRuleListBatchBytes, false, securityRuleManagementOrder)
}

// ValidateEnabledSecurityRules 验证 PostgreSQL Worker Reader 的成功值。允许恰好
// 1025 条探针值，以便调用方可靠识别超出 1024 的整批并失败关闭。
func ValidateEnabledSecurityRules(items []rules.Rule) error {
	if len(items) > MaxEnabledSecurityRules+1 {
		return ErrInvalidSecurityRuleResult
	}
	return validateSecurityRuleBatch(items, MaxSecurityRuleListBatchBytes*8, true, securityRuleRuntimeOrder)
}

// ValidateSecurityRule 验证 create/update 的单条成功值，不归一化异常返回。
func ValidateSecurityRule(item rules.Rule) error {
	if _, ok := securityRuleCost(item, false); !ok {
		return ErrInvalidSecurityRuleResult
	}
	return nil
}

type securityRuleOrder uint8

const (
	securityRuleManagementOrder securityRuleOrder = iota
	securityRuleRuntimeOrder
)

func validateSecurityRuleBatch(items []rules.Rule, budget int, enabledOnly bool, order securityRuleOrder) error {
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := securityRuleCost(items[i], enabledOnly)
		if !ok || cost > budget-used {
			return ErrInvalidSecurityRuleResult
		}
		if _, exists := seen[items[i].ID]; exists {
			return ErrInvalidSecurityRuleResult
		}
		seen[items[i].ID] = struct{}{}
		if i > 0 && !securityRulePrecedes(items[i-1], items[i], order) {
			return ErrInvalidSecurityRuleResult
		}
		used += cost
	}
	return nil
}

// securityRulePrecedes 复验 PostgreSQL 的权威全序。管理页的 name 使用显式 C
// collation，等价于 Go 字符串的 UTF-8 字节序；Worker 路径只按实际执行优先级排序，
// 不让展示名称或数据库默认 collation 改变 bestMatch。
func securityRulePrecedes(left, right rules.Rule, order securityRuleOrder) bool {
	if order == securityRuleManagementOrder && left.Enabled != right.Enabled {
		return left.Enabled
	}
	leftSeverity, rightSeverity := rules.SeverityRank(left.Severity), rules.SeverityRank(right.Severity)
	if leftSeverity != rightSeverity {
		return leftSeverity > rightSeverity
	}
	if left.Score != right.Score {
		return left.Score > right.Score
	}
	if order == securityRuleManagementOrder && left.Name != right.Name {
		return left.Name < right.Name
	}
	return left.ID < right.ID
}

func securityRuleCost(item rules.Rule, enabledOnly bool) (int, bool) {
	if !validFindingUUID(item.ID) || item.Version < 1 ||
		!validFindingTime(item.CreatedAt) || !validFindingTime(item.UpdatedAt) ||
		item.UpdatedAt.Before(item.CreatedAt) || enabledOnly && !item.Enabled ||
		!validSecurityRuleText(item.Name, 1, MaxSecurityRuleNameBytes) ||
		len(item.Category) == 0 || len(item.Category) > MaxSecurityRuleTokenBytes ||
		len(item.Severity) == 0 || len(item.Severity) > MaxSecurityRuleTokenBytes ||
		len(item.Conditions.Schema) == 0 || len(item.Conditions.Schema) > MaxSecurityRuleTokenBytes {
		return 0, false
	}

	normalized, err := rules.NormalizeAndValidate(rules.Input{
		Name: item.Name, Category: item.Category, Conditions: item.Conditions,
		Score: item.Score, Severity: item.Severity, Enabled: item.Enabled,
	})
	if err != nil || !sameSecurityRuleInput(item, normalized) {
		return 0, false
	}

	conditions, err := json.Marshal(item.Conditions)
	if err != nil || len(conditions) > MaxSecurityRuleConditionsBytes {
		return 0, false
	}
	cost := securityRuleFixedCost + len(item.ID) + len(item.Name) + len(item.Category) +
		len(item.Severity) + len(conditions)
	return cost, cost <= MaxSecurityRuleListBatchBytes
}

func sameSecurityRuleInput(item rules.Rule, normalized rules.Input) bool {
	if item.Name != normalized.Name || item.Category != normalized.Category ||
		item.Score != normalized.Score || item.Severity != normalized.Severity ||
		item.Enabled != normalized.Enabled || item.Conditions.Schema != normalized.Conditions.Schema ||
		item.Conditions.MinSourceScore != normalized.Conditions.MinSourceScore ||
		!sameStrings(item.Conditions.SourceSeverities, normalized.Conditions.SourceSeverities) ||
		!sameStrings(item.Conditions.RequiredEntityKeys, normalized.Conditions.RequiredEntityKeys) ||
		len(item.Conditions.DataEquals) != len(normalized.Conditions.DataEquals) {
		return false
	}
	for key, value := range item.Conditions.DataEquals {
		if normalized.Conditions.DataEquals[key] != value || len(key) > MaxSecurityRuleTokenBytes ||
			len(value) > MaxSecurityRuleDataValueBytes || !utf8.ValidString(value) {
			return false
		}
	}
	return true
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func validSecurityRuleText(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}

// CloneSecurityRules 冻结 Store/替代实现返回的可变集合，避免响应编码期间被并发修改。
func CloneSecurityRules(items []rules.Rule) []rules.Rule {
	if items == nil {
		return nil
	}
	cloned := append([]rules.Rule(nil), items...)
	for i := range cloned {
		cloned[i].Conditions.SourceSeverities = append([]string(nil), items[i].Conditions.SourceSeverities...)
		cloned[i].Conditions.RequiredEntityKeys = append([]string(nil), items[i].Conditions.RequiredEntityKeys...)
		if items[i].Conditions.DataEquals != nil {
			cloned[i].Conditions.DataEquals = make(map[string]string, len(items[i].Conditions.DataEquals))
			for key, value := range items[i].Conditions.DataEquals {
				cloned[i].Conditions.DataEquals[key] = value
			}
		}
	}
	return cloned
}
