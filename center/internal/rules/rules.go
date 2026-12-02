// Package rules 定义控制台可管理的租户增量检测规则契约。
//
// 这类规则只对 Center 已收到的事件做确定性匹配，并用于新建或抬升 finding；它们
// 不替代 Agent 内置检测，也没有“放行/降级”动作。Schema 字段是持久化判别器，避免
// 将历史上其它形态的 conditions JSON 误当成当前运行时规则执行。
package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/model"
)

const (
	SchemaEventV1 = "event-v1"
	MaxNameRunes  = 80
)

var (
	validEventTypes = map[string]struct{}{
		"fim": {}, "webshell": {}, "ssh": {}, "process": {}, "network": {},
		"weblog": {}, "honeypot": {}, "integrity": {}, "vuln": {}, "other": {},
	}
	validSeverities = map[string]struct{}{
		"info": {}, "low": {}, "medium": {}, "high": {}, "critical": {},
	}
	validEntityKeys = map[string]struct{}{
		"ip": {}, "file": {}, "user": {}, "pid": {}, "url": {}, "session": {},
	}
	dataKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// Conditions 是 event-v1 的 AND 匹配条件。category 在 Rule 顶层匹配事件类型；
// 其余字段均为可选收紧条件。DataEquals 只匹配字符串型事件数据，避免模糊类型转换。
type Conditions struct {
	Schema             string            `json:"schema"`
	MinSourceScore     int               `json:"min_source_score"`
	SourceSeverities   []string          `json:"source_severities,omitempty"`
	RequiredEntityKeys []string          `json:"required_entity_keys,omitempty"`
	DataEquals         map[string]string `json:"data_equals,omitempty"`
}

// Rule 是 API、PostgreSQL 与 Worker 共享的规则投影。
type Rule struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Category   string     `json:"category"`
	Conditions Conditions `json:"conditions"`
	Score      int        `json:"score"`
	Severity   string     `json:"severity"`
	Enabled    bool       `json:"enabled"`
	Version    int        `json:"version"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// Input 是规则创建/更新的可写字段。更新接口另带当前 version 做乐观并发控制。
type Input struct {
	Name       string
	Category   string
	Conditions Conditions
	Score      int
	Severity   string
	Enabled    bool
}

// NormalizeAndValidate 归一化受控词表与集合，并拒绝无界或含糊的输入。
func NormalizeAndValidate(in Input) (Input, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	in.Severity = strings.ToLower(strings.TrimSpace(in.Severity))
	in.Conditions.Schema = SchemaEventV1

	if in.Name == "" || !utf8.ValidString(in.Name) || utf8.RuneCountInString(in.Name) > MaxNameRunes || hasControlRune(in.Name) {
		return Input{}, fmt.Errorf("name must be 1-%d characters", MaxNameRunes)
	}
	if _, ok := validEventTypes[in.Category]; !ok {
		return Input{}, fmt.Errorf("invalid category")
	}
	if in.Score < 0 || in.Score > 100 {
		return Input{}, fmt.Errorf("score must be between 0 and 100")
	}
	if _, ok := validSeverities[in.Severity]; !ok {
		return Input{}, fmt.Errorf("invalid severity")
	}
	if in.Conditions.MinSourceScore < 0 || in.Conditions.MinSourceScore > 100 {
		return Input{}, fmt.Errorf("min_source_score must be between 0 and 100")
	}

	var err error
	in.Conditions.SourceSeverities, err = normalizeSet(in.Conditions.SourceSeverities, 5, func(value string) bool {
		_, ok := validSeverities[value]
		return ok
	})
	if err != nil {
		return Input{}, fmt.Errorf("source_severities: %w", err)
	}
	in.Conditions.RequiredEntityKeys, err = normalizeSet(in.Conditions.RequiredEntityKeys, 6, func(value string) bool {
		_, ok := validEntityKeys[value]
		return ok
	})
	if err != nil {
		return Input{}, fmt.Errorf("required_entity_keys: %w", err)
	}
	if len(in.Conditions.DataEquals) > 8 {
		return Input{}, fmt.Errorf("data_equals: too many entries")
	}
	for key, value := range in.Conditions.DataEquals {
		if !dataKeyPattern.MatchString(key) {
			return Input{}, fmt.Errorf("data_equals: invalid key")
		}
		if value == "" || utf8.RuneCountInString(value) > 128 {
			return Input{}, fmt.Errorf("data_equals: values must be 1-128 characters")
		}
	}
	return in, nil
}

func hasControlRune(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func normalizeSet(values []string, limit int, allowed func(string) bool) ([]string, error) {
	if len(values) > limit {
		return nil, fmt.Errorf("too many values")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		if !allowed(value) {
			return nil, fmt.Errorf("invalid value %q", raw)
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

// Match 判断事件是否满足规则。规则本身必须已通过 NormalizeAndValidate。
func Match(rule Rule, event model.Event) bool {
	if !rule.Enabled || rule.Conditions.Schema != SchemaEventV1 || rule.Category != event.Type {
		return false
	}
	if event.Score < rule.Conditions.MinSourceScore {
		return false
	}
	if len(rule.Conditions.SourceSeverities) > 0 && !contains(rule.Conditions.SourceSeverities, strings.ToLower(event.Severity)) {
		return false
	}
	for _, key := range rule.Conditions.RequiredEntityKeys {
		if strings.TrimSpace(event.Entities[key]) == "" {
			return false
		}
	}
	for key, expected := range rule.Conditions.DataEquals {
		actual, ok := event.Data[key].(string)
		if !ok || actual != expected {
			return false
		}
	}
	return true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// SeverityRank 提供规则选择与“只抬升”判定共用的稳定顺序。
func SeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return -1
	}
}
