package storage

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 告警策略的管理面预算。标准控制台只支持三个固定通道，列表最多三条；
// 第 4 条仅作为 PostgreSQL 超量探针，不得作为正常结果返回。
const (
	MaxAlertChannelPolicies  = 3
	MaxAlertChannelNameRunes = 80
	MaxAlertChannelNameBytes = MaxAlertChannelNameRunes * utf8.UTFMax
	MaxAlertChannelKindBytes = len(AlertChannelTelegram)
)

// ErrInvalidAlertChannelPolicyResult 是数据库或替代 Store 返回畸形策略成功值时的
// 固定类别。不得包装 name、kind、底层错误或其它动态正文。
var ErrInvalidAlertChannelPolicyResult = errors.New("invalid alert channel policy result")

// ValidateAlertChannelPolicyInput 在 SQL 前冻结可写策略，避免直接 Store 调用绕过 API。
func ValidateAlertChannelPolicyInput(input AlertChannelPolicyInput) error {
	if !validAlertChannelName(input.Name) || !validAlertChannelKind(input.Kind) {
		return ErrInvalidAlertChannelPolicyResult
	}
	if _, ok := validSeverities[input.MinSeverity]; !ok {
		return ErrInvalidAlertChannelPolicyResult
	}
	if input.ExpectedVersion < 0 || input.ExpectedVersion >= MaxAlertPolicyVersion {
		return ErrInvalidAlertChannelPolicyResult
	}
	return nil
}

// ValidateAlertChannelPolicy 验证单条 list/upsert 成功值。
func ValidateAlertChannelPolicy(policy AlertChannelPolicy) error {
	if !validFindingUUID(policy.ID) || !validAlertChannelName(policy.Name) ||
		!validAlertChannelKind(policy.Kind) || !validFindingTime(policy.CreatedAt) ||
		!validFindingTime(policy.UpdatedAt) || policy.UpdatedAt.Before(policy.CreatedAt) ||
		policy.Version < 1 || policy.Version > MaxAlertPolicyVersion {
		return ErrInvalidAlertChannelPolicyResult
	}
	if _, ok := validSeverities[policy.MinSeverity]; !ok {
		return ErrInvalidAlertChannelPolicyResult
	}
	return nil
}

// ValidateAlertChannelPolicyForInput 额外绑定 upsert 的成功值与已冻结输入，防止替代
// Store 返回另一通道或另一策略却被 API 当作本次写入成功。
func ValidateAlertChannelPolicyForInput(policy AlertChannelPolicy, input AlertChannelPolicyInput) error {
	if ValidateAlertChannelPolicyInput(input) != nil || ValidateAlertChannelPolicy(policy) != nil ||
		policy.Name != input.Name || policy.Kind != input.Kind ||
		policy.MinSeverity != input.MinSeverity || policy.Enabled != input.Enabled ||
		policy.Version != input.ExpectedVersion+1 {
		return ErrInvalidAlertChannelPolicyResult
	}
	return nil
}

// ValidateAlertChannelPolicyList 验证固定两通道集合。任一坏行、重复 kind 或第 3 条
// 都使整批失败，禁止丢弃坏行后返回看似正常的策略页。
func ValidateAlertChannelPolicyList(items []AlertChannelPolicy) error {
	if len(items) > MaxAlertChannelPolicies {
		return ErrInvalidAlertChannelPolicyResult
	}
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		if ValidateAlertChannelPolicy(items[i]) != nil {
			return ErrInvalidAlertChannelPolicyResult
		}
		if _, exists := seen[items[i].Kind]; exists {
			return ErrInvalidAlertChannelPolicyResult
		}
		seen[items[i].Kind] = struct{}{}
	}
	return nil
}

// CloneAlertChannelPolicies 冻结替代 Store 的可变切片，避免验证后响应编码期间被改写。
func CloneAlertChannelPolicies(items []AlertChannelPolicy) []AlertChannelPolicy {
	if items == nil {
		return nil
	}
	return append([]AlertChannelPolicy(nil), items...)
}

func validAlertChannelKind(kind string) bool {
	return kind == AlertChannelTelegram || kind == AlertChannelWebhook || kind == AlertChannelEmail
}

func validAlertChannelName(name string) bool {
	if name == "" || len(name) > MaxAlertChannelNameBytes || !utf8.ValidString(name) ||
		utf8.RuneCountInString(name) > MaxAlertChannelNameRunes || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
