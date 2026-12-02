package storage

import (
	"context"
	"errors"

	"github.com/sentineledr/center/internal/rules"
)

var (
	// ErrSecurityRuleNameConflict 表示同一租户已有同名 event-v1 规则。
	ErrSecurityRuleNameConflict = errors.New("security rule name conflict")
	// ErrSecurityRuleVersionConflict 表示规则已被其它管理员更新或不再存在。
	ErrSecurityRuleVersionConflict = errors.New("security rule version conflict")
	// ErrInvalidSecurityRuleResult 表示规则 Reader 返回了畸形或超预算成功值。
	ErrInvalidSecurityRuleResult = errors.New("invalid security rule result")
	// ErrSecurityRuleEnabledCapacity 表示租户已占满运行时启用规则容量。
	ErrSecurityRuleEnabledCapacity = errors.New("security rule enabled capacity reached")
	// ErrSecurityRuleActorUnauthorized 表示规则写入的 actor 不再是同组织有效 owner/admin。
	ErrSecurityRuleActorUnauthorized = errors.New("security rule actor unauthorized")
)

const (
	DefaultSecurityRuleLimit = 50
	MaxSecurityRuleLimit     = 200
	MaxEnabledSecurityRules  = 1024
)

// SecurityRuleQuery 是管理端规则历史的 offset 分页条件。Worker 使用独立的
// ListEnabledSecurityRules，避免把管理历史总量误当成运行时启用上限。
type SecurityRuleQuery struct {
	OrgID  string
	Limit  int
	Offset int
}

// ClampSecurityRuleLimit 应用管理端列表的默认/上限边界。
func ClampSecurityRuleLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultSecurityRuleLimit
	case n > MaxSecurityRuleLimit:
		return MaxSecurityRuleLimit
	default:
		return n
	}
}

// SecurityRuleReader 是 Worker 的只读规则面。只返回当前租户、当前 schema 的规则，
// 全局内置规则及历史 DSL 均不进入这条控制台执行链。
type SecurityRuleReader interface {
	ListEnabledSecurityRules(ctx context.Context, orgID string) ([]rules.Rule, error)
}

// SecurityRuleStore 是管理 API 的租户隔离读写面。规则不提供 DELETE：停用可保留
// 审计来源，更新通过 expectedVersion 防止多管理员静默互相覆盖。
type SecurityRuleStore interface {
	SecurityRuleReader
	ListSecurityRules(ctx context.Context, query SecurityRuleQuery) ([]rules.Rule, error)
	CreateSecurityRule(ctx context.Context, orgID, actorUserID string, in rules.Input) (rules.Rule, error)
	UpdateSecurityRule(ctx context.Context, orgID, actorUserID, id string, expectedVersion int, in rules.Input) (rules.Rule, error)
}
