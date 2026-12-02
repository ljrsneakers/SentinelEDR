package storage

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"
	"unicode/utf8"
)

// 攻击链只读成功值预算。只约束管理 API 的读取边界，不改变 Worker 的写入与
// durable-or-retry 语义；旧数据或未来写入的超限行会使整页/整条详情固定失败，等待
// 带外修复，禁止截断后伪装成完整证据。
const (
	MaxChainTitleBytes        = 4 << 10
	MaxChainStageBytes        = 64
	MaxChainIPBytes           = 64
	MaxChainActionBytes       = 4 << 10
	MaxChainDescriptionBytes  = 64 << 10
	MaxChainEntities          = 64
	MaxChainEntityKeyBytes    = 64
	MaxChainEntityValueBytes  = 8 << 10
	MaxChainEntitiesJSONBytes = 128 << 10
	MaxChainTimelineEvents    = 4096
	MaxChainResultBatchBytes  = 2 << 20

	chainHeadFixedCost  = 256
	chainEventFixedCost = 192
)

// ErrInvalidChainResult 是 PostgreSQL 或替代 Store 返回畸形/超量攻击链成功值时的
// 固定错误类别。不得包装原字段、JSON 正文或依赖错误。
var ErrInvalidChainResult = errors.New("invalid chain result")

// ValidateChainList 验证生效页大小、链头字段及整页累计动态成本。任一异常整页失败。
func ValidateChainList(items []Chain, limit int) error {
	limit = ClampChainLimit(limit)
	if len(items) > limit {
		return ErrInvalidChainResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := chainHeadCost(items[i])
		if !ok || cost > MaxChainResultBatchBytes-used {
			return ErrInvalidChainResult
		}
		if _, duplicate := seen[items[i].ID]; duplicate {
			return ErrInvalidChainResult
		}
		seen[items[i].ID] = struct{}{}
		if i > 0 {
			previousActivity := chainActivityTime(items[i-1])
			activity := chainActivityTime(items[i])
			if previousActivity.Before(activity) ||
				(previousActivity.Equal(activity) && items[i-1].ID <= items[i].ID) {
				return ErrInvalidChainResult
			}
		}
		used += cost
	}
	return nil
}

// chainActivityTime 必须与 ListChains 的 COALESCE(last_at,created_at) 排序表达式保持一致。
// LastAt 为 nil 时回落 CreatedAt；两者均已由 chainHeadCost 验证可表示。
func chainActivityTime(chain Chain) time.Time {
	if chain.LastAt != nil {
		return *chain.LastAt
	}
	return chain.CreatedAt
}

// ValidateChainDetail 验证链头、非 nil 时间线、严格递增的正序号、每步字段/实体快照及
// 整条详情累计成本。EventCount 不要求等于 len(Timeline)：两次 SQL 查询可能观察到并发
// append 的不同快照；两者各自仍须不超过同一硬上限。
func ValidateChainDetail(detail ChainDetail) error {
	headCost, ok := chainHeadCost(detail.Chain)
	if !ok || detail.Timeline == nil || len(detail.Timeline) > MaxChainTimelineEvents {
		return ErrInvalidChainResult
	}
	used := headCost
	previousSeq := 0
	for i := range detail.Timeline {
		event := detail.Timeline[i]
		if event.Seq <= previousSeq {
			return ErrInvalidChainResult
		}
		previousSeq = event.Seq
		cost, valid := chainEventCost(event)
		if !valid || cost > MaxChainResultBatchBytes-used {
			return ErrInvalidChainResult
		}
		used += cost
	}
	return nil
}

func chainHeadCost(chain Chain) (int, bool) {
	if !validFindingUUID(chain.ID) || !validFindingUUID(chain.ServerID) ||
		(chain.SiteID != "" && !validFindingUUID(chain.SiteID)) ||
		!validChainIP(chain.SrcIP) || !validChainText(chain.Title, MaxChainTitleBytes, true) ||
		!validChainSlug(chain.Stage, true) || chain.TotalScore < 0 || chain.TotalScore > 100 ||
		chain.EventCount < 0 || chain.EventCount > MaxChainTimelineEvents ||
		!validFindingTime(chain.CreatedAt) {
		return 0, false
	}
	if _, ok := validSeverities[chain.Severity]; !ok {
		return 0, false
	}
	if _, ok := validFindingStatuses[chain.Status]; !ok {
		return 0, false
	}
	if chain.StartedAt != nil && !validFindingTime(*chain.StartedAt) {
		return 0, false
	}
	if chain.LastAt != nil && !validFindingTime(*chain.LastAt) {
		return 0, false
	}
	if chain.StartedAt != nil && chain.LastAt != nil && chain.StartedAt.After(*chain.LastAt) {
		return 0, false
	}
	return chainHeadFixedCost + len(chain.ID) + len(chain.ServerID) + len(chain.SiteID) +
		len(chain.SrcIP) + len(chain.Title) + len(chain.Stage) + len(chain.Severity) +
		len(chain.Status), true
}

func chainEventCost(event ChainEvent) (int, bool) {
	if event.Seq <= 0 || (event.FindingID != "" && !validFindingUUID(event.FindingID)) ||
		!validFindingTime(event.OccurredAt) || !validChainSlug(event.Tactic, true) ||
		!validChainText(event.Action, MaxChainActionBytes, false) ||
		!validChainText(event.Description, MaxChainDescriptionBytes, true) {
		return 0, false
	}
	beforeCost, ok := chainEntitiesCost(event.EntityBefore)
	if !ok {
		return 0, false
	}
	afterCost, ok := chainEntitiesCost(event.EntityAfter)
	if !ok {
		return 0, false
	}
	cost := chainEventFixedCost + len(event.FindingID) + len(event.Tactic) +
		len(event.Action) + len(event.Description)
	if cost > MaxChainResultBatchBytes-beforeCost ||
		cost+beforeCost > MaxChainResultBatchBytes-afterCost {
		return 0, false
	}
	return cost + beforeCost + afterCost, true
}

func chainEntitiesCost(entities map[string]string) (int, bool) {
	if len(entities) > MaxChainEntities {
		return 0, false
	}
	used := 0
	for key, value := range entities {
		if !validChainText(key, MaxChainEntityKeyBytes, false) ||
			!validChainText(value, MaxChainEntityValueBytes, true) ||
			len(key) > MaxChainResultBatchBytes-used {
			return 0, false
		}
		used += len(key)
		if len(value) > MaxChainResultBatchBytes-used {
			return 0, false
		}
		used += len(value)
	}
	encoded, err := json.Marshal(entities)
	if err != nil || len(encoded) > MaxChainEntitiesJSONBytes {
		return 0, false
	}
	return used, true
}

func validChainText(value string, maximum int, allowEmpty bool) bool {
	return (allowEmpty || value != "") && len(value) <= maximum && utf8.ValidString(value)
}

func validChainSlug(value string, allowEmpty bool) bool {
	if value == "" {
		return allowEmpty
	}
	if len(value) > MaxChainStageBytes || !utf8.ValidString(value) {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func validChainIP(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > MaxChainIPBytes || !utf8.ValidString(value) {
		return false
	}
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.String() == value
}
