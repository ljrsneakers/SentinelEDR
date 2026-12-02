package storage

import (
	"errors"
	"time"
	"unicode"
	"unicode/utf8"
)

// 资产只读成功值预算。hostname/version 复用接入边界既有上限；其余文本是
// M4.136a 为管理 API 读取新增的固定预算。本文件只保护读侧，不改变入册、心跳或
// 离线扫描的写入/重试语义。
const (
	MaxAssetHostnameBytes  = 255
	MaxAssetVersionBytes   = 128
	MaxAssetOSBytes        = 64
	MaxAssetOSVersionBytes = 128
	MaxAssetPanelBytes     = 32
	MaxAssetListBatchBytes = 256 << 10

	assetServerFixedCost = 256
	assetAgentFixedCost  = 224
)

// ErrInvalidAssetResult 是 PostgreSQL 或替代 Store 返回畸形/超量资产成功值时的固定
// 类别。不得包装原 hostname、版本、地址或其它动态正文。
var ErrInvalidAssetResult = errors.New("invalid asset result")

var (
	ErrAgentLifecycleVersionConflict   = errors.New("storage: agent lifecycle version conflict")
	ErrAgentLifecycleActorUnauthorized = errors.New("storage: agent lifecycle actor unauthorized")
)

var validAssetStatuses = map[string]struct{}{
	"online": {}, "offline": {}, "degraded": {}, "enrolling": {}, "revoked": {},
}

// ValidateServerList 验证生效页大小、每行语义与整页动态成本。任一坏行整页失败，
// 禁止跳行、截断或把前缀伪装为正常分页。
func ValidateServerList(items []Server, limit int) error {
	limit = ClampAssetLimit(limit)
	if len(items) > limit {
		return ErrInvalidAssetResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := assetServerCost(items[i])
		_, duplicate := seen[items[i].ID]
		if !ok || duplicate || cost > MaxAssetListBatchBytes-used ||
			(i > 0 && !assetTupleBefore(items[i-1].CreatedAt, items[i-1].ID,
				items[i].CreatedAt, items[i].ID)) {
			return ErrInvalidAssetResult
		}
		seen[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// ValidateServer 验证单台服务器详情，使用与列表完全相同的行语义。
func ValidateServer(item Server) error {
	if _, ok := assetServerCost(item); !ok {
		return ErrInvalidAssetResult
	}
	return nil
}

// ValidateAgentList 验证生效页大小、每行语义与整页动态成本。
func ValidateAgentList(items []Agent, limit int) error {
	limit = ClampAssetLimit(limit)
	if len(items) > limit {
		return ErrInvalidAssetResult
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := assetAgentCost(items[i])
		_, duplicate := seen[items[i].ID]
		if !ok || duplicate || cost > MaxAssetListBatchBytes-used ||
			(i > 0 && !assetTupleBefore(items[i-1].CreatedAt, items[i-1].ID,
				items[i].CreatedAt, items[i].ID)) {
			return ErrInvalidAssetResult
		}
		seen[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// ValidateAgent 验证单个 Agent 详情，复用列表完全相同的字段与时间语义。
func ValidateAgent(item Agent) error {
	if _, ok := assetAgentCost(item); !ok {
		return ErrInvalidAssetResult
	}
	return nil
}

// assetTupleBefore 要求 current 在 (created_at DESC,id DESC) 全序中严格位于 previous
// 之后。时间相同时 UUID 采用规范小写文本比较，等价于 PostgreSQL uuid 的字节顺序。
func assetTupleBefore(previousTime time.Time, previousID string, currentTime time.Time, currentID string) bool {
	return currentTime.Before(previousTime) ||
		(currentTime.Equal(previousTime) && currentID < previousID)
}

func assetServerCost(item Server) (int, bool) {
	if !validFindingUUID(item.ID) ||
		!validAssetText(item.Hostname, MaxAssetHostnameBytes, false) ||
		!validChainIP(item.PrimaryIP) ||
		!validAssetText(item.OS, MaxAssetOSBytes, true) ||
		!validAssetText(item.OSVersion, MaxAssetOSVersionBytes, true) ||
		!validAssetText(item.Panel, MaxAssetPanelBytes, true) ||
		item.AgentCount < 0 || item.AgentCount > 1 ||
		!validFindingTime(item.CreatedAt) {
		return 0, false
	}
	if _, ok := validAssetStatuses[item.Status]; !ok {
		return 0, false
	}
	if item.LastSeenAt != nil {
		if !validFindingTime(*item.LastSeenAt) || item.LastSeenAt.Before(item.CreatedAt) {
			return 0, false
		}
	}
	return assetServerFixedCost + len(item.ID) + len(item.Hostname) + len(item.PrimaryIP) +
		len(item.OS) + len(item.OSVersion) + len(item.Panel) + len(item.Status), true
}

func assetAgentCost(item Agent) (int, bool) {
	if !validFindingUUID(item.ID) || !validFindingUUID(item.ServerID) ||
		!validAssetText(item.Hostname, MaxAssetHostnameBytes, false) ||
		!validAssetText(item.Version, MaxAssetVersionBytes, true) ||
		item.LifecycleVersion < 1 || item.LifecycleVersion > 9007199254740991 ||
		!validFindingTime(item.CreatedAt) {
		return 0, false
	}
	if _, ok := validAssetStatuses[item.Status]; !ok {
		return 0, false
	}
	if item.LastHeartbeat != nil {
		if !validFindingTime(*item.LastHeartbeat) || item.LastHeartbeat.Before(item.CreatedAt) {
			return 0, false
		}
	}
	if item.EnrolledAt != nil {
		if !validFindingTime(*item.EnrolledAt) || item.EnrolledAt.Before(item.CreatedAt) {
			return 0, false
		}
	}
	if item.RevokedAt != nil {
		if item.Status != "revoked" || !validFindingTime(*item.RevokedAt) || item.RevokedAt.Before(item.CreatedAt) {
			return 0, false
		}
	}
	return assetAgentFixedCost + len(item.ID) + len(item.ServerID) + len(item.Hostname) +
		len(item.Version) + len(item.Status), true
}

// ValidateRevokeAgentInput 对 direct Store 调用执行与 HTTP 边界相同的 UUID/版本约束。
func ValidateRevokeAgentInput(in RevokeAgentInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.AgentID) ||
		in.ExpectedLifecycleVersion < 1 || in.ExpectedLifecycleVersion >= 9007199254740991 {
		return ErrInvalidAssetResult
	}
	return nil
}

// ValidateAgentRevocation 验证 Store 的成功值；吊销完成时间必须可序列化，且版本是
// expected+1 后仍处于浏览器安全整数范围内。
func ValidateAgentRevocation(item AgentRevocation) error {
	if !ValidLoginUUID(item.ID) || !ValidLoginUUID(item.ServerID) || item.Status != "revoked" ||
		item.LifecycleVersion < 2 || item.LifecycleVersion > 9007199254740991 ||
		!validFindingTime(item.RevokedAt) {
		return ErrInvalidAssetResult
	}
	return nil
}

func validAssetText(value string, maximum int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
