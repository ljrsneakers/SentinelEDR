package storage

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 命令历史只读成功值预算。字段上限复用接入侧已经冻结的下发/ACK 契约；本文件
// 只保护管理 API 的历史读取，不改变入队、心跳下发或 ACK 完成语义。
const (
	MaxCommandActionBytes    = 32
	MaxCommandIPBytes        = 64
	MaxCommandReasonBytes    = 4 << 10
	MaxCommandDetailBytes    = 256
	MaxCommandListBatchBytes = 1 << 20
	MaxPendingCommands       = 32

	commandViewFixedCost = 256
)

// ErrInvalidCommandList 表示 PostgreSQL 或替代 Reader 返回了畸形、超量的历史页。
// 错误正文固定，禁止包装 reason、detail、地址或其它动态值。
var ErrInvalidCommandList = errors.New("invalid command list")

// ErrInvalidCommandRow 表示 CommandStore 收到了不能安全下发给 Agent 的入队值。
// 错误正文固定，禁止包装组织、Agent、Finding、地址或 reason。
var ErrInvalidCommandRow = errors.New("invalid command row")

// ErrInvalidCommandEnqueueResult 表示 CommandStore 返回了不能证明为新命令身份的成功值。
// 空 ID 仍表示既有 pending/delivered 命令去重成功。
var ErrInvalidCommandEnqueueResult = errors.New("invalid command enqueue result")

// ErrInvalidCommandResult 表示 CommandStore 收到了不能证明为规范 Agent 身份或某条
// 命令终态的 ACK。错误正文固定，禁止包装 Agent、命令身份、状态或 detail。
var ErrInvalidCommandResult = errors.New("invalid command result")

// ErrInvalidPendingCommands 表示待发命令请求或 PostgreSQL/替代 Store 成功批次
// 无法证明满足单拍资源、字段与入队顺序契约。错误正文不得携带 Agent 或命令值。
var ErrInvalidPendingCommands = errors.New("invalid pending commands")

// ValidateCommandRow 冻结协作写者可持久化的命令值，确保任何成功入队行都能通过
// heartbeat 的下发边界。旧坏行仍须带外处置，禁止在读取时静默截断或跳过。
func ValidateCommandRow(row CommandRow) error {
	addr, err := netip.ParseAddr(row.IP)
	if !validFindingUUID(row.OrgID) || !validFindingUUID(row.AgentID) ||
		(row.ActorUserID != "" && !validFindingUUID(row.ActorUserID)) ||
		(row.SourceFinding != "" && !validFindingUUID(row.SourceFinding)) ||
		(row.Action != CmdBlockIP && row.Action != CmdUnblockIP) ||
		err != nil || addr.Zone() != "" || addr.String() != row.IP ||
		!validCommandWriteText(row.Reason, MaxCommandReasonBytes, true) ||
		row.TTLSec < 0 || int64(row.TTLSec) > math.MaxInt32 {
		return ErrInvalidCommandRow
	}
	return nil
}

// ValidateCommandEnqueueResult 验证 PostgreSQL 或替代 Store 的入队成功身份。
// 空值是幂等去重；非空值必须是数据库 uuid::text 同形的规范小写 UUID。
func ValidateCommandEnqueueResult(id string) error {
	if id != "" && !validFindingUUID(id) {
		return ErrInvalidCommandEnqueueResult
	}
	return nil
}

func validatePendingCommandsRequest(agentID string, limit int) error {
	if !validFindingUUID(agentID) || limit < 1 || limit > MaxPendingCommands {
		return ErrInvalidPendingCommands
	}
	return nil
}

// ValidatePendingCommandBatch 验证 Storage 待发成功页。单个合法大写 UUID 继续兼容
// wire，但大小写别名按同一身份判重；enqueue_seq 是唯一权威顺序，CreatedAt 仅证明
// 时间可编码。任一坏行整批失败，禁止返回已验证前缀。
func ValidatePendingCommandBatch(commands []Command, limit int) error {
	if limit < 1 || limit > MaxPendingCommands || len(commands) > limit {
		return ErrInvalidPendingCommands
	}
	seen := make(map[string]struct{}, len(commands))
	for i := range commands {
		command := commands[i]
		addr, err := netip.ParseAddr(command.IP)
		identity := strings.ToLower(command.ID)
		_, duplicate := seen[identity]
		if !validCommandResultUUID(command.ID) || duplicate ||
			(command.Action != CmdBlockIP && command.Action != CmdUnblockIP) ||
			err != nil || addr.Zone() != "" || addr.String() != command.IP ||
			!validCommandWriteText(command.Reason, MaxCommandReasonBytes, true) ||
			command.TTLSec < 0 || int64(command.TTLSec) > math.MaxInt32 ||
			command.EnqueueSeq <= 0 || !validFindingTime(command.CreatedAt) ||
			(i > 0 && command.EnqueueSeq <= commands[i-1].EnqueueSeq) {
			return ErrInvalidPendingCommands
		}
		seen[identity] = struct{}{}
	}
	return nil
}

// validateCommandAck 在 PostgreSQL 终态更新前冻结直接/替代调用输入。HTTP ingest
// 已有证书身份与 ACK 正文边界，但 Store 不得依赖 composition root 才避免把畸形
// Agent 身份交给 UUID cast，或把未知状态确认为成功。
func validateCommandAck(agentID string, result CommandResult) error {
	if !validFindingUUID(agentID) || !validCommandResultUUID(result.ID) ||
		(result.Status != CmdAcked && result.Status != CmdFailed) ||
		!validCommandWriteText(result.Detail, MaxCommandDetailBytes, true) {
		return ErrInvalidCommandResult
	}
	return nil
}

func validCommandWriteText(value string, maximum int, allowEmpty bool) bool {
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

// validCommandResultUUID 与 Agent/ingest wire 兼容：UUID 十六进制大小写均可，身份
// 等价性由 PostgreSQL uuid 类型处理；这里只证明标准 36 字节连字符形状。
func validCommandResultUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// ValidateCommandList 验证生效页大小、每行语义和整页动态成本。任一坏行整页失败，
// 禁止跳行、截断或把已验证前缀伪装为正常分页。
func ValidateCommandList(items []CommandView, limit int) error {
	limit = ClampCommandLimit(limit)
	if len(items) > limit {
		return ErrInvalidCommandList
	}
	used := 0
	seenIDs := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := commandViewCost(items[i])
		if !ok || cost > MaxCommandListBatchBytes-used {
			return ErrInvalidCommandList
		}
		if _, exists := seenIDs[items[i].ID]; exists {
			return ErrInvalidCommandList
		}
		if i > 0 && !commandStrictlyBefore(items[i-1], items[i]) {
			return ErrInvalidCommandList
		}
		seenIDs[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// commandStrictlyBefore 验证数据库声明的稳定倒序：(created_at DESC,id DESC)。
func commandStrictlyBefore(previous, current CommandView) bool {
	if previous.CreatedAt.After(current.CreatedAt) {
		return true
	}
	return previous.CreatedAt.Equal(current.CreatedAt) && previous.ID > current.ID
}

func commandViewCost(item CommandView) (int, bool) {
	if !validFindingUUID(item.ID) || !validFindingUUID(item.AgentID) ||
		len(item.Action) > MaxCommandActionBytes ||
		(item.Action != CmdBlockIP && item.Action != CmdUnblockIP) ||
		item.IP == "" || len(item.IP) > MaxCommandIPBytes || !validChainIP(item.IP) ||
		!validCommandHistoryText(item.Reason, MaxCommandReasonBytes) ||
		!validCommandHistoryText(item.Detail, MaxCommandDetailBytes) ||
		item.TTLSec < 0 || int64(item.TTLSec) > math.MaxInt32 ||
		!validFindingTime(item.CreatedAt) {
		return 0, false
	}
	if item.SourceFinding != "" && !validFindingUUID(item.SourceFinding) {
		return 0, false
	}
	switch item.Status {
	case CmdPending, CmdDelivered, CmdAcked, CmdFailed:
	default:
		return 0, false
	}
	if item.DeliveredAt != nil &&
		(!validFindingTime(*item.DeliveredAt) || item.DeliveredAt.Before(item.CreatedAt)) {
		return 0, false
	}
	if item.AckedAt != nil &&
		(!validFindingTime(*item.AckedAt) || item.AckedAt.Before(item.CreatedAt)) {
		return 0, false
	}
	if item.DeliveredAt != nil && item.AckedAt != nil && item.AckedAt.Before(*item.DeliveredAt) {
		return 0, false
	}
	return commandViewFixedCost + len(item.ID) + len(item.AgentID) + len(item.Action) +
		len(item.IP) + len(item.Reason) + len(item.Status) + len(item.SourceFinding) +
		len(item.Detail), true
}

func validCommandHistoryText(value string, maximum int) bool {
	return len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}
