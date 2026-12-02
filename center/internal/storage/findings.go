package storage

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Finding 列表的成功值预算。它们只约束管理 API 的读取边界，不改变 Worker
// 写入/重试语义；已有或新写入的超限行会让对应列表整页固定失败，等待带外修复。
const (
	MaxFindingTitleBytes        = 4 << 10
	MaxFindingDescriptionBytes  = 64 << 10
	MaxFindingAISummaryBytes    = 8 << 10
	MaxFindingEntities          = 64
	MaxFindingEntityKeyBytes    = 64
	MaxFindingEntityValueBytes  = 8 << 10
	MaxFindingEntitiesJSONBytes = 128 << 10
	MaxFindingListBatchBytes    = 2 << 20
	// MaxFindingVersion keeps PostgreSQL BIGINT versions exactly representable by
	// the browser's JavaScript number type and therefore safe to round-trip as CAS.
	MaxFindingVersion                     int64 = 1<<53 - 1
	MaxFindingHistoryUsernameBytes              = 4 << 10
	MaxFindingStatusHistoryBatchBytes           = 512 << 10
	MaxFindingAssignmentHistoryBatchBytes       = 2 << 20
	MaxAssignableFindingUsers                   = 200
	MaxAssignableFindingUsersBatchBytes         = 1 << 20
	MaxFindingCommentBodyBytes                  = 4 << 10
	MaxFindingCommentBatchBytes                 = 1 << 20
	MaxFindingStatusBatchItems                  = 100
	MaxFindingAssignmentBatchItems              = 100

	findingListFixedCost = 256
)

// ErrInvalidFindingList 是 PostgreSQL 或替代 Store 返回畸形/超量 Finding 页时的
// 固定类别。不得包装字段、JSON 解码正文或依赖错误。
var ErrInvalidFindingList = errors.New("invalid finding list")

var (
	// ErrInvalidFindingStatusUpdate 表示直接/替代调用给出了畸形身份、状态或版本。
	ErrInvalidFindingStatusUpdate = errors.New("invalid finding status update")
	// ErrFindingStatusVersionConflict 表示目标仍存在，但已被其它处置更新。
	ErrFindingStatusVersionConflict = errors.New("finding status version conflict")
	// ErrFindingStatusActorUnauthorized 表示 JWT 用户已停用、删除或不属于该组织。
	ErrFindingStatusActorUnauthorized = errors.New("finding status actor unauthorized")
	// ErrInvalidFindingStatusResult 表示替代 Store 返回畸形成功值。
	ErrInvalidFindingStatusResult = errors.New("invalid finding status result")
	// ErrInvalidFindingStatusBatch 表示批量请求或成功值违反数量、唯一身份或顺序边界。
	ErrInvalidFindingStatusBatch = errors.New("invalid finding status batch")
	// ErrInvalidFindingStatusHistory 表示审计读取输入或成功页违反固定投影/预算。
	ErrInvalidFindingStatusHistory = errors.New("invalid finding status history")
	// ErrInvalidFindingAssignmentHistory 表示负责人审计读取输入或成功页不可信。
	ErrInvalidFindingAssignmentHistory = errors.New("invalid finding assignment history")
	// ErrInvalidFindingAssignment 表示直接调用输入违反负责人身份/CAS边界。
	ErrInvalidFindingAssignment = errors.New("invalid finding assignment")
	// ErrFindingAssignmentVersionConflict 表示负责人已被其它处置改动。
	ErrFindingAssignmentVersionConflict = errors.New("finding assignment version conflict")
	// ErrFindingAssignmentActorUnauthorized 表示 JWT actor 已不可用或跨组织。
	ErrFindingAssignmentActorUnauthorized = errors.New("finding assignment actor unauthorized")
	// ErrFindingAssigneeUnavailable 表示目标用户不存在、跨组织、停用或已删除。
	ErrFindingAssigneeUnavailable = errors.New("finding assignee unavailable")
	// ErrInvalidFindingAssignmentResult 表示 Store/替代实现返回畸形负责人事实。
	ErrInvalidFindingAssignmentResult = errors.New("invalid finding assignment result")
	// ErrInvalidFindingAssignmentBatch 表示批量负责人请求或成功值违反固定边界。
	ErrInvalidFindingAssignmentBatch = errors.New("invalid finding assignment batch")
	// ErrInvalidAssignableFindingUsers 表示候选用户目录畸形、重复、乱序或超量。
	ErrInvalidAssignableFindingUsers = errors.New("invalid assignable finding users")
	// ErrInvalidFindingComment 表示评论请求或成功页违反身份、正文或预算边界。
	ErrInvalidFindingComment = errors.New("invalid finding comment")
	// ErrFindingCommentActorUnauthorized 表示评论作者已停用、删除或跨组织。
	ErrFindingCommentActorUnauthorized = errors.New("finding comment actor unauthorized")
	// ErrFindingCommentRequestConflict 表示同一幂等UUID已用于不同评论事实。
	ErrFindingCommentRequestConflict = errors.New("finding comment request conflict")
)

var validFindingStatuses = map[string]struct{}{
	"open": {}, "investigating": {}, "contained": {}, "resolved": {}, "false_positive": {},
}

// ValidateFindingList 对不可信 Store 成功值施加生效页大小、字段与累计动态成本预算。
// 任一异常必须整页失败，禁止静默删行或截断后伪装为正常分页。
func ValidateFindingList(items []Finding, limit int) error {
	limit = ClampFindingLimit(limit)
	if len(items) > limit {
		return ErrInvalidFindingList
	}
	used := 0
	seenIDs := make(map[string]struct{}, len(items))
	for i := range items {
		cost, ok := findingListItemCost(items[i])
		if !ok || cost > MaxFindingListBatchBytes-used {
			return ErrInvalidFindingList
		}
		if _, exists := seenIDs[items[i].ID]; exists {
			return ErrInvalidFindingList
		}
		if i > 0 && !findingStrictlyBefore(items[i-1], items[i]) {
			return ErrInvalidFindingList
		}
		seenIDs[items[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// findingStrictlyBefore 验证数据库声明的稳定倒序：(created_at DESC,id DESC)。
// 严格关系同时排除重复行，避免 API 从畸形成功页生成会循环或漏项的游标。
func findingStrictlyBefore(previous, current Finding) bool {
	if previous.CreatedAt.After(current.CreatedAt) {
		return true
	}
	return previous.CreatedAt.Equal(current.CreatedAt) && previous.ID > current.ID
}

func findingListItemCost(f Finding) (int, bool) {
	if !validFindingUUID(f.ID) || !validFindingUUID(f.ServerID) ||
		(f.RuleID != "" && !validFindingUUID(f.RuleID)) ||
		!validFindingText(f.Type, len("integrity"), false) ||
		!validFindingText(f.Title, MaxFindingTitleBytes, false) ||
		!validFindingText(f.Description, MaxFindingDescriptionBytes, true) ||
		!validFindingText(f.AISummary, MaxFindingAISummaryBytes, true) ||
		f.Score < 0 || f.Score > 100 || math.IsNaN(f.Confidence) || math.IsInf(f.Confidence, 0) ||
		f.Confidence < 0 || f.Confidence > 1 || !validFindingTime(f.CreatedAt) {
		return 0, false
	}
	if f.Version < 1 || f.Version > MaxFindingVersion {
		return 0, false
	}
	if f.AssignmentVersion < 1 || f.AssignmentVersion > MaxFindingVersion {
		return 0, false
	}
	if f.AssigneeUserID == "" {
		if f.AssigneeUsername != "" || f.AssigneeActive {
			return 0, false
		}
	} else if !validFindingUUID(f.AssigneeUserID) || !ValidLoginUsername(f.AssigneeUsername) {
		return 0, false
	}
	if _, ok := validEventTypes[f.Type]; !ok {
		return 0, false
	}
	if _, ok := validSeverities[f.Severity]; !ok {
		return 0, false
	}
	if _, ok := validFindingStatuses[f.Status]; !ok {
		return 0, false
	}

	entityCost, ok := findingEntitiesCost(f.Entities)
	if !ok {
		return 0, false
	}
	cost := findingListFixedCost + len(f.ID) + len(f.ServerID) + len(f.RuleID) + len(f.Type) +
		len(f.Title) + len(f.Description) + len(f.Severity) + len(f.Status) + len(f.AISummary) +
		len(f.AssigneeUserID) + len(f.AssigneeUsername)
	if cost > MaxFindingListBatchBytes-entityCost {
		return 0, false
	}
	return cost + entityCost, true
}

// ValidateFindingStatusResult 为 API 对替代 Store 成功值提供第二道边界。
func ValidateFindingStatusResult(result FindingStatusResult) error {
	if !validFindingUUID(result.ID) || result.Version < 1 || result.Version > MaxFindingVersion {
		return ErrInvalidFindingStatusResult
	}
	if _, ok := validFindingStatuses[result.Status]; !ok {
		return ErrInvalidFindingStatusResult
	}
	return nil
}

// ValidateFindingStatusBatchUpdate 在事务和任何切片放大前冻结批量身份。重复ID即使
// 版本完全相同也属于歧义请求，必须整批拒绝。
func ValidateFindingStatusBatchUpdate(update FindingStatusBatchUpdate) error {
	if !validFindingUUID(update.OrgID) || !validFindingUUID(update.ActorUserID) ||
		len(update.Items) == 0 || len(update.Items) > MaxFindingStatusBatchItems {
		return ErrInvalidFindingStatusBatch
	}
	if _, ok := validFindingStatuses[update.Status]; !ok {
		return ErrInvalidFindingStatusBatch
	}
	seen := make(map[string]struct{}, len(update.Items))
	for _, item := range update.Items {
		if !validFindingUUID(item.FindingID) || item.ExpectedVersion < 1 ||
			item.ExpectedVersion >= MaxFindingVersion {
			return ErrInvalidFindingStatusBatch
		}
		if _, exists := seen[item.FindingID]; exists {
			return ErrInvalidFindingStatusBatch
		}
		seen[item.FindingID] = struct{}{}
	}
	return nil
}

// ValidateFindingStatusBatchResult 对替代Store成功值做第二道一一对应验证。
func ValidateFindingStatusBatchResult(result FindingStatusBatchResult, request []FindingStatusBatchItem, status string) error {
	if len(request) == 0 || len(request) > MaxFindingStatusBatchItems ||
		len(result.Items) != len(request) || result.Count != len(request) {
		return ErrInvalidFindingStatusBatch
	}
	for i := range request {
		if ValidateFindingStatusResult(result.Items[i]) != nil ||
			result.Items[i].ID != request[i].FindingID || result.Items[i].Status != status ||
			result.Items[i].Version < request[i].ExpectedVersion {
			return ErrInvalidFindingStatusBatch
		}
	}
	return nil
}

// ValidateFindingAssignment 对 Store 成功值施加固定 identity、用户名成本与独立
// CAS 版本边界。未分配必须清空所有用户展示字段。
func ValidateFindingAssignment(result FindingAssignment) error {
	if !validFindingUUID(result.FindingID) || result.AssignmentVersion < 1 ||
		result.AssignmentVersion > MaxFindingVersion {
		return ErrInvalidFindingAssignmentResult
	}
	if result.AssigneeUserID == "" {
		if result.AssigneeUsername != "" || result.AssigneeActive {
			return ErrInvalidFindingAssignmentResult
		}
		return nil
	}
	if !validFindingUUID(result.AssigneeUserID) || !ValidLoginUsername(result.AssigneeUsername) {
		return ErrInvalidFindingAssignmentResult
	}
	return nil
}

// ValidateFindingAssignmentBatchUpdate 在任何事务或切片放大前冻结身份、数量、
// 唯一性与独立CAS版本。重复ID即使版本相同也属于歧义请求。
func ValidateFindingAssignmentBatchUpdate(update FindingAssignmentBatchUpdate) error {
	if !validFindingUUID(update.OrgID) || !validFindingUUID(update.ActorUserID) ||
		(update.AssigneeUserID != "" && !validFindingUUID(update.AssigneeUserID)) ||
		len(update.Items) == 0 || len(update.Items) > MaxFindingAssignmentBatchItems {
		return ErrInvalidFindingAssignmentBatch
	}
	seen := make(map[string]struct{}, len(update.Items))
	for _, item := range update.Items {
		if !validFindingUUID(item.FindingID) || item.ExpectedAssignmentVersion < 1 ||
			item.ExpectedAssignmentVersion >= MaxFindingVersion {
			return ErrInvalidFindingAssignmentBatch
		}
		if _, exists := seen[item.FindingID]; exists {
			return ErrInvalidFindingAssignmentBatch
		}
		seen[item.FindingID] = struct{}{}
	}
	return nil
}

// ValidateFindingAssignmentBatchResult 对替代Store成功值做请求顺序的一一对应复验。
func ValidateFindingAssignmentBatchResult(result FindingAssignmentBatchResult, request []FindingAssignmentBatchItem, assigneeID string) error {
	if len(request) == 0 || len(request) > MaxFindingAssignmentBatchItems ||
		len(result.Items) != len(request) || result.Count != len(request) {
		return ErrInvalidFindingAssignmentBatch
	}
	for i := range request {
		if ValidateFindingAssignment(result.Items[i]) != nil ||
			result.Items[i].FindingID != request[i].FindingID ||
			result.Items[i].AssigneeUserID != assigneeID ||
			result.Items[i].AssignmentVersion < request[i].ExpectedAssignmentVersion {
			return ErrInvalidFindingAssignmentBatch
		}
	}
	return nil
}

// ValidateAssignableFindingUsers 验证固定上限、唯一身份及数据库声明的 C collation
// 顺序(username ASC,id ASC)。任一坏项使整个目录失败，禁止返回可误选的前缀。
func ValidateAssignableFindingUsers(items []AssignableFindingUser) error {
	if len(items) > MaxAssignableFindingUsers {
		return ErrInvalidAssignableFindingUsers
	}
	used := 0
	seen := make(map[string]struct{}, len(items))
	for i := range items {
		item := items[i]
		if !validFindingUUID(item.ID) || !ValidLoginUsername(item.Username) ||
			!validAssignableFindingRole(item.Role) {
			return ErrInvalidAssignableFindingUsers
		}
		if _, exists := seen[item.ID]; exists {
			return ErrInvalidAssignableFindingUsers
		}
		if i > 0 {
			previous := items[i-1]
			if previous.Username > item.Username ||
				(previous.Username == item.Username && previous.ID >= item.ID) {
				return ErrInvalidAssignableFindingUsers
			}
		}
		cost := 96 + len(item.ID) + len(item.Username) + len(item.Role)
		if cost > MaxAssignableFindingUsersBatchBytes-used {
			return ErrInvalidAssignableFindingUsers
		}
		used += cost
		seen[item.ID] = struct{}{}
	}
	return nil
}

func validAssignableFindingRole(role string) bool {
	switch role {
	case "owner", "admin", "analyst", "viewer":
		return true
	default:
		return false
	}
}

// ClampFindingCommentLimit 把评论时间线限制在固定小页。
func ClampFindingCommentLimit(limit int) int {
	if limit <= 0 {
		return DefaultFindingCommentLimit
	}
	if limit > MaxFindingCommentLimit {
		return MaxFindingCommentLimit
	}
	return limit
}

// ValidFindingCommentBody 冻结评论正文语义：UTF-8、1..4KiB、无边缘空白；允许
// 人类输入所需的换行和Tab，其它控制字符一律拒绝。
func ValidFindingCommentBody(value string) bool {
	if value == "" || len(value) > MaxFindingCommentBodyBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return false
		}
	}
	return true
}

// ValidateFindingComments 对Store成功页做整页身份、倒序与累计成本验证。
func ValidateFindingComments(items []FindingComment, limit int) error {
	limit = ClampFindingCommentLimit(limit)
	if len(items) > limit {
		return ErrInvalidFindingComment
	}
	used := 0
	var previous int64
	for i := range items {
		item := items[i]
		commentID, err := parseCanonicalPositiveInt64(item.CommentID)
		if err != nil || !validFindingUUID(item.RequestID) || !validFindingUUID(item.FindingID) ||
			!validFindingUUID(item.ActorUserID) || !ValidLoginUsername(item.ActorUsername) ||
			!ValidFindingCommentBody(item.Body) || !validFindingTime(item.CreatedAt) {
			return ErrInvalidFindingComment
		}
		if i > 0 && commentID >= previous {
			return ErrInvalidFindingComment
		}
		cost := 224 + len(item.CommentID) + len(item.RequestID) + len(item.FindingID) +
			len(item.ActorUserID) + len(item.ActorUsername) + len(item.Body)
		if cost > MaxFindingCommentBatchBytes-used {
			return ErrInvalidFindingComment
		}
		used += cost
		previous = commentID
	}
	return nil
}

// ClampFindingStatusHistoryLimit 把审计页固定在小范围内，避免替代调用放大读取。
func ClampFindingStatusHistoryLimit(limit int) int {
	if limit <= 0 {
		return DefaultFindingStatusHistoryLimit
	}
	if limit > MaxFindingStatusHistoryLimit {
		return MaxFindingStatusHistoryLimit
	}
	return limit
}

// ValidateFindingStatusHistory 对 Store 成功值做第二次全页验证。任一坏行、重复
// identity、逆序或预算超限都使整页失败，不能把前缀伪装为完整审计。
func ValidateFindingStatusHistory(items []FindingStatusHistoryEntry, limit int) error {
	return validateFindingStatusHistory(items, ClampFindingStatusHistoryLimit(limit))
}

func validateFindingStatusHistory(items []FindingStatusHistoryEntry, limit int) error {
	if len(items) > limit {
		return ErrInvalidFindingStatusHistory
	}
	used := 0
	var previous int64
	for i := range items {
		item := items[i]
		auditID, err := parseCanonicalPositiveInt64(item.AuditID)
		if err != nil || !validFindingUUID(item.ActorUserID) ||
			!validFindingText(item.ActorUsername, MaxFindingHistoryUsernameBytes, true) ||
			!validFindingTime(item.CreatedAt) || item.FromVersion < 1 ||
			item.ToVersion != item.FromVersion+1 || item.ToVersion > MaxFindingVersion ||
			item.FromStatus == item.ToStatus {
			return ErrInvalidFindingStatusHistory
		}
		if _, ok := validFindingStatuses[item.FromStatus]; !ok {
			return ErrInvalidFindingStatusHistory
		}
		if _, ok := validFindingStatuses[item.ToStatus]; !ok {
			return ErrInvalidFindingStatusHistory
		}
		if i > 0 {
			newer := items[i-1]
			if auditID >= previous || newer.FromStatus != item.ToStatus ||
				newer.FromVersion != item.ToVersion {
				return ErrInvalidFindingStatusHistory
			}
		}
		cost := 192 + len(item.AuditID) + len(item.ActorUserID) + len(item.ActorUsername) +
			len(item.FromStatus) + len(item.ToStatus)
		if cost > MaxFindingStatusHistoryBatchBytes-used {
			return ErrInvalidFindingStatusHistory
		}
		used += cost
		previous = auditID
	}
	return nil
}

// ValidateFindingAssignmentHistory 对替代 Store 成功页实施相同的 identity、连续
// 版本链与累计成本证明。limit 与状态历史共用 25/100 的固定页界限。
func ValidateFindingAssignmentHistory(items []FindingAssignmentHistoryEntry, limit int) error {
	return validateFindingAssignmentHistory(items, ClampFindingStatusHistoryLimit(limit))
}

func validateFindingAssignmentHistory(items []FindingAssignmentHistoryEntry, limit int) error {
	if len(items) > limit {
		return ErrInvalidFindingAssignmentHistory
	}
	used := 0
	var previous int64
	for i := range items {
		item := items[i]
		auditID, err := parseCanonicalPositiveInt64(item.AuditID)
		if err != nil || !validFindingUUID(item.ActorUserID) ||
			!validFindingText(item.ActorUsername, MaxFindingHistoryUsernameBytes, true) ||
			!validFindingTime(item.CreatedAt) || item.FromVersion < 1 ||
			item.ToVersion != item.FromVersion+1 || item.ToVersion > MaxFindingVersion ||
			!validAssignmentHistoryUser(item.FromAssigneeUserID, item.FromAssigneeUsername, item.FromAssigneeActive) ||
			!validAssignmentHistoryUser(item.ToAssigneeUserID, item.ToAssigneeUsername, item.ToAssigneeActive) ||
			item.FromAssigneeUserID == item.ToAssigneeUserID {
			return ErrInvalidFindingAssignmentHistory
		}
		if i > 0 {
			newer := items[i-1]
			if auditID >= previous || newer.FromAssigneeUserID != item.ToAssigneeUserID ||
				newer.FromVersion != item.ToVersion {
				return ErrInvalidFindingAssignmentHistory
			}
		}
		cost := 320 + len(item.AuditID) + len(item.ActorUserID) + len(item.ActorUsername) +
			len(item.FromAssigneeUserID) + len(item.FromAssigneeUsername) +
			len(item.ToAssigneeUserID) + len(item.ToAssigneeUsername)
		if cost > MaxFindingAssignmentHistoryBatchBytes-used {
			return ErrInvalidFindingAssignmentHistory
		}
		used += cost
		previous = auditID
	}
	return nil
}

func validAssignmentHistoryUser(id, username string, active bool) bool {
	if id == "" {
		return username == "" && !active
	}
	if !validFindingUUID(id) {
		return false
	}
	if username == "" {
		return !active
	}
	return ValidLoginUsername(username)
}

func parseCanonicalPositiveInt64(value string) (int64, error) {
	if value == "" || value[0] == '0' {
		return 0, ErrInvalidFindingStatusHistory
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return 0, ErrInvalidFindingStatusHistory
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != value {
		return 0, ErrInvalidFindingStatusHistory
	}
	return parsed, nil
}

func findingEntitiesCost(entities map[string]string) (int, bool) {
	if len(entities) > MaxFindingEntities {
		return 0, false
	}
	used := 0
	for key, value := range entities {
		if !validFindingText(key, MaxFindingEntityKeyBytes, false) ||
			!validFindingText(value, MaxFindingEntityValueBytes, true) ||
			len(key) > MaxFindingListBatchBytes-used {
			return 0, false
		}
		used += len(key)
		if len(value) > MaxFindingListBatchBytes-used {
			return 0, false
		}
		used += len(value)
	}
	// Store 的 JSONB 文本在 SQL 中已限界；替代 Store 的 map 仍须实际编码，证明
	// JSON 结构开销没有越过同一 128 KiB 信封。前置 count/key/value 限制使本次
	// marshal 的输入成本本身有界。
	encoded, err := json.Marshal(entities)
	if err != nil || len(encoded) > MaxFindingEntitiesJSONBytes {
		return 0, false
	}
	return used, true
}

func validFindingText(value string, maximum int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	return true
}

func validFindingTime(value time.Time) bool {
	if value.IsZero() {
		return false
	}
	_, err := value.MarshalJSON()
	return err == nil
}

func validFindingUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			b := value[i]
			if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
				return false
			}
		}
	}
	return true
}
