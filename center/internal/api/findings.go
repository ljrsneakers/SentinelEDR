// Package api serves the management REST API consumed by the Vue dashboard.
// Handlers depend only on narrow storage interfaces, never the concrete
// pgx-backed store, so this package compiles and tests without a database
// driver. Read and mutation routes are registered separately for RBAC.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// validListSeverities mirrors severity_t: the any-of values accepted by the
// ?severity= filter. Kept local (the storage enum sets are unexported) so this
// package stays decoupled from the concrete store.
var validListSeverities = map[string]struct{}{
	"info": {}, "low": {}, "medium": {}, "high": {}, "critical": {},
}

// validListStatuses mirrors finding_status_t: the any-of values accepted by the
// ?status= filter.
var validListStatuses = map[string]struct{}{
	"open": {}, "investigating": {}, "contained": {}, "resolved": {}, "false_positive": {},
}

// FindingsHandler serves GET /api/v1/findings, the dashboard's paginated
// findings list. It holds only the narrow read seam plus a logger.
type FindingsHandler struct {
	store             storage.FindingReader
	workload          storage.FindingWorkloadReader
	writer            storage.FindingStatusStore
	batchWriter       storage.FindingStatusBatchStore
	batchAssignment   storage.FindingAssignmentBatchStore
	history           storage.FindingStatusHistoryReader
	assignmentHistory storage.FindingAssignmentHistoryReader
	assignment        storage.FindingAssignmentStore
	comments          storage.FindingCommentStore
	log               *slog.Logger
}

// WithWorkloadReader 注入 JWT Dashboard 的精确个人/未分配工作量统计。该能力
// 由 main 单独挂载在 viewer 守卫内，不随开发模式的通用 Finding GET 自动开放。
func (h *FindingsHandler) WithWorkloadReader(reader storage.FindingWorkloadReader) *FindingsHandler {
	h.workload = reader
	return h
}

// WithBatchStatusWriter 注入独立的批量CAS能力；它不改变单条替代Store接口。
func (h *FindingsHandler) WithBatchStatusWriter(writer storage.FindingStatusBatchStore) *FindingsHandler {
	h.batchWriter = writer
	return h
}

// WithBatchAssignmentWriter 注入独立的整批负责人CAS能力。
func (h *FindingsHandler) WithBatchAssignmentWriter(writer storage.FindingAssignmentBatchStore) *FindingsHandler {
	h.batchAssignment = writer
	return h
}

// WithStatusWriter 注入 analyst 专属状态处置面。读取与写入刻意分开注册，避免无 JWT
// 的开发模式因为 GET handler 的存在而意外开放审计写入口。
func (h *FindingsHandler) WithStatusWriter(writer storage.FindingStatusStore) *FindingsHandler {
	h.writer = writer
	return h
}

// WithStatusHistoryReader 注入 viewer 可读的固定 Finding 状态审计投影。通用
// audit_logs 不通过 API 暴露，避免 detail/IP 或未来 action 被意外带出。
func (h *FindingsHandler) WithStatusHistoryReader(reader storage.FindingStatusHistoryReader) *FindingsHandler {
	h.history = reader
	return h
}

// WithAssignmentHistoryReader 注入负责人变更的固定只读审计投影。
func (h *FindingsHandler) WithAssignmentHistoryReader(reader storage.FindingAssignmentHistoryReader) *FindingsHandler {
	h.assignmentHistory = reader
	return h
}

// WithAssignmentStore 注入负责人当前值、候选目录与写入面。路由仍由 main 按
// viewer/analyst 分开挂载，不能因为 Store 存在而开放无 JWT 开发入口。
func (h *FindingsHandler) WithAssignmentStore(store storage.FindingAssignmentStore) *FindingsHandler {
	h.assignment = store
	return h
}

// WithCommentStore 注入JWT限定的追加式评论读写面。
func (h *FindingsHandler) WithCommentStore(store storage.FindingCommentStore) *FindingsHandler {
	h.comments = store
	return h
}

// NewFindingsHandler wires the handler. A nil logger falls back to
// slog.Default() so the handler is always safe to call.
func NewFindingsHandler(store storage.FindingReader, log *slog.Logger) *FindingsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &FindingsHandler{store: store, log: log}
}

// Register mounts the handler's routes on mux. The method-pattern route (Go
// 1.22+) restricts dispatch to GET; the mux answers other methods with 405.
func (h *FindingsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/findings", h.list)
	mux.HandleFunc("GET /api/v1/findings/{id}", h.get)
}

// RegisterWorkload 只挂载 JWT claims 驱动的统计端点；没有 Reader 时保持 no-op。
func (h *FindingsHandler) RegisterWorkload(mux *http.ServeMux) {
	if h.workload != nil {
		mux.HandleFunc("GET /api/v1/findings/workload", h.getWorkload)
	}
}

// RegisterHistory 只在 JWT viewer 守卫内挂载，因为响应包含操作者身份。无 JWT
// 开发直通继续只能读 Finding 本体，不能枚举审计主体。
func (h *FindingsHandler) RegisterHistory(mux *http.ServeMux) {
	if h.history != nil {
		mux.HandleFunc("GET /api/v1/findings/{id}/history", h.listStatusHistory)
	}
	if h.assignmentHistory != nil {
		mux.HandleFunc("GET /api/v1/findings/{id}/assignment/history", h.listAssignmentHistory)
	}
}

// RegisterWrite 只挂载单条状态更新；writer 缺席时 no-op，保持只读 bring-up 安全。
func (h *FindingsHandler) RegisterWrite(mux *http.ServeMux) {
	if h.writer == nil {
		return
	}
	mux.HandleFunc("PATCH /api/v1/findings/{id}/status", h.updateStatus)
}

// RegisterBatchWrite 只在 JWT analyst 守卫内挂载整批原子状态处置。
func (h *FindingsHandler) RegisterBatchWrite(mux *http.ServeMux) {
	if h.batchWriter != nil {
		mux.HandleFunc("PATCH /api/v1/findings/status/batch", h.batchUpdateStatus)
	}
}

// RegisterAssignmentRead 只挂 viewer 可读的当前负责人，不暴露完整账户目录。
func (h *FindingsHandler) RegisterAssignmentRead(mux *http.ServeMux) {
	if h.assignment != nil {
		mux.HandleFunc("GET /api/v1/findings/{id}/assignment", h.getAssignment)
	}
}

// RegisterAssignmentWrite 同时挂 analyst 专属候选目录与单条负责人 CAS 写入。
func (h *FindingsHandler) RegisterAssignmentWrite(mux *http.ServeMux) {
	if h.assignment != nil {
		mux.HandleFunc("GET /api/v1/findings/assignees", h.listAssignableUsers)
		mux.HandleFunc("PATCH /api/v1/findings/{id}/assignment", h.updateAssignment)
	}
	if h.batchAssignment != nil {
		mux.HandleFunc("PATCH /api/v1/findings/assignment/batch", h.batchUpdateAssignment)
	}
}

// RegisterCommentRead 只在JWT viewer守卫内挂载评论读取。
func (h *FindingsHandler) RegisterCommentRead(mux *http.ServeMux) {
	if h.comments != nil {
		mux.HandleFunc("GET /api/v1/findings/{id}/comments", h.listComments)
	}
}

// RegisterCommentWrite 只挂analyst以上的追加入口；不存在编辑和删除路由。
func (h *FindingsHandler) RegisterCommentWrite(mux *http.ServeMux) {
	if h.comments != nil {
		mux.HandleFunc("POST /api/v1/findings/{id}/comments", h.createComment)
	}
}

// listResponse is the JSON envelope returned by list. 满页同时返回最后一项的时间与
// UUID，客户端须把二者一起回传，才能在 created_at 相同时继续稳定翻页。
type listResponse struct {
	Items        []storage.Finding `json:"items"`
	Count        int               `json:"count"`
	Limit        int               `json:"limit"`
	NextBefore   string            `json:"next_before,omitempty"`
	NextBeforeID string            `json:"next_before_id,omitempty"`
}

const maxFindingListJSONBytes = 16 << 20
const maxFindingJSONBytes = 2 << 20

var errFindingListResponseTooLarge = errors.New("finding list response too large")

// get serves one stable tenant-scoped Finding address. Missing and cross-tenant
// identities deliberately share 404 so the route cannot become an existence oracle.
func (h *FindingsHandler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	item, err := callAPIDependency(func() (storage.Finding, error) {
		return h.store.GetFinding(r.Context(), orgScope(r), id)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		logAPIFailure(h.log, apiFailureGetFinding)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if item.ID != id || storage.ValidateFindingList([]storage.Finding{item}, 1) != nil {
		logAPIFailure(h.log, apiFailureGetFinding)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	item = cloneFindingList([]storage.Finding{item})[0]
	if !writeFindingJSON(w, item) {
		logAPIFailure(h.log, apiFailureGetFinding)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// list handles GET /api/v1/findings: it parses and validates the filter/paging
// query params, delegates to the store, and writes the paginated envelope.
func (h *FindingsHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before", "before_id", "server_id", "assignee") {
		return
	}

	severities, bad, ok := parseEnumParam(query["severity"], validListSeverities)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid severity: %q", bad))
		return
	}

	statuses, bad, ok := parseEnumParam(query["status"], validListStatuses)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid status: %q", bad))
		return
	}

	// limit: parsed as-is and passed through; the store clamps to [1, Max]. We
	// clamp a copy only to echo the effective page size in the response.
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid limit: %q", raw))
			return
		}
		limit = n
	}

	// before: RFC3339 keyset cursor (created_at < before). Zero => newest first.
	var before time.Time
	beforeRaw := strings.TrimSpace(query.Get("before"))
	if beforeRaw != "" {
		t, err := time.Parse(time.RFC3339, beforeRaw)
		if err != nil || t.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before (want RFC3339)")
			return
		}
		before = t
	}
	beforeID, ok := normalizeUUIDSelector(query.Get("before_id"), true)
	if !ok || (beforeID != "" && before.IsZero()) {
		writeErr(w, http.StatusBadRequest, "invalid before_id")
		return
	}

	serverID, ok := normalizeUUIDSelector(query.Get("server_id"), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	assigneeUserID, unassigned, ok := findingAssigneeFilter(r, query.Get("assignee"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid assignee")
		return
	}

	q := storage.FindingQuery{
		// Tenant scope: the caller's org from the JWT claim under auth, else the
		// default org in dev/no-auth mode. Single-point enforcement via orgScope.
		OrgID:          orgScope(r),
		ServerID:       serverID,
		AssigneeUserID: assigneeUserID,
		Unassigned:     unassigned,
		Severity:       severities,
		Status:         statuses,
		Limit:          limit,
		Before:         before,
		BeforeID:       beforeID,
	}

	items, err := callAPIDependency(func() ([]storage.Finding, error) {
		return h.store.ListFindings(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListFindings)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Store/fake 的成功值仍是不可信输入。验证严格位于 cursor 计算与 JSON 编码前；
	// 任一坏行整页失败，禁止把前缀伪装为成功分页。
	effectiveLimit := storage.ClampFindingLimit(limit)
	if storage.ValidateFindingList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListFindings)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// 冻结可变 entities map，避免响应编码继续持有 Store 的可变引用。
	items = cloneFindingList(items)
	// Never marshal a nil slice as JSON null: an empty page is an empty array.
	if items == nil {
		items = []storage.Finding{}
	}

	resp := listResponse{
		Items: items,
		Count: len(items),
		Limit: effectiveLimit,
	}
	// A full page means more rows may exist: advertise the keyset cursor so the
	// client can fetch the next page. A short page is the last page.
	if len(items) == effectiveLimit {
		last := items[len(items)-1]
		resp.NextBefore = last.CreatedAt.UTC().Format(time.RFC3339Nano)
		resp.NextBeforeID = last.ID
	}

	if !writeFindingListJSON(w, resp) {
		logAPIFailure(h.log, apiFailureListFindings)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// findingAssigneeFilter把公开selector冻结为Store可用身份。"me"绝不作为客户端
// 身份直接信任，只能从已验证JWT claims派生；无鉴权开发请求仍可使用明确UUID或
// "unassigned"，但不能制造“当前用户”。
func findingAssigneeFilter(r *http.Request, raw string) (userID string, unassigned bool, ok bool) {
	value := strings.TrimSpace(raw)
	switch value {
	case "":
		return "", false, true
	case "unassigned":
		return "", true, true
	case "me":
		claims, hasClaims := auth.ClaimsFrom(r.Context())
		if !hasClaims {
			return "", false, false
		}
		id, valid := normalizeUUIDSelector(claims.UserID, false)
		return id, false, valid
	default:
		id, valid := normalizeUUIDSelector(value, false)
		return id, false, valid
	}
}

func cloneFindingList(items []storage.Finding) []storage.Finding {
	if items == nil {
		return nil
	}
	out := make([]storage.Finding, len(items))
	copy(out, items)
	for i := range out {
		if items[i].Entities == nil {
			continue
		}
		out[i].Entities = make(map[string]string, len(items[i].Entities))
		for key, value := range items[i].Entities {
			out[i].Entities[key] = value
		}
	}
	return out
}

// findingListJSONBuffer 先完整编码分页信封再提交 200。2 MiB 原始动态预算即使
// 全部按 JSON 控制字符最坏六倍转义，连同 200 行固定结构仍被 16 MiB 包络覆盖。
type findingListJSONBuffer struct {
	bytes.Buffer
}

func (b *findingListJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxFindingListJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errFindingListResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeFindingListJSON(w http.ResponseWriter, response listResponse) bool {
	var body findingListJSONBuffer
	if err := json.NewEncoder(&body).Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

func writeFindingJSON(w http.ResponseWriter, item storage.Finding) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(item); err != nil || body.Len() > maxFindingJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

const (
	maxFindingStatusBodyBytes = 256
	maxFindingStatusJSONBytes = 4 << 10
)

type findingStatusBody struct {
	Status          string `json:"status"`
	ExpectedVersion int64  `json:"expected_version"`
}

func (h *FindingsHandler) updateStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	body, ok := decodeFindingStatusBody(w, r)
	if !ok {
		return
	}
	if _, valid := validListStatuses[body.Status]; !valid || body.ExpectedVersion < 1 ||
		body.ExpectedVersion >= storage.MaxFindingVersion {
		writeErr(w, http.StatusBadRequest, "invalid status update")
		return
	}

	result, err := callAPIDependency(func() (storage.FindingStatusResult, error) {
		return h.writer.UpdateFindingStatus(r.Context(), storage.FindingStatusUpdate{
			OrgID:           claims.OrgID,
			ActorUserID:     claims.UserID,
			FindingID:       id,
			Status:          body.Status,
			ExpectedVersion: body.ExpectedVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "finding not found")
		case isAPIError(err, storage.ErrFindingStatusVersionConflict):
			writeErr(w, http.StatusConflict, "finding changed; reload and retry")
		case isAPIError(err, storage.ErrFindingStatusActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureUpdateFindingStatus)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateFindingStatusResult(result) != nil || result.ID != id ||
		result.Status != body.Status || result.Version < body.ExpectedVersion ||
		!writeFindingStatusJSON(w, result) {
		logAPIFailure(h.log, apiFailureUpdateFindingStatus)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeFindingStatusBody(w http.ResponseWriter, r *http.Request) (findingStatusBody, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFindingStatusBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingStatusBody{}, false
	}
	var body findingStatusBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingStatusBody{}, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return findingStatusBody{}, false
	}
	return body, true
}

func writeFindingStatusJSON(w http.ResponseWriter, result storage.FindingStatusResult) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(result); err != nil || body.Len() > maxFindingStatusJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

const maxFindingStatusHistoryJSONBytes = 1 << 20

type findingStatusHistoryResponse struct {
	Items        []storage.FindingStatusHistoryEntry `json:"items"`
	Count        int                                 `json:"count"`
	Limit        int                                 `json:"limit"`
	NextBeforeID string                              `json:"next_before_id,omitempty"`
}

func (h *FindingsHandler) listStatusHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_id") {
		return
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	var beforeID int64
	if raw := strings.TrimSpace(query.Get("before_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != raw {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
		beforeID = parsed
	}

	effectiveLimit := storage.ClampFindingStatusHistoryLimit(limit)
	items, err := callAPIDependency(func() ([]storage.FindingStatusHistoryEntry, error) {
		return h.history.ListFindingStatusHistory(r.Context(), storage.FindingStatusHistoryQuery{
			OrgID: orgScope(r), FindingID: id, Limit: limit, BeforeAuditID: beforeID,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		logAPIFailure(h.log, apiFailureListFindingHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateFindingStatusHistory(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListFindingHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.FindingStatusHistoryEntry{}
	}
	response := findingStatusHistoryResponse{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		response.NextBeforeID = items[len(items)-1].AuditID
	}
	if !writeFindingStatusHistoryJSON(w, response) {
		logAPIFailure(h.log, apiFailureListFindingHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func writeFindingStatusHistoryJSON(w http.ResponseWriter, response findingStatusHistoryResponse) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(response); err != nil ||
		body.Len() > maxFindingStatusHistoryJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

const maxFindingAssignmentHistoryJSONBytes = 8 << 20

type findingAssignmentHistoryResponse struct {
	Items        []storage.FindingAssignmentHistoryEntry `json:"items"`
	Count        int                                     `json:"count"`
	Limit        int                                     `json:"limit"`
	NextBeforeID string                                  `json:"next_before_id,omitempty"`
}

func (h *FindingsHandler) listAssignmentHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_id") {
		return
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	var beforeID int64
	if raw := strings.TrimSpace(query.Get("before_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != raw {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
		beforeID = parsed
	}

	effectiveLimit := storage.ClampFindingStatusHistoryLimit(limit)
	items, err := callAPIDependency(func() ([]storage.FindingAssignmentHistoryEntry, error) {
		return h.assignmentHistory.ListFindingAssignmentHistory(r.Context(), storage.FindingAssignmentHistoryQuery{
			OrgID: orgScope(r), FindingID: id, Limit: limit, BeforeAuditID: beforeID,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		logAPIFailure(h.log, apiFailureListFindingAssignmentHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateFindingAssignmentHistory(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListFindingAssignmentHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.FindingAssignmentHistoryEntry{}
	}
	response := findingAssignmentHistoryResponse{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		response.NextBeforeID = items[len(items)-1].AuditID
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(response); err != nil ||
		body.Len() > maxFindingAssignmentHistoryJSONBytes {
		logAPIFailure(h.log, apiFailureListFindingAssignmentHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
}

// parseEnumParam flattens an any-of query filter that may arrive either repeated
// (?k=a&k=b) or comma-separated (?k=a,b) — or a mix — into a validated slice.
// Empty tokens are skipped. On the first value outside allowed it returns
// ok=false with the offending token so the caller can report a 400.
func parseEnumParam(values []string, allowed map[string]struct{}) (out []string, bad string, ok bool) {
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if _, valid := allowed[tok]; !valid {
				return nil, tok, false
			}
			out = append(out, tok)
		}
	}
	return out, "", true
}

// writeJSON encodes v as JSON with the given status code.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr writes a {"error": msg} body with the given status code.
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
