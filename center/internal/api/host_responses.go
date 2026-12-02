package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxHostResponseRequestBytes = 2 << 10
	maxHostResponseJSONBytes    = 16 << 10
)

type hostResponsePrepareBody struct {
	RequestID          string `json:"request_id"`
	EventID            int64  `json:"event_id"`
	Action             string `json:"action"`
	Escalate           bool   `json:"escalate"`
	ApprovalTTLSeconds int    `json:"approval_ttl_seconds"`
}

type hostResponseApproveBody struct {
	ConfirmHostname string `json:"confirm_hostname"`
}

type hostRestorePrepareBody struct {
	RequestID          string `json:"request_id"`
	ApprovalTTLSeconds int    `json:"approval_ttl_seconds"`
}

type hostResponseCandidateResponse struct {
	EventID    int64  `json:"event_id"`
	ServerID   string `json:"server_id"`
	AgentID    string `json:"agent_id"`
	Hostname   string `json:"hostname"`
	ObservedAt string `json:"observed_at"`
	TargetKind string `json:"target_kind"`
	Action     string `json:"action"`
}

type hostResponseStatusResponse struct {
	RequestID         string  `json:"request_id"`
	EventID           int64   `json:"event_id"`
	ServerID          string  `json:"server_id"`
	AgentID           string  `json:"agent_id"`
	Hostname          string  `json:"hostname"`
	Action            string  `json:"action"`
	Escalate          bool    `json:"escalate"`
	Status            string  `json:"status"`
	CreatedAt         string  `json:"created_at"`
	ApprovalExpiresAt string  `json:"approval_expires_at"`
	ApprovedAt        *string `json:"approved_at,omitempty"`
	DeliveredAt       *string `json:"delivered_at,omitempty"`
	ExecutingAt       *string `json:"executing_at,omitempty"`
	CompletedAt       *string `json:"completed_at,omitempty"`
	SourceRequestID   string  `json:"source_request_id,omitempty"`
	RestoreRequestID  string  `json:"restore_request_id,omitempty"`
	// EventCreatedAt 是来源事件的分区时间（RFC3339Nano、UTC、微秒精度），与事件详情的
	// at 参数精确相等，供状态页拼出 /events/{event_id}?at=...；无法证明时省略。
	EventCreatedAt string `json:"event_created_at,omitempty"`
}

type HostResponsesHandler struct {
	store        storage.HostResponseManagementStore
	sourceEvents storage.HostResponseSourceEventTimeReader
	log          *slog.Logger
}

func NewHostResponsesHandler(store storage.HostResponseManagementStore, log *slog.Logger) *HostResponsesHandler {
	if log == nil {
		log = slog.Default()
	}
	// 来源事件时间是可选富化：只有具体 Store 同时实现只读接口时才启用（M4.514a）。
	sourceEvents, _ := store.(storage.HostResponseSourceEventTimeReader)
	return &HostResponsesHandler{store: store, sourceEvents: sourceEvents, log: log}
}

func (h *HostResponsesHandler) Register(mux *http.ServeMux) {
	if h == nil || h.store == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/events/{id}/host-response-candidate", h.candidate)
	mux.HandleFunc("POST /api/v1/host-responses", h.prepare)
	mux.HandleFunc("GET /api/v1/host-responses/{id}", h.status)
	mux.HandleFunc("POST /api/v1/host-responses/{id}/approve", h.approve)
	mux.HandleFunc("POST /api/v1/host-responses/{id}/restore", h.prepareRestore)
}

func (h *HostResponsesHandler) prepareRestore(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || len(r.URL.Query()) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	quarantineRequestID, sourceOK := normalizeUUIDSelector(r.PathValue("id"), false)
	body, bodyOK := decodeHostResponseJSON[hostRestorePrepareBody](w, r)
	if !bodyOK {
		return
	}
	requestID, requestOK := normalizeUUIDSelector(body.RequestID, false)
	request := storage.HostRestorePrepare{RequestID: requestID, OrgID: claims.OrgID,
		QuarantineRequestID: quarantineRequestID, ActorUserID: claims.UserID,
		ApprovalTTLSeconds: body.ApprovalTTLSeconds}
	if !sourceOK || !requestOK || storage.ValidateHostRestorePrepare(request) != nil {
		writeErr(w, http.StatusBadRequest, "invalid host restore request")
		return
	}
	_, err := callAPIDependency(func() (storage.HostResponseJob, error) {
		return h.store.PrepareHostRestore(r.Context(), request)
	})
	if err != nil {
		h.writeStoreError(w, err, apiFailurePrepareHostRestore)
		return
	}
	h.writeStatus(w, r, claims.OrgID, requestID, http.StatusCreated)
}

func (h *HostResponsesHandler) candidate(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || len(r.URL.Query()) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	eventID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || eventID <= 0 || strconv.FormatInt(eventID, 10) != r.PathValue("id") {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	candidate, err := callAPIDependency(func() (storage.HostResponseCandidate, error) {
		return h.store.GetHostResponseCandidate(r.Context(), claims.OrgID, eventID)
	})
	if err != nil {
		h.writeStoreError(w, err, apiFailureGetHostResponseCandidate)
		return
	}
	if storage.ValidateHostResponseCandidate(candidate, claims.OrgID, eventID) != nil {
		logAPIFailure(h.log, apiFailureGetHostResponseCandidate)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	response := hostResponseCandidateResponse{EventID: candidate.SourceEventID, ServerID: candidate.ServerID,
		AgentID: candidate.AgentID, Hostname: candidate.Hostname,
		ObservedAt: candidate.ObservedAt.UTC().Format(timeRFC3339), TargetKind: candidate.TargetKind,
		Action: candidate.Action}
	h.respondHostResponseJSON(w, http.StatusOK, response, apiFailureGetHostResponseCandidate)
}

func (h *HostResponsesHandler) prepare(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || len(r.URL.Query()) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	body, ok := decodeHostResponseJSON[hostResponsePrepareBody](w, r)
	if !ok {
		return
	}
	requestID, idOK := normalizeUUIDSelector(body.RequestID, false)
	request := storage.HostResponsePrepare{RequestID: requestID, OrgID: claims.OrgID,
		SourceEventID: body.EventID, ActorUserID: claims.UserID, Action: body.Action,
		Escalate: body.Escalate, ApprovalTTLSeconds: body.ApprovalTTLSeconds}
	if !idOK || storage.ValidateHostResponsePrepare(request) != nil {
		writeErr(w, http.StatusBadRequest, "invalid host response request")
		return
	}
	_, err := callAPIDependency(func() (storage.HostResponseJob, error) {
		return h.store.PrepareHostResponse(r.Context(), request)
	})
	if err != nil {
		h.writeStoreError(w, err, apiFailurePrepareHostResponse)
		return
	}
	h.writeStatus(w, r, claims.OrgID, requestID, http.StatusCreated)
}

func (h *HostResponsesHandler) approve(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || len(r.URL.Query()) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	requestID, idOK := normalizeUUIDSelector(r.PathValue("id"), false)
	body, bodyOK := decodeHostResponseJSON[hostResponseApproveBody](w, r)
	if !bodyOK {
		return
	}
	approval := storage.HostResponseApproval{OrgID: claims.OrgID, RequestID: requestID,
		ActorUserID: claims.UserID, ConfirmHostname: body.ConfirmHostname}
	if !idOK || storage.ValidateHostResponseApproval(approval) != nil {
		writeErr(w, http.StatusBadRequest, "invalid host response approval")
		return
	}
	_, err := callAPIDependency(func() (storage.HostResponseJob, error) {
		return h.store.ApproveHostResponse(r.Context(), approval)
	})
	if err != nil {
		h.writeStoreError(w, err, apiFailureApproveHostResponse)
		return
	}
	h.writeStatus(w, r, claims.OrgID, requestID, http.StatusOK)
}

func (h *HostResponsesHandler) status(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || len(r.URL.Query()) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	requestID, idOK := normalizeUUIDSelector(r.PathValue("id"), false)
	if !idOK {
		writeErr(w, http.StatusBadRequest, "invalid request id")
		return
	}
	h.writeStatus(w, r, claims.OrgID, requestID, http.StatusOK)
}

func (h *HostResponsesHandler) writeStatus(w http.ResponseWriter, r *http.Request, orgID, requestID string, code int) {
	view, err := callAPIDependency(func() (storage.HostResponseView, error) {
		return h.store.GetHostResponse(r.Context(), orgID, requestID)
	})
	if err != nil {
		h.writeStoreError(w, err, apiFailureGetHostResponse)
		return
	}
	if storage.ValidateHostResponseView(view, orgID, requestID) != nil {
		logAPIFailure(h.log, apiFailureGetHostResponse)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	response := hostResponseStatusResponse{RequestID: view.ID, EventID: view.SourceEventID,
		ServerID: view.ServerID, AgentID: view.AgentID, Hostname: view.Hostname,
		Action: view.Action, Escalate: view.Escalate, Status: view.Status,
		CreatedAt:         view.CreatedAt.UTC().Format(timeRFC3339),
		ApprovalExpiresAt: view.ApprovalExpiresAt.UTC().Format(timeRFC3339),
		ApprovedAt:        formatOptionalHostResponseTime(view.ApprovedAt),
		DeliveredAt:       formatOptionalHostResponseTime(view.DeliveredAt),
		ExecutingAt:       formatOptionalHostResponseTime(view.ExecutingAt),
		CompletedAt:       formatOptionalHostResponseTime(view.CompletedAt),
		SourceRequestID:   view.SourceRequestID,
		RestoreRequestID:  view.RestoreRequestID,
		EventCreatedAt:    h.sourceEventCreatedAt(r, orgID, view)}
	h.respondHostResponseJSON(w, code, response, apiFailureGetHostResponse)
}

// sourceEventCreatedAt 尽力取得来源事件分区时间，只服务于“返回原始事件”链接。账本状态
// 已在上方完成读取与成功值验证；本富化的 error/panic/畸形成功值只省略该字段，绝不把
// prepare/approve 已提交的结果改写成 500。事件已不可见（ErrNotFound）属预期情形不记日志，
// 其余失败沿用 get_host_response 固定类别，不记录底层错误正文（#90/#91）。
func (h *HostResponsesHandler) sourceEventCreatedAt(r *http.Request, orgID string, view storage.HostResponseView) string {
	if h.sourceEvents == nil {
		return ""
	}
	value, err := callAPIDependency(func() (time.Time, error) {
		return h.sourceEvents.GetHostResponseSourceEventTime(r.Context(), orgID, view.ServerID, view.SourceEventID)
	})
	if err != nil {
		if !isAPIError(err, storage.ErrNotFound) {
			logAPIFailure(h.log, apiFailureGetHostResponse)
		}
		return ""
	}
	if !storage.ValidHostResponseSourceEventTime(value) {
		logAPIFailure(h.log, apiFailureGetHostResponse)
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

// writeStoreError 只把受控 sentinel 映射为 4xx。ErrInvalidHostResponse 在每条路由上都已由
// API 用同一验证器预检（输入不可能再失败），到达这里只可能是 Store/SECURITY DEFINER 的坏成功值，
// 属服务端错误，固定 500 并记固定类别（M4.506a / D-45），不得再伪装成客户端 400。
func (h *HostResponsesHandler) writeStoreError(w http.ResponseWriter, err error, category apiFailureCategory) {
	switch {
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	case isAPIError(err, storage.ErrHostResponseConflict):
		writeErr(w, http.StatusConflict, "host response conflict")
	default:
		logAPIFailure(h.log, category)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeHostResponseJSON[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var zero T
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return zero, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHostResponseRequestBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return zero, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value T
	if err := decoder.Decode(&value); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return zero, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return zero, false
	}
	return value, true
}

func formatOptionalHostResponseTime(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := value.UTC().Format(timeRFC3339)
	return &formatted
}

// writeHostResponseJSON 先在有界缓冲完整编码，成功后才提交状态码与正文。返回 false 只表示
// 尚未写出任何响应头（编码失败或超限），调用方必须写固定 500；写头之后的连接写失败无法再改写
// 状态码，按其它原子输出范式忽略（M4.506a / D-45，#105/#108）。修复前写失败与编码失败共用
// false，而调用方只记日志不写响应，编码失败会落成空正文的隐式 200。
func writeHostResponseJSON(w http.ResponseWriter, code int, value any) bool {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil || body.Len() > maxHostResponseJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(body.Bytes())
	return true
}

// respondHostResponseJSON 是各路由共用的成功值出口：编码失败固定 500 并记固定类别。
func (h *HostResponsesHandler) respondHostResponseJSON(w http.ResponseWriter, code int, value any, category apiFailureCategory) {
	if !writeHostResponseJSON(w, code, value) {
		logAPIFailure(h.log, category)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}
