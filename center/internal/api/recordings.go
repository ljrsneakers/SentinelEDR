package api

// 黑客行为录像回放端点(M3.8)。与 findings.go / servers.go / reports.go 同属 package api,
// 直接复用其 writeJSON/writeErr。与 reports 不同,录像端点是纯只读
// 回放面,无需生成/编排层 —— handler 直接依赖存储侧的窄读接口 storage.RecordingReader
// (ListRecordings/GetRecording),测试注入一个纯内存伪实现即可,不碰数据库。
//
// 录像的采集与摄取(agent 侧特权抓取 + 入库投递)本期不在此接线,属独立里程碑;本文件只服务
// "已入库录像的列表/详情/回放读",故永远不写库,天然安全。
//
// 端点:
//   GET /api/v1/recordings             —— 分页/过滤的录像列表(不含时间线)
//   GET /api/v1/recordings/{id}        —— 单条录像(含时间线)JSON,供前端渲染回放
//   GET /api/v1/recordings/{id}/replay —— 直出有序时间线数组([]RecordingEvent),供播放器直接消费

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	maxRecordingListJSONBytes   = 16 << 20
	maxRecordingDetailJSONBytes = 64 << 20
)

var errRecordingResponseTooLarge = errors.New("recording response too large")

type recordingListResponse struct {
	Items        []storage.RecordingMeta `json:"items"`
	Count        int                     `json:"count"`
	Limit        int                     `json:"limit"`
	Offset       int                     `json:"offset"`
	NextBefore   string                  `json:"next_before,omitempty"`
	NextBeforeID string                  `json:"next_before_id,omitempty"`
}

// RecordingsHandler 服务录像回放端点。只持有存储侧窄读接口与一个 logger,与
// FindingsHandler/ReportsHandler 保持一致的最小依赖面。store 为 storage.RecordingReader:
// 生产装配处传满足它的 *storage.Postgres,测试注入伪实现。
type RecordingsHandler struct {
	store storage.RecordingReader
	log   *slog.Logger
}

// NewRecordingsHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用
// (与 NewReportsHandler / NewServersHandler 行为一致)。
func NewRecordingsHandler(store storage.RecordingReader, log *slog.Logger) *RecordingsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &RecordingsHandler{store: store, log: log}
}

// Register 在 mux 上挂载路由。用 Go 1.22+ 的方法+路径模式分方法分发(其它方法由 mux 回 405),
// 并用路径参数 {id} 承接单条录像详情与其 replay 变体。
func (h *RecordingsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/recordings", h.list)
	mux.HandleFunc("GET /api/v1/recordings/{id}", h.get)
	mux.HandleFunc("GET /api/v1/recordings/{id}/replay", h.replay)
}

// list 处理 GET /api/v1/recordings:解析并校验过滤/分页 query,委托给 store,写出分页信封。
//
// 支持的 query 参数:
//
//	?server_id=    —— 可选精确过滤,标准 UUID 在 Store 前冻结为小写。
//	?trace_key=    —— 可选精确过滤；TrimSpace 后须为至多 1 KiB 的安全 UTF-8 文本。
//	?session_kind= —— 可选精确过滤；只接受 ssh_pty/webshell/reverse_shell/other。
//	?limit=        —— 非数字 => 400;数值原样透传给 store 夹取,响应里回显 ClampRecordingListLimit 后的生效值。
//	?before/before_id —— 新客户端成对使用的 RFC3339+UUID 复合游标。
//	?offset=       —— 旧客户端兼容；非数字 => 400，负数按 0 处理，不能与游标混用。
func (h *RecordingsHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "offset", "before", "before_id", "server_id", "trace_key", "session_kind") {
		return
	}

	// limit:原样解析并透传;真正的 [Default,Max] 夹取由 store 负责,此处只在响应里回显
	// 生效值。非数字 => 400。
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid limit: %q", raw))
			return
		}
		limit = n
	}

	// offset:非数字 => 400;负数按 0 处理(与 reports/servers 端点的宽松策略一致)。
	offset := 0
	if raw := strings.TrimSpace(query.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid offset: %q", raw))
			return
		}
		offset = n
	}
	if offset < 0 {
		offset = 0
	}

	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeIDRaw := strings.TrimSpace(query.Get("before_id"))
	_, offsetProvided := query["offset"]
	if (beforeRaw == "") != (beforeIDRaw == "") || (beforeRaw != "" && offsetProvided) {
		writeErr(w, http.StatusBadRequest, "invalid recording pagination")
		return
	}
	var before time.Time
	if beforeRaw != "" {
		parsed, err := time.Parse(time.RFC3339, beforeRaw)
		if err != nil || parsed.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before (want RFC3339)")
			return
		}
		before = parsed
	}
	beforeID, ok := normalizeUUIDSelector(beforeIDRaw, true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid before_id")
		return
	}

	serverID, ok := normalizeUUIDSelector(query.Get("server_id"), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	traceKey := strings.TrimSpace(query.Get("trace_key"))
	if storage.ValidateRecordingTraceKeyFilter(traceKey) != nil {
		writeErr(w, http.StatusBadRequest, "invalid trace_key")
		return
	}
	sessionKind := strings.TrimSpace(query.Get("session_kind"))
	if storage.ValidateRecordingSessionKindFilter(sessionKind) != nil {
		writeErr(w, http.StatusBadRequest, "invalid session_kind")
		return
	}

	q := storage.RecordingListQuery{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		// 经 orgScope 单点收口,列表只返回本组织的录像。
		OrgID:       orgScope(r),
		ServerID:    serverID,
		TraceKey:    traceKey,
		SessionKind: sessionKind,
		Limit:       limit,
		Offset:      offset,
		Before:      before,
		BeforeID:    beforeID,
	}

	items, err := callAPIDependency(func() ([]storage.RecordingMeta, error) {
		return h.store.ListRecordings(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListRecordings)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampRecordingListLimit(q.Limit)
	if storage.ValidateRecordingMetaList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListRecordings)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneRecordingMetaList(items)
	// 空页必须序列化成 []，而非 JSON null:前端可无条件对 items 做数组遍历。
	if items == nil {
		items = []storage.RecordingMeta{}
	}

	response := recordingListResponse{
		Items:  items,
		Count:  len(items),
		Limit:  effectiveLimit,
		Offset: q.Offset,
	}
	if len(items) == effectiveLimit {
		last := items[len(items)-1]
		response.NextBefore = last.CreatedAt.UTC().Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if !writeRecordingJSON(w, response, maxRecordingListJSONBytes) {
		logAPIFailure(h.log, apiFailureListRecordings)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// get 处理 GET /api/v1/recordings/{id}:返回单条录像(含时间线)。err==nil => 200 写
// StoredRecording;ErrNotFound => 404;其它错误 => 500 并记日志(带 recording_id)。
func (h *RecordingsHandler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid recording id")
		return
	}

	// 租户作用域:按 orgScope(r) 取本次请求的 org(JWT 声明 or 默认 org),据此精确读取;
	// 越权访问他组织的 recording UUID 会因 org 谓词不匹配而落到 ErrNotFound(404),不泄露存在性。
	rec, err := callAPIDependency(func() (storage.StoredRecording, error) {
		return h.store.GetRecording(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateStoredRecording(rec) != nil {
			logAPIFailure(h.log, apiFailureGetRecording)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		rec = cloneStoredRecording(rec)
		if !writeRecordingJSON(w, rec, maxRecordingDetailJSONBytes) {
			logAPIFailure(h.log, apiFailureGetRecording)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "recording not found")
	default:
		logAPIFailure(h.log, apiFailureGetRecording)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// replay 处理 GET /api/v1/recordings/{id}/replay:直出录像的有序时间线数组,供前端播放器
// 直接逐帧消费(而非整个 StoredRecording 元信息)。nil 时间线序列化为 [](而非 null),使
// 播放器可无条件遍历。ErrNotFound => 404;其它错误 => 500 并记日志。
func (h *RecordingsHandler) replay(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid recording id")
		return
	}

	// 租户作用域:同 get,按 orgScope(r) 精确读取;越权访问他组织的 recording UUID => 404。
	rec, err := callAPIDependency(func() (storage.StoredRecording, error) {
		return h.store.GetRecording(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateStoredRecording(rec) != nil {
			logAPIFailure(h.log, apiFailureGetRecordingReplay)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		rec = cloneStoredRecording(rec)
		if !writeRecordingJSON(w, rec.Timeline, maxRecordingDetailJSONBytes) {
			logAPIFailure(h.log, apiFailureGetRecordingReplay)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "recording not found")
	default:
		logAPIFailure(h.log, apiFailureGetRecordingReplay)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneRecordingMetaList(items []storage.RecordingMeta) []storage.RecordingMeta {
	if items == nil {
		return nil
	}
	out := make([]storage.RecordingMeta, len(items))
	for i := range items {
		out[i] = cloneRecordingMeta(items[i])
	}
	return out
}

func cloneRecordingMeta(meta storage.RecordingMeta) storage.RecordingMeta {
	cloned := meta
	if meta.StartedAt != nil {
		value := *meta.StartedAt
		cloned.StartedAt = &value
	}
	if meta.EndedAt != nil {
		value := *meta.EndedAt
		cloned.EndedAt = &value
	}
	return cloned
}

func cloneStoredRecording(recording storage.StoredRecording) storage.StoredRecording {
	cloned := recording
	cloned.RecordingMeta = cloneRecordingMeta(recording.RecordingMeta)
	cloned.Timeline = append([]storage.RecordingEvent(nil), recording.Timeline...)
	if cloned.Timeline == nil {
		cloned.Timeline = []storage.RecordingEvent{}
	}
	return cloned
}

type recordingJSONBuffer struct {
	bytes.Buffer
	limit int
}

func (b *recordingJSONBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errRecordingResponseTooLarge
	}
	return b.Buffer.Write(p)
}

// writeRecordingJSON 在提交响应头和 200 前完成全部编码；测试可传入较小 limit
// 验证 exact/+1，无需反复分配生产 64 MiB 缓冲。
func writeRecordingJSON(w http.ResponseWriter, response any, limit int) bool {
	body := recordingJSONBuffer{limit: limit}
	if err := json.NewEncoder(&body).Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
