package api

// 资产只读端点(servers/agents)。与 findings.go 同属 package api,直接复用其
// writeJSON/writeErr/parseEnumParam 及依赖注入风格(只依赖 storage 的窄读接口,
// 不碰具体 pgx 实现),因此本包无需数据库驱动即可编译与测试。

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

const maxAssetJSONBytes = 2 << 20

var errAssetResponseTooLarge = errors.New("asset response too large")

// validAgentStatuses 镜像 agent_status_t 枚举:?status= 过滤接受的任一值。与
// findings 的 validListSeverities/validListStatuses 分开维护,避免跨端点耦合。
var validAgentStatuses = map[string]struct{}{
	"online": {}, "offline": {}, "degraded": {}, "enrolling": {}, "revoked": {},
}

// ServersHandler 服务资产只读的四个 GET 端点。只持有窄读接口 AssetReader 与一个 logger。
type ServersHandler struct {
	store storage.AssetReader
	log   *slog.Logger
}

// NewServersHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用。
func NewServersHandler(store storage.AssetReader, log *slog.Logger) *ServersHandler {
	if log == nil {
		log = slog.Default()
	}
	return &ServersHandler{store: store, log: log}
}

// Register 在 mux 上挂载路由。用 Go 1.22+ 的方法+路径模式,把分发限制为 GET
// (其它方法由 mux 回 405),并用路径参数 {id} 承接单台服务器详情。
func (h *ServersHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/servers", h.listServers)
	mux.HandleFunc("GET /api/v1/servers/{id}", h.getServer)
	mux.HandleFunc("GET /api/v1/agents", h.listAgents)
	mux.HandleFunc("GET /api/v1/agents/{id}", h.getAgent)
}

type serverListResponse struct {
	Items        []storage.Server `json:"items"`
	Count        int              `json:"count"`
	Limit        int              `json:"limit"`
	Offset       int              `json:"offset"`
	NextBefore   string           `json:"next_before,omitempty"`
	NextBeforeID string           `json:"next_before_id,omitempty"`
}

type agentListResponse struct {
	Items        []storage.Agent `json:"items"`
	Count        int             `json:"count"`
	Limit        int             `json:"limit"`
	Offset       int             `json:"offset"`
	NextBefore   string          `json:"next_before,omitempty"`
	NextBeforeID string          `json:"next_before_id,omitempty"`
}

// assetListResponse 是其它既有列表端点仍复用的通用信封。Servers/Agents 自身使用
// 上方强类型信封，避免 any 绕过本轮成功值边界。
type assetListResponse struct {
	Items  any `json:"items"`
	Count  int `json:"count"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// parseAssetQuery 解析并校验 servers/agents 列表共用的过滤/分页参数。校验失败时它直接
// 写出 400 并返回 ok=false,调用方据此提前返回。OrgID 经 orgScope(r) 取本次请求的租户
// 作用域(有 JWT 声明则用 claims.OrgID,否则默认 org)。
func (h *ServersHandler) parseAssetQuery(w http.ResponseWriter, r *http.Request) (storage.AssetQuery, bool) {
	query := r.URL.Query()

	statuses, bad, ok := parseEnumParam(query["status"], validAgentStatuses)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid status: %q", bad))
		return storage.AssetQuery{}, false
	}

	// limit:原样解析,交由 store 夹取到 [1,Max];此处只在响应里回显生效值。非数字 => 400。
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid limit: %q", raw))
			return storage.AssetQuery{}, false
		}
		limit = n
	}

	// offset:仅为旧客户端保留。非数字 => 400;负数按 0 处理。只要请求显式携带
	// offset(包括 offset=0)，就不得同时使用复合游标。
	offset := 0
	offsetRaw := strings.TrimSpace(query.Get("offset"))
	if offsetRaw != "" {
		n, err := strconv.Atoi(offsetRaw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid offset: %q", offsetRaw))
			return storage.AssetQuery{}, false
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
		writeErr(w, http.StatusBadRequest, "invalid asset pagination")
		return storage.AssetQuery{}, false
	}
	var before time.Time
	if beforeRaw != "" {
		parsed, err := time.Parse(time.RFC3339, beforeRaw)
		if err != nil || parsed.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before (want RFC3339)")
			return storage.AssetQuery{}, false
		}
		before = parsed
	}
	beforeID, ok := normalizeUUIDSelector(beforeIDRaw, true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid before_id")
		return storage.AssetQuery{}, false
	}

	return storage.AssetQuery{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		// 经 orgScope 单点收口,越权读取从源头被 org 谓词掐断。
		OrgID:  orgScope(r),
		Status: statuses,
		// server_id 仅 agents 列表消费(servers 列表忽略);listAgents 会在 Store 前把
		// 非空值验证并冻结为规范 UUID。org 作用域仍由 OrgID 谓词兜底。
		ServerID: strings.TrimSpace(query.Get("server_id")),
		Limit:    limit,
		Offset:   offset,
		Before:   before,
		BeforeID: beforeID,
	}, true
}

// listServers 处理 GET /api/v1/servers。
func (h *ServersHandler) listServers(w http.ResponseWriter, r *http.Request) {
	// /servers 没有 server_id 过滤语义；同名未知参数继续完全忽略。
	if !requireSingletonQuery(w, r.URL.Query(), "limit", "offset", "before", "before_id") {
		return
	}
	q, ok := h.parseAssetQuery(w, r)
	if !ok {
		return
	}

	items, err := callAPIDependency(func() ([]storage.Server, error) {
		return h.store.ListServers(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListServers)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampAssetLimit(q.Limit)
	if storage.ValidateServerList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListServers)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneServerList(items)
	// 空页必须序列化成 []，而非 JSON null。
	if items == nil {
		items = []storage.Server{}
	}

	response := serverListResponse{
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
	if !writeAssetJSON(w, response) {
		logAPIFailure(h.log, apiFailureListServers)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// listAgents 处理 GET /api/v1/agents。
func (h *ServersHandler) listAgents(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "limit", "offset", "before", "before_id", "server_id") {
		return
	}
	q, ok := h.parseAssetQuery(w, r)
	if !ok {
		return
	}
	q.ServerID, ok = normalizeUUIDSelector(q.ServerID, true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	items, err := callAPIDependency(func() ([]storage.Agent, error) {
		return h.store.ListAgents(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAgents)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampAssetLimit(q.Limit)
	if storage.ValidateAgentList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListAgents)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneAgentList(items)
	if items == nil {
		items = []storage.Agent{}
	}

	response := agentListResponse{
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
	if !writeAssetJSON(w, response) {
		logAPIFailure(h.log, apiFailureListAgents)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// getServer 处理 GET /api/v1/servers/{id}。ErrNotFound => 404,其它错误 => 500 并记日志。
func (h *ServersHandler) getServer(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server id")
		return
	}

	// 租户作用域:按 orgScope(r) 取本次请求的 org(JWT 声明 or 默认 org),据此精确读取;
	// 越权访问他组织的 server UUID 会因 org 谓词不匹配而落到 ErrNotFound(404),而非泄露存在性。
	server, err := callAPIDependency(func() (storage.Server, error) {
		return h.store.GetServer(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateServer(server) != nil || !writeAssetJSON(w, cloneServer(server)) {
			logAPIFailure(h.log, apiFailureGetServer)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "server not found")
	default:
		logAPIFailure(h.log, apiFailureGetServer)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// getAgent 处理 GET /api/v1/agents/{id}。租户不可见与未知目标统一404；Store
// 成功值仍经同一资产预算复验并深拷贝时间指针后才原子提交JSON。
func (h *ServersHandler) getAgent(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid agent id")
		return
	}

	agent, err := callAPIDependency(func() (storage.Agent, error) {
		return h.store.GetAgent(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateAgent(agent) != nil || !writeAssetJSON(w, cloneAgent(agent)) {
			logAPIFailure(h.log, apiFailureGetAgent)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "agent not found")
	default:
		logAPIFailure(h.log, apiFailureGetAgent)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneServerList(items []storage.Server) []storage.Server {
	if items == nil {
		return nil
	}
	cloned := make([]storage.Server, len(items))
	for i := range items {
		cloned[i] = cloneServer(items[i])
	}
	return cloned
}

func cloneServer(item storage.Server) storage.Server {
	cloned := item
	if item.LastSeenAt != nil {
		value := *item.LastSeenAt
		cloned.LastSeenAt = &value
	}
	return cloned
}

func cloneAgentList(items []storage.Agent) []storage.Agent {
	if items == nil {
		return nil
	}
	cloned := make([]storage.Agent, len(items))
	for i := range items {
		cloned[i] = cloneAgent(items[i])
	}
	return cloned
}

func cloneAgent(item storage.Agent) storage.Agent {
	cloned := item
	if item.LastHeartbeat != nil {
		value := *item.LastHeartbeat
		cloned.LastHeartbeat = &value
	}
	if item.EnrolledAt != nil {
		value := *item.EnrolledAt
		cloned.EnrolledAt = &value
	}
	if item.RevokedAt != nil {
		value := *item.RevokedAt
		cloned.RevokedAt = &value
	}
	return cloned
}

// assetJSONBuffer 在提交状态码前完成编码。256 KiB 动态输入即使全部触发 JSON 最坏
// 转义，连同 200 行固定结构仍由 2 MiB 信封覆盖。
type assetJSONBuffer struct {
	bytes.Buffer
}

func (b *assetJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxAssetJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errAssetResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeAssetJSON(w http.ResponseWriter, value any) bool {
	var body assetJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
