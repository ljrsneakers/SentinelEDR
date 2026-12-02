package api

// 攻击链只读端点(M2 攻击链重建)。与 findings.go / servers.go 同属 package api,直接
// 复用其 writeJSON/writeErr/parseEnumParam、validListSeverities/validListStatuses 以及
// assetListResponse 信封,并沿用同一套依赖注入风格:handler 只依赖 storage 的窄读接口
// storage.ChainReader,不碰具体 pgx 实现。窄读接口把 API 层与 DB 驱动解耦 —— 本包因此
// 无需引入 pgx 即可编译与测试(测试里注入一个纯内存伪 store 即可)。
//
// 端点:
//   GET /api/v1/chains        —— 分页/过滤的攻击链列表
//   GET /api/v1/chains/{id}   —— 单条链详情(含按 seq 升序的时间线)

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/sentineledr/center/internal/storage"
)

const maxChainResponseJSONBytes = 16 << 20

var errChainResponseTooLarge = errors.New("chain response too large")

// ChainsHandler 服务攻击链只读端点。只持有窄读接口 storage.ChainReader 与一个 logger,
// 与 ServersHandler/FindingsHandler 保持一致的最小依赖面。
type ChainsHandler struct {
	store storage.ChainReader
	log   *slog.Logger
}

// NewChainsHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用
// (与 NewServersHandler / NewFindingsHandler 行为一致)。
func NewChainsHandler(store storage.ChainReader, log *slog.Logger) *ChainsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &ChainsHandler{store: store, log: log}
}

// Register 在 mux 上挂载路由。用 Go 1.22+ 的方法+路径模式,把分发限制为 GET(其它方法
// 由 mux 自动回 405),并用路径参数 {id} 承接单条链详情。
func (h *ChainsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/chains", h.list)
	mux.HandleFunc("GET /api/v1/chains/{id}", h.get)
}

// list 处理 GET /api/v1/chains:解析并校验过滤/分页 query,委托给 store,写出分页信封。
//
// 支持的 query 参数:
//
//	?severity=  —— 任一匹配,可重复(?severity=a&severity=b)或逗号分隔(?severity=a,b),
//	               经 parseEnumParam 校验(取值同 findings:info/low/medium/high/critical),
//	               非法取值 => 400。
//	?status=    —— 任一匹配,同上,取值 open/investigating/contained/resolved/false_positive。
//	?server_id= —— 可选精确过滤,标准 UUID 在 Store 前冻结为小写。
//	?limit=     —— 非数字 => 400;数值原样透传给 store 夹取,响应里只回显生效值。
//	?offset=    —— 非数字 => 400;负数按 0 处理(宽松,与 servers 端点一致)。
func (h *ChainsHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "offset", "server_id") {
		return
	}

	// severity / status:复用 findings 的枚举集合与解析器,保证三条列表的取值口径一致。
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

	// limit:原样解析并透传;真正的 [Default,Max] 夹取由 store 负责,此处只在响应里
	// 回显夹取后的生效值。非数字 => 400。
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid limit: %q", raw))
			return
		}
		limit = n
	}

	// offset:非数字 => 400;负数按 0 处理(与 servers 端点的宽松策略一致)。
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

	serverID, ok := normalizeUUIDSelector(query.Get("server_id"), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	q := storage.ChainQuery{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		// 经 orgScope 单点收口,越权读取从源头被 org 谓词掐断。
		OrgID:    orgScope(r),
		ServerID: serverID,
		Severity: severities,
		Status:   statuses,
		Limit:    limit,
		Offset:   offset,
	}

	items, err := callAPIDependency(func() ([]storage.Chain, error) {
		return h.store.ListChains(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListChains)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampChainLimit(q.Limit)
	if storage.ValidateChainList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListChains)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneChainList(items)
	// 空页必须序列化成 []，而非 JSON null:前端可无条件对 items 做数组遍历。
	if items == nil {
		items = []storage.Chain{}
	}

	if !writeChainJSON(w, assetListResponse{
		Items:  items,
		Count:  len(items),
		Limit:  effectiveLimit, // 回显生效页大小(Default/Max 夹取后)
		Offset: q.Offset,
	}) {
		logAPIFailure(h.log, apiFailureListChains)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// get 处理 GET /api/v1/chains/{id}:返回单条链及其时间线。
// err==nil => 200 写 ChainDetail;ErrNotFound => 404;其它错误 => 500 并记日志(带 chain_id)。
func (h *ChainsHandler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid chain id")
		return
	}

	// 租户作用域:按 orgScope(r) 取本次请求的 org(JWT 声明 or 默认 org),据此精确读取;
	// 越权访问他组织的 chain UUID 会因 org 谓词不匹配而落到 ErrNotFound(404),不泄露存在性。
	detail, err := callAPIDependency(func() (storage.ChainDetail, error) {
		return h.store.GetChain(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateChainDetail(detail) != nil {
			logAPIFailure(h.log, apiFailureGetChain)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		detail = cloneChainDetail(detail)
		if !writeChainJSON(w, detail) {
			logAPIFailure(h.log, apiFailureGetChain)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "chain not found")
	default:
		logAPIFailure(h.log, apiFailureGetChain)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneChainList(items []storage.Chain) []storage.Chain {
	if items == nil {
		return nil
	}
	out := make([]storage.Chain, len(items))
	for i := range items {
		out[i] = cloneChainHead(items[i])
	}
	return out
}

func cloneChainHead(chain storage.Chain) storage.Chain {
	cloned := chain
	if chain.StartedAt != nil {
		value := *chain.StartedAt
		cloned.StartedAt = &value
	}
	if chain.LastAt != nil {
		value := *chain.LastAt
		cloned.LastAt = &value
	}
	return cloned
}

func cloneChainDetail(detail storage.ChainDetail) storage.ChainDetail {
	cloned := storage.ChainDetail{
		Chain:    cloneChainHead(detail.Chain),
		Timeline: make([]storage.ChainEvent, len(detail.Timeline)),
	}
	copy(cloned.Timeline, detail.Timeline)
	for i := range cloned.Timeline {
		cloned.Timeline[i].EntityBefore = cloneStringMap(detail.Timeline[i].EntityBefore)
		cloned.Timeline[i].EntityAfter = cloneStringMap(detail.Timeline[i].EntityAfter)
	}
	return cloned
}

func cloneStringMap(input map[string]string) map[string]string {
	if input == nil {
		return nil
	}
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

// chainJSONBuffer 在提交状态码前完成编码。2 MiB 动态输入即使全部按 JSON 控制字符
// 最坏六倍转义，连同 4096 条固定结构仍被 16 MiB 信封覆盖。
type chainJSONBuffer struct {
	bytes.Buffer
}

func (b *chainJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxChainResponseJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errChainResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeChainJSON(w http.ResponseWriter, response any) bool {
	var body chainJSONBuffer
	if err := json.NewEncoder(&body).Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
