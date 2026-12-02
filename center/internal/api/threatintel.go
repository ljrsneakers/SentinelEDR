package api

// 威胁情报只读端点(M2.8 持久化信誉查询)。与 chains.go / findings.go 同属 package api,
// 复用其 writeJSON/writeErr 与"只依赖 storage 窄读接口"的依赖注入风格:handler 只持有
// storage.ThreatIntelReader,不碰具体 pgx 实现,故本包无需引入 pgx 即可编译与测试(测试
// 里注入一个纯内存伪 store 即可)。
//
// 端点:
//   GET /api/v1/threat-intel/{ip}  —— 单个 IP 的持久化信誉(未过期);不存在/已过期 => 404
//
// 只读:此端点绝不触发对外部情报源的查询,也不写库 —— 只回放 worker 富化路径写穿沉淀下来
// 的信誉。因此对保留/私有 IP 无需特殊处理:库里不会有它们(写穿路径本就跳过),查询自然
// 落到 404。

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"

	"github.com/sentineledr/center/internal/storage"
)

const maxThreatIntelJSONBytes = 64 << 10

var errThreatIntelResponseTooLarge = errors.New("threat intel response too large")

// ThreatIntelHandler 服务威胁情报只读端点。只持有窄读接口 storage.ThreatIntelReader 与一个
// logger,与 ChainsHandler/FindingsHandler 保持一致的最小依赖面。
type ThreatIntelHandler struct {
	store storage.ThreatIntelReader
	log   *slog.Logger
}

// NewThreatIntelHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用
// (与 NewChainsHandler / NewFindingsHandler 行为一致)。
func NewThreatIntelHandler(store storage.ThreatIntelReader, log *slog.Logger) *ThreatIntelHandler {
	if log == nil {
		log = slog.Default()
	}
	return &ThreatIntelHandler{store: store, log: log}
}

// Register 在 mux 上挂载路由。用 Go 1.22+ 的方法+路径模式把分发限制为 GET(其它方法由
// mux 自动回 405),用路径参数 {ip} 承接目标地址。
func (h *ThreatIntelHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/threat-intel/{ip}", h.get)
}

// get 处理 GET /api/v1/threat-intel/{ip}:返回单个 IP 的持久化信誉。
// 非法 IP => 400(不查库);err==nil => 200 写 storage.ThreatIntel;ErrNotFound => 404;
// 其它错误 => 500 并记日志。内部错误细节不外泄,统一回稳定的通用文案。
func (h *ThreatIntelHandler) get(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("ip")
	parsed := net.ParseIP(raw)
	if parsed == nil {
		// 校验失败在查库前短路:不消耗一次 DB 往返。
		writeErr(w, http.StatusBadRequest, "invalid ip")
		return
	}
	// 归一为规范文本(如 IPv6 压缩形式),与写穿沉淀口径一致;INET 比较本身是按值的,
	// 归一只为回显整洁。
	ip := parsed.String()

	ti, err := callAPIDependency(func() (storage.ThreatIntel, error) {
		return h.store.GetThreatIntel(r.Context(), ip)
	})
	switch {
	case err == nil:
		if storage.ValidateThreatIntel(ti, ip) != nil {
			logAPIFailure(h.log, apiFailureGetThreatIntel)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		ti = storage.CloneThreatIntel(ti)
		if err := writeBoundedThreatIntelJSON(w, ti); err != nil {
			logAPIFailure(h.log, apiFailureGetThreatIntel)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "threat intel not found")
	default:
		logAPIFailure(h.log, apiFailureGetThreatIntel)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

type threatIntelJSONBuffer struct {
	bytes.Buffer
}

func (b *threatIntelJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxThreatIntelJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errThreatIntelResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeBoundedThreatIntelJSON(w http.ResponseWriter, item storage.ThreatIntel) error {
	var body threatIntelJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(item); err != nil {
		return errThreatIntelResponseTooLarge
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return nil
}
