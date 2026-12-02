package api

// AI 安全报告端点(M3.3)。与 findings.go / servers.go / chains.go 同属 package api,直接
// 复用其 writeJSON/writeErr 与 assetListResponse 信封,并沿用同一套依赖注入风格:handler
// 只依赖一个窄服务接口 reportService,不碰具体 *report.Generator / DB / AI provider。窄接口
// 把 API 层与编排层解耦 —— 测试里注入一个纯内存伪 service 即可,无需数据库或 AI。
//
// 端点:
//   POST /api/v1/reports          —— 按需生成并落库,返回 201 + StoredReport
//   GET  /api/v1/reports          —— 分页/过滤的报告列表(不含正文)
//   GET  /api/v1/reports/{id}     —— 单条报告(含正文)JSON
//   GET  /api/v1/reports/{id}/raw —— 直出正文(按 Format 定 Content-Type),供浏览器查看/打印

import (
	"bytes"
	"context"
	"encoding/json" // 仅用于解析可选的 JSON 请求体(响应仍走共享 writeJSON)
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/reportpdf"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxReportCreateBodyBytes = 8 << 10
	maxStoredReportJSONBytes = 8 << 20
	maxReportListJSONBytes   = 256 << 10
)

var (
	errStoredReportResponseTooLarge = errors.New("stored report response too large")
	errReportListResponseTooLarge   = errors.New("report list response too large")
	errInvalidReportCreateBody      = errors.New("invalid report create body")
	errUnsupportedReportCreateType  = errors.New("unsupported report create content type")
	errUnsupportedReportCreateCodec = errors.New("unsupported report create content encoding")
)

// reportService 是 handler 依赖的窄服务面:只暴露生成/列表/详情三个方法。*report.Generator
// 恰好满足它(Generate/List/Get 直通),故生产装配处直接传 *report.Generator;测试注入伪实现。
type reportService interface {
	Generate(ctx context.Context, req report.GenerateRequest) (storage.StoredReport, error)
	ResolveRequest(ctx context.Context, req report.GenerateRequest) (storage.StoredReport, bool, error)
	List(ctx context.Context, q storage.ReportListQuery) ([]storage.ReportMeta, error)
	Get(ctx context.Context, orgID, id string) (storage.StoredReport, error)
}

// reportListResponse 是报告列表端点的兼容信封。offset 继续服务旧客户端；满页时新客户端
// 会收到成对的时间+UUID游标。
type reportListResponse struct {
	Items        []storage.ReportMeta `json:"items"`
	Count        int                  `json:"count"`
	Limit        int                  `json:"limit"`
	Offset       int                  `json:"offset"`
	NextBefore   string               `json:"next_before,omitempty"`
	NextBeforeID string               `json:"next_before_id,omitempty"`
}

// validReportFormats 是 ?format= 的白名单:先校验合法取值,再映射到 report.Format,避免把
// 任意字符串透传进 Generator。
var validReportFormats = map[string]report.Format{
	"html":     report.FormatHTML,
	"markdown": report.FormatMarkdown,
}

// validReportLangs 是 ?lang= 的白名单,同理映射到 report.Lang。
var validReportLangs = map[string]report.Lang{
	"zh": report.LangZH,
	"en": report.LangEN,
}

// reportCreateSingletonQueryKeys 只列出手工报告生成端点本身声明为单值的 query。
// 其它 API 的 severity/status/action 等筛选器明确允许重复键表达 any-of，不能把这条
// 传输不变量扩大成全局拒绝。
var reportCreateSingletonQueryKeys = [...]string{
	"from",
	"to",
	"format",
	"lang",
	"kind",
	"server_id",
}

// ReportsHandler 服务 AI 安全报告端点。只持有窄服务接口 reportService 与一个 logger,
// 与 FindingsHandler/ServersHandler/ChainsHandler 保持一致的最小依赖面。
type ReportsHandler struct {
	svc       reportService
	log       *slog.Logger
	pdf       reportpdf.Renderer
	admission *reportGenerationAdmission
	rate      *reportGenerationRate
}

const (
	maxConcurrentReportGeneration = 1
	reportGenerationRateBurst     = 2
	reportGenerationRefillEvery   = time.Minute
	reportGenerationRetryAfter    = "60"
)

var (
	processReportGenerationAdmission = newReportGenerationAdmission(maxConcurrentReportGeneration)
	processReportGenerationRate      = newReportGenerationRate(
		reportGenerationRateBurst,
		reportGenerationRefillEvery,
		time.Now,
	)
)

// NewReportsHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用
// (与 NewServersHandler / NewChainsHandler 行为一致)。
func NewReportsHandler(svc reportService, log *slog.Logger, pdf ...reportpdf.Renderer) *ReportsHandler {
	if log == nil {
		log = slog.Default()
	}
	h := &ReportsHandler{
		svc:       svc,
		log:       log,
		admission: processReportGenerationAdmission,
		rate:      processReportGenerationRate,
	}
	if len(pdf) == 1 {
		h.pdf = pdf[0]
	}
	return h
}

// Register 在 mux 上挂载路由。用 Go 1.22+ 的方法+路径模式分方法分发(其它方法由 mux 回 405),
// 并用路径参数 {id} 承接单条报告详情与其 raw 变体。
func (h *ReportsHandler) Register(mux *http.ServeMux) {
	h.RegisterRead(mux)
	h.RegisterWrite(mux)
}

// RegisterRead 只挂 viewer 可读的列表、详情与 raw；生产鉴权装配不得把 POST 混入此面。
func (h *ReportsHandler) RegisterRead(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/reports", h.list)
	mux.HandleFunc("GET /api/v1/reports/{id}", h.get)
	mux.HandleFunc("GET /api/v1/reports/{id}/raw", h.raw)
	mux.HandleFunc("GET /api/v1/reports/{id}/pdf", h.pdfDownload)
}

// RegisterWrite 只挂会触发窗口查询、AI 与持久化的手工生成入口。
func (h *ReportsHandler) RegisterWrite(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/reports", h.create)
}

// reportCreateBody 是 POST JSON 请求体的形状。request_id 只允许来自 body 且必填；其余
// 字段与 query 参数同名，query 优先、body 仅在对应 query 缺省时作为回退源。
type reportCreateBody struct {
	RequestID string `json:"request_id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Format    string `json:"format"`
	Lang      string `json:"lang"`
	Kind      string `json:"kind"`
	ServerID  string `json:"server_id"`
}

// decodeReportCreateBody 负责严格 JSON 边界；零字节会解成空结构并由 create 拒绝缺失
// request_id。一旦存在非空正文，就必须显式、唯一声明 application/json，
// 并且是单一、完整、有效 UTF-8、无重复或未知字段的对象。缺失类型只能在有界读取确认确有
// 字节后拒绝；显式坏类型则在读取前失败关闭。
func decodeReportCreateBody(w http.ResponseWriter, r *http.Request) (reportCreateBody, error) {
	contentTypes := r.Header.Values("Content-Type")
	hasContentType := len(contentTypes) != 0
	if hasContentType && !validSingleJSONContentType(r) {
		return reportCreateBody{}, errUnsupportedReportCreateType
	}
	if !hasNoContentEncoding(r) {
		return reportCreateBody{}, errUnsupportedReportCreateCodec
	}
	if r.Body == nil {
		return reportCreateBody{}, nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReportCreateBodyBytes))
	if !hasContentType && len(raw) != 0 {
		return reportCreateBody{}, errUnsupportedReportCreateType
	}
	if err != nil || !utf8.Valid(raw) {
		return reportCreateBody{}, errInvalidReportCreateBody
	}
	if len(raw) == 0 {
		return reportCreateBody{}, nil
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return reportCreateBody{}, errInvalidReportCreateBody
	}
	body := reportCreateBody{}
	seen := make(map[string]struct{}, 7)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return reportCreateBody{}, errInvalidReportCreateBody
		}
		key, ok := keyToken.(string)
		if !ok {
			return reportCreateBody{}, errInvalidReportCreateBody
		}
		if _, duplicate := seen[key]; duplicate {
			return reportCreateBody{}, errInvalidReportCreateBody
		}
		seen[key] = struct{}{}

		var value *string
		if err := decoder.Decode(&value); err != nil || value == nil {
			return reportCreateBody{}, errInvalidReportCreateBody
		}
		switch key {
		case "request_id":
			body.RequestID = *value
		case "from":
			body.From = *value
		case "to":
			body.To = *value
		case "format":
			body.Format = *value
		case "lang":
			body.Lang = *value
		case "kind":
			body.Kind = *value
		case "server_id":
			body.ServerID = *value
		default:
			return reportCreateBody{}, errInvalidReportCreateBody
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return reportCreateBody{}, errInvalidReportCreateBody
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return reportCreateBody{}, errInvalidReportCreateBody
	}
	return body, nil
}

// create 处理 POST /api/v1/reports:解析生成参数(query 优先,JSON body 回退),调用
// Generator 生成并落库,返回 201 + 落库后的完整报告。参数校验失败 => 400,生成出错 => 500。
func (h *ReportsHandler) create(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, reportCreateSingletonQueryKeys[:]...) {
		return
	}

	// 正文可省略，但不能“提供后解析失败仍继续”。坏 JSON 必须在 admission、窗口查询、
	// AI、渲染和落库前短路，避免客户端把失败误认为已按默认参数成功生成。
	body, err := decodeReportCreateBody(w, r)
	if errors.Is(err, errUnsupportedReportCreateType) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if errors.Is(err, errUnsupportedReportCreateCodec) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// pick 优先取 query 值(去空白后非空即用),否则回落到 body 提供的同名字段。
	pick := func(key, bodyVal string) string {
		if v := query.Get(key); strings.TrimSpace(v) != "" {
			return v
		}
		return bodyVal
	}

	// 时间窗:from/to 皆缺 => 传零值 Window,交给 Generator 补齐为默认窗口(最近 N 天);
	// 只给其一 => 400;任一格式非法(非 RFC3339)=> 400;from 不早于 to(逆序或零跨度)=> 400。
	// 次序校验必须在此客户端边界完成:Generator.prepareGenerateRequest 也会拒逆序窗口,但只
	// 回泛化的 ErrInvalidReportMetadata,经 ResolveRequest 落到 create 的 default 分支会被误报
	// 成 500 并污染 apiFailureGenerateReport 服务端失败日志。客户端非法输入必须回 400。
	fromRaw := strings.TrimSpace(pick("from", body.From))
	toRaw := strings.TrimSpace(pick("to", body.To))
	var window report.Window
	switch {
	case fromRaw == "" && toRaw == "":
		// 保持零值:report.Generator 会据 DefaultWindow 补齐 [now-DefaultWindow, now)。
	case fromRaw == "" || toRaw == "":
		writeErr(w, http.StatusBadRequest, "from and to must be provided together (RFC3339)")
		return
	default:
		from, err := time.Parse(time.RFC3339, fromRaw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid from (want RFC3339): %q", fromRaw))
			return
		}
		to, err := time.Parse(time.RFC3339, toRaw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid to (want RFC3339): %q", toRaw))
			return
		}
		// 窗为半开区间 [from, to);from 必须严格早于 to。逆序(from>to)或零跨度(from==to)
		// 都是客户端输入错误,在昂贵路径(admission/AI/渲染)之前回 400,勿留给下游 500。
		if !from.Before(to) {
			writeErr(w, http.StatusBadRequest, "from must be before to (RFC3339)")
			return
		}
		window = report.Window{From: from, To: to}
	}

	// format:缺省 html;经白名单校验后转 report.Format,非法值 => 400。
	formatRaw := strings.TrimSpace(pick("format", body.Format))
	if formatRaw == "" {
		formatRaw = string(report.FormatHTML)
	}
	format, ok := validReportFormats[formatRaw]
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid format (want html|markdown): %q", formatRaw))
		return
	}

	// lang:缺省 zh;经白名单校验后转 report.Lang,非法值 => 400。
	langRaw := strings.TrimSpace(pick("lang", body.Lang))
	if langRaw == "" {
		langRaw = string(report.LangZH)
	}
	lang, ok := validReportLangs[langRaw]
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid lang (want zh|en): %q", langRaw))
		return
	}

	serverID := strings.TrimSpace(pick("server_id", body.ServerID))
	if storage.ValidateOptionalReportServerID(serverID) != nil {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	kind := strings.TrimSpace(pick("kind", body.Kind))
	if kind == "" {
		kind = storage.ReportKindSecuritySummary
	}
	if storage.ValidateReportKind(kind) != nil {
		writeErr(w, http.StatusBadRequest, "invalid kind")
		return
	}
	requestID := strings.TrimSpace(body.RequestID)
	if storage.ValidateReportID(requestID) != nil {
		writeErr(w, http.StatusBadRequest, "invalid request_id")
		return
	}

	req := report.GenerateRequest{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		// 报告只面向本组织的数据生成,orgScope 单点收口避免越权跨租户汇总。
		OrgID:            orgScope(r),
		GenerationSource: storage.ReportGenerationManual,
		RequestID:        requestID,
		ServerID:         serverID,
		Window:           window,
		Format:           format,
		Kind:             kind,
		Lang:             lang,
	}
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		req.ActorUserID = claims.UserID
	}

	// 精确重放先于 admission/rate：响应丢失后的安全重试不再次消耗昂贵生成配额。
	replayed, found, err := callAPIDependency2(func() (storage.StoredReport, bool, error) {
		return h.svc.ResolveRequest(r.Context(), req)
	})
	if err != nil {
		switch {
		case safeErrorsIs(err, storage.ErrReportActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "authentication required")
		case safeErrorsIs(err, storage.ErrReportRequestConflict):
			writeErr(w, http.StatusConflict, "report request id already used")
		default:
			logAPIFailure(h.log, apiFailureGenerateReport)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if found {
		if !writeStoredReportJSON(w, http.StatusOK, replayed) {
			logAPIFailure(h.log, apiFailureGenerateReport)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}

	// 参数已完整验证后才占资源；槽位满载不得消耗持续速率 token。获准后的所有
	// success/error/panic/cancel 都不退款，避免结果侧信道和取消白嫖。
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", reportGenerationRetryAfter)
		writeErr(w, http.StatusTooManyRequests, "report generation temporarily unavailable")
		return
	}
	defer release()
	if !h.rate.allow() {
		w.Header().Set("Retry-After", reportGenerationRetryAfter)
		writeErr(w, http.StatusTooManyRequests, "report generation temporarily unavailable")
		return
	}

	stored, err := callAPIDependency(func() (storage.StoredReport, error) {
		return h.svc.Generate(r.Context(), req)
	})
	if err != nil {
		if safeErrorsIs(err, storage.ErrReportActorUnauthorized) {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if safeErrorsIs(err, storage.ErrReportRequestConflict) {
			writeErr(w, http.StatusConflict, "report request id already used")
			return
		}
		logAPIFailure(h.log, apiFailureGenerateReport)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	status := http.StatusOK
	if stored.Inserted {
		status = http.StatusCreated
	}
	if !writeStoredReportJSON(w, status, stored) {
		logAPIFailure(h.log, apiFailureGenerateReport)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// list 处理 GET /api/v1/reports:解析并校验过滤/分页 query,委托给 service,写出分页信封。
//
// 支持的 query 参数:
//
//	?server_id= —— 可选精确过滤,TrimSpace 后透传。
//	?kind=      —— 可选精确过滤,TrimSpace 后透传。
//	?limit=     —— 非数字 => 400;数值原样透传给 store 夹取,响应里回显 ClampReportListLimit 后的生效值。
//	?offset=    —— 旧客户端分页；非数字 => 400，负数按 0 处理。
//	?before=    —— 新客户端 RFC3339 时间游标，必须与 before_id 成对且不得携带 offset。
//	?before_id= —— 同一 created_at 内的规范 UUID tie-breaker。
func (h *ReportsHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "offset", "before", "before_id", "server_id", "kind") {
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

	// offset:非数字 => 400;负数按 0 处理(与 servers/chains 端点的宽松策略一致)。
	offset := 0
	offsetRaw := strings.TrimSpace(query.Get("offset"))
	if offsetRaw != "" {
		n, err := strconv.Atoi(offsetRaw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid offset: %q", offsetRaw))
			return
		}
		offset = n
	}
	if offset < 0 {
		offset = 0
	}

	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeIDRaw := strings.TrimSpace(query.Get("before_id"))
	if (beforeRaw == "") != (beforeIDRaw == "") || (beforeRaw != "" && offsetRaw != "") {
		writeErr(w, http.StatusBadRequest, "invalid report pagination")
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

	q := storage.ReportListQuery{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		// 经 orgScope 单点收口,列表只返回本组织的报告。
		OrgID:    orgScope(r),
		ServerID: strings.TrimSpace(query.Get("server_id")),
		Kind:     strings.TrimSpace(query.Get("kind")),
		Limit:    limit,
		Offset:   offset,
		Before:   before,
		BeforeID: beforeID,
	}
	if storage.ValidateOptionalReportServerID(q.ServerID) != nil {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	if q.Kind != "" && storage.ValidateReportKind(q.Kind) != nil {
		writeErr(w, http.StatusBadRequest, "invalid kind")
		return
	}

	items, err := callAPIDependency(func() ([]storage.ReportMeta, error) {
		return h.svc.List(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListReports)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateReportMetaList(items, q.Limit) != nil {
		logAPIFailure(h.log, apiFailureListReports)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// 空页必须序列化成 []，而非 JSON null:前端可无条件对 items 做数组遍历。
	if items == nil {
		items = []storage.ReportMeta{}
	}

	response := reportListResponse{
		Items:  items,
		Count:  len(items),
		Limit:  storage.ClampReportListLimit(q.Limit), // 回显生效页大小(Default/Max 夹取后)
		Offset: q.Offset,
	}
	if len(items) == response.Limit {
		last := items[len(items)-1]
		response.NextBefore = last.CreatedAt.UTC().Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if !writeReportListJSON(w, response) {
		logAPIFailure(h.log, apiFailureListReports)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// get 处理 GET /api/v1/reports/{id}:返回单条报告(含正文)。err==nil => 200 写 StoredReport;
// ErrNotFound => 404;其它错误 => 500 并记日志(带 report_id)。
func (h *ReportsHandler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid report id")
		return
	}

	// 租户作用域:按 orgScope(r) 取本次请求的 org(JWT 声明 or 默认 org),据此精确读取;
	// 越权访问他组织的 report UUID 会因 org 谓词不匹配而落到 ErrNotFound(404),不泄露存在性。
	stored, err := callAPIDependency(func() (storage.StoredReport, error) {
		return h.svc.Get(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if !writeStoredReportJSON(w, http.StatusOK, stored) {
			logAPIFailure(h.log, apiFailureGetReport)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "report not found")
	default:
		logAPIFailure(h.log, apiFailureGetReport)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// raw 处理 GET /api/v1/reports/{id}/raw:直出报告正文,按其 Format 设置 Content-Type
// (html => text/html;markdown => text/markdown),便于浏览器直接查看/打印。
// ErrNotFound => 404;其它错误 => 500 并记日志。
func (h *ReportsHandler) raw(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid report id")
		return
	}

	// 租户作用域:同 get,按 orgScope(r) 精确读取;越权访问他组织的 report UUID => 404。
	stored, err := callAPIDependency(func() (storage.StoredReport, error) {
		return h.svc.Get(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if !validStoredReportSuccess(stored) {
			logAPIFailure(h.log, apiFailureGetReportRaw)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		// Format 已在成功值边界严格验证；这里只做精确 MIME 映射。
		switch report.Format(stored.Format) {
		case report.FormatMarkdown:
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(stored.Content)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, stored.Content)
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "report not found")
	default:
		logAPIFailure(h.log, apiFailureGetReportRaw)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// pdfDownload derives a PDF on demand from an already stored HTML report. PDF is not a persisted
// report format: the renderer is an isolated, networkless sidecar and its output is treated as an
// untrusted success value before any 200 headers are emitted.
func (h *ReportsHandler) pdfDownload(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid report id")
		return
	}
	stored, err := callAPIDependency(func() (storage.StoredReport, error) {
		return h.svc.Get(r.Context(), orgScope(r), id)
	})
	switch {
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "report not found")
		return
	case err != nil:
		logAPIFailure(h.log, apiFailureGetReportPDF)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	case !validStoredReportSuccess(stored):
		logAPIFailure(h.log, apiFailureGetReportPDF)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	case report.Format(stored.Format) != report.FormatHTML:
		writeErr(w, http.StatusConflict, "PDF export requires an HTML report")
		return
	case h.pdf == nil:
		writeErr(w, http.StatusServiceUnavailable, "PDF renderer unavailable")
		return
	}
	renderCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	pdf, renderErr := callAPIDependency(func() ([]byte, error) {
		return h.pdf.Render(renderCtx, stored.Content)
	})
	cancel()
	switch {
	case isAPIError(renderErr, reportpdf.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "PDF renderer busy")
		return
	case isAPIError(renderErr, reportpdf.ErrUnavailable):
		// 渲染器 sidecar 连接/往返失败或超时属于暂时不可用，与未配置渲染器同为固定 503
		// （M4.506a / D-45，#211）；只记固定类别，绝不记录或回显渲染器错误正文。
		logAPIFailure(h.log, apiFailureGetReportPDF)
		writeErr(w, http.StatusServiceUnavailable, "PDF renderer unavailable")
		return
	case renderErr != nil || reportpdf.ValidatePDF(pdf) != nil:
		logAPIFailure(h.log, apiFailureGetReportPDF)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="sentineledr-report-`+id+`.pdf"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pdf)
}

// validStoredReportSuccess 把 reportService/PostgreSQL 的成功值当作不可信输入。正文与 MIME
// 身份任一异常都只能合成为 500；禁止未知 format 回落成 HTML 后直出攻击者控制内容。
func validStoredReportSuccess(stored storage.StoredReport) bool {
	if storage.ValidateReportMeta(stored.ReportMeta) != nil || storage.ValidateReportContent(stored.Content) != nil {
		return false
	}
	switch report.Format(stored.Format) {
	case report.FormatHTML, report.FormatMarkdown:
		return true
	default:
		return false
	}
}

// reportListJSONBuffer 先完整编码分页信封再发送 200，避免 time.MarshalJSON 或未来字段
// 异常在响应头写出后留下部分成功。256 KiB 高于 200 条规范元数据的最坏合法输出。
type reportListJSONBuffer struct {
	bytes.Buffer
}

func (b *reportListJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxReportListJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errReportListResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeReportListJSON(w http.ResponseWriter, response reportListResponse) bool {
	var body reportListJSONBuffer
	if err := json.NewEncoder(&body).Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

// storedReportJSONBuffer 先完整、有界编码再写响应头。content 虽只有 1 MiB，但 JSON 对控制
// 字符最坏可扩张为 \u00XX；8 MiB 包络同时兜住不可信元数据，失败时响应仍可稳定写通用 500。
type storedReportJSONBuffer struct {
	bytes.Buffer
}

func (b *storedReportJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxStoredReportJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errStoredReportResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeStoredReportJSON(w http.ResponseWriter, code int, stored storage.StoredReport) bool {
	if !validStoredReportSuccess(stored) {
		return false
	}
	var body storedReportJSONBuffer
	if err := json.NewEncoder(&body).Encode(stored); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(body.Bytes())
	return true
}
