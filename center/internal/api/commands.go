package api

// 管理员手动封禁/解封端点(M2.6 命令通道的第一个「人工」生产者)。
//
// 端点:
//   POST /api/v1/commands —— 校验后把一条 block_ip/unblock_ip 指令入队到 per-agent
//     命令队列(storage.CommandStore),由目标 agent 心跳回程取走并本地幂等执行。
//     成功入队 => 201;等价命令已在 pending/delivered(幂等去重)=> 200(status=duplicate)。
//
// 与 responder.go(自动封禁)同走唯一入队路径 EnqueueCommand,因此:
//   - center 侧:此处复刻 responder 的 net.ParseIP + ClassifyReserved 校验 —— block_ip
//     绝不针对保留/非路由地址(环回/RFC1918/CGNAT/文档测试段等),避免误封网关造成自我 DoS。
//   - agent 侧:命令下发后由 response.Manager 再做一次白名单复检 + 二次 IP 校验(纵深防御),
//     无论命令来自自动 responder 还是本端点都一视同仁 —— 故手动封禁自动继承白名单保护。
//
// 拒绝保留 IP 只施加于 block_ip:解封一个保留地址在 agent 侧是无害幂等 no-op(它本就不该被
// 我方封禁过),不应过度限制「撤销」方向,故 unblock_ip 只校验 IP 可解析、不查保留段。
//
// 刻意不接收 source_finding:人工动作不强绑定某条 finding,且该字段在存储层被强转 ::uuid,
// 若接收客户端任意串会引入「非法 UUID => 500」的入口;动机说明改由自由文本 reason 承载。
//
// 租户与投递:OrgID 取 orgScope(r)(开发/无鉴权 => DefaultOrgID)。存储层用
// (agent_id,org_id) 同时匹配目标;不存在或属于其它租户均统一 404。下发/ACK 不接收 API
// 租户参数,而以 mTLS 证书 CN 绑定 agent,并在 SQL 层复核命令 org 与 agents.org 一致。
//
// 鉴权:写端点会改动目标主机防火墙,不能落在只需 viewer 的全局 guard 下;装配处(cmd/api)
// 用 auth.RequireRole(RoleAnalyst) 单独把守本路由(处置告警/调查正是分析师职责,viewer 不可)。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// validCommandActions 是请求体 action 的白名单:先校验合法取值,再透传给存储层,
// 避免把任意字符串强转进 response_type_t 枚举(非法值会在 INSERT 时炸成 500)。
// 读侧 GET /api/v1/commands 的 ?action= 过滤复用同一份白名单(取值域一致)。
var validCommandActions = map[string]struct{}{
	storage.CmdBlockIP:   {},
	storage.CmdUnblockIP: {},
}

// validCommandStatuses 镜像 agent_command_status 枚举:读侧 ?status= 过滤接受的任一值。
// 与 validCommandActions 分开维护,和 servers 的 validAgentStatuses 风格一致。
var validCommandStatuses = map[string]struct{}{
	storage.CmdPending:   {},
	storage.CmdDelivered: {},
	storage.CmdAcked:     {},
	storage.CmdFailed:    {},
}

const (
	maxCommandListJSONBytes    = 8 << 20
	maxCommandEnqueueBodyBytes = 4 << 10
	maxCommandEnqueueJSONBytes = 4 << 10
)

var (
	errCommandListResponseTooLarge    = errors.New("command list response too large")
	errCommandEnqueueResponseTooLarge = errors.New("command enqueue response too large")
)

// CommandsHandler 服务管理员手动封禁/解封端点(写)与命令历史列表端点(读)。持有窄命令
// 队列接口 storage.CommandStore(写)与可选的窄读接口 storage.CommandReader(读,nil 直到
// 装配处注入),再加一个 logger,与 FindingsHandler/ReportsHandler 一致的最小依赖面。
// reader 单独经类型断言注入(与 RecordingReader/ThreatIntelReader 同套路),可独立缺席 ——
// 缺席时 RegisterRead 不挂载 GET 路由,避免 list 里空指针解引用。
type CommandsHandler struct {
	store  storage.CommandStore
	reader storage.CommandReader // nil 直到 WithReader 注入;为 nil 时 RegisterRead 不挂 GET
	log    *slog.Logger
}

// NewCommandsHandler 装配处理器。nil logger 回落到 slog.Default(),保证随时可安全调用
// (与其它 handler 行为一致)。
func NewCommandsHandler(store storage.CommandStore, log *slog.Logger) *CommandsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &CommandsHandler{store: store, log: log}
}

// WithReader 注入命令历史只读接口并返回自身以便链式调用。reader 来自装配处对 store 的
// 一次独立类型断言(可能失败 => 传入 nil),故用 setter 而非改 NewCommandsHandler 签名 ——
// 既保住既有 (store, log) 构造点/测试,又让写路径在没有 reader 时照样可构造。
func (h *CommandsHandler) WithReader(reader storage.CommandReader) *CommandsHandler {
	h.reader = reader
	return h
}

// Register 在 mux 上挂载写路由。仅 POST;其它方法由 mux 自动回 405。
func (h *CommandsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/commands", h.enqueue)
}

// RegisterRead 挂载 viewer 可读的命令历史列表路由(仅 GET)。刻意与 Register(analyst 专属
// POST)分开,让装配处把读/写分别挂到不同守卫的 mux 上。reader 为 nil 时不挂载 ——
// 避免 list 里对 nil reader 解引用(镜像 reports/recordings 的 `if != nil` 守卫)。
func (h *CommandsHandler) RegisterRead(mux *http.ServeMux) {
	if h.reader == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/commands", h.list)
}

// commandListResponse 是命令历史列表端点的兼容 JSON 信封。offset 继续服务旧客户端；
// 新客户端在满页时收到成对的时间+UUID游标。
type commandListResponse struct {
	Items        []storage.CommandView `json:"items"`
	Count        int                   `json:"count"`
	Limit        int                   `json:"limit"`
	Offset       int                   `json:"offset"`
	NextBefore   string                `json:"next_before,omitempty"`
	NextBeforeID string                `json:"next_before_id,omitempty"`
}

// list 处理 GET /api/v1/commands —— listServers 的直接镜像:解析并校验 action/status
// (any-of 枚举)与 limit/offset(offset<0 归 0),按 orgScope(r) 收口租户,交给 reader
// 查询,空页序列化成 [],信封回显经 ClampCommandLimit 夹取的 limit。
func (h *CommandsHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "offset", "before", "before_id", "agent_id") {
		return
	}

	actions, bad, ok := parseEnumParam(query["action"], validCommandActions)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid action: %q", bad))
		return
	}
	statuses, bad, ok := parseEnumParam(query["status"], validCommandStatuses)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid status: %q", bad))
		return
	}

	// limit:原样解析,交由 store 夹取到 [1,Max];此处只在响应里回显生效值。非数字 => 400。
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid limit: %q", raw))
			return
		}
		limit = n
	}

	// offset:非数字 => 400;负数按 0 处理(宽松,与 limit 的夹取风格一致)。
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
		writeErr(w, http.StatusBadRequest, "invalid command pagination")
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

	agentID, ok := normalizeUUIDSelector(query.Get("agent_id"), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid agent_id")
		return
	}

	q := storage.CommandQuery{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		OrgID:    orgScope(r),
		AgentID:  agentID,
		Action:   actions,
		Status:   statuses,
		Limit:    limit,
		Offset:   offset,
		Before:   before,
		BeforeID: beforeID,
	}

	items, err := callAPIDependency(func() ([]storage.CommandView, error) {
		return h.reader.ListCommands(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListCommands)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampCommandLimit(q.Limit)
	if storage.ValidateCommandList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListCommands)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneCommandList(items)
	// 空页必须序列化成 []，而非 JSON null。
	if items == nil {
		items = []storage.CommandView{}
	}

	response := commandListResponse{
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
	if !writeCommandListJSON(w, response) {
		logAPIFailure(h.log, apiFailureListCommands)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneCommandList(items []storage.CommandView) []storage.CommandView {
	if items == nil {
		return nil
	}
	cloned := append([]storage.CommandView(nil), items...)
	for i := range cloned {
		if items[i].DeliveredAt != nil {
			value := *items[i].DeliveredAt
			cloned[i].DeliveredAt = &value
		}
		if items[i].AckedAt != nil {
			value := *items[i].AckedAt
			cloned[i].AckedAt = &value
		}
	}
	return cloned
}

// commandListJSONBuffer 在提交状态码前完成编码。1 MiB 动态输入即使全部触发 JSON
// 最坏转义，连同 200 行固定结构仍由 8 MiB 信封覆盖。
type commandListJSONBuffer struct {
	bytes.Buffer
}

func (b *commandListJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxCommandListJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errCommandListResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeCommandListJSON(w http.ResponseWriter, response commandListResponse) bool {
	var body commandListJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}

// commandEnqueueBody 是 POST 的必需 JSON 请求体。ttl_sec 可选(0 => agent 默认/永久);
// reason 可选,承载人工动作的动机说明。
type commandEnqueueBody struct {
	AgentID string `json:"agent_id"`
	Action  string `json:"action"`
	IP      string `json:"ip"`
	Reason  string `json:"reason"`
	TTLSec  int    `json:"ttl_sec"`
}

// commandEnqueueResponse 是入队结果。ID 为空表示等价命令已在队列中(幂等去重),
// 此时 Status=="duplicate" 且 HTTP 200;新入队 Status=="queued" 且 HTTP 201。
type commandEnqueueResponse struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
	Action  string `json:"action"`
	IP      string `json:"ip"`
	Status  string `json:"status"`
}

// enqueue 处理 POST /api/v1/commands:解析并严格校验请求体,复刻 responder 的
// net.ParseIP + ClassifyReserved 安全校验,再经 EnqueueCommand 入队。任何校验失败
// 都在触达存储层之前短路成 400(存储从不被调用),入队出错 => 500。
func (h *CommandsHandler) enqueue(w http.ResponseWriter, r *http.Request) {
	// 防火墙动作只接受唯一且明确的 JSON 媒体类型，避免代理/WAF/审计层按
	// text/plain 或 form 处理，而应用仍把同一正文解释成高权限命令。
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	// 必需 JSON 体须是单一、完整且有效 UTF-8 的对象；未知字段也拒绝，避免调用方
	// 误以为拼错的高权限参数已经生效。
	body, ok := decodeCommandEnqueueBody(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	agentID := strings.ToLower(strings.TrimSpace(body.AgentID))
	if agentID == "" {
		writeErr(w, http.StatusBadRequest, "agent_id is required")
		return
	}
	if !validCommandAgentID(agentID) {
		writeErr(w, http.StatusBadRequest, "invalid agent_id")
		return
	}

	action := strings.TrimSpace(body.Action)
	if _, ok := validCommandActions[action]; !ok {
		writeErr(w, http.StatusBadRequest, "invalid action (want block_ip|unblock_ip)")
		return
	}

	ip := strings.TrimSpace(body.IP)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		writeErr(w, http.StatusBadRequest, "invalid ip")
		return
	}

	// 绝不封禁保留/非路由地址(仅 block_ip):复用威胁情报侧同一份保留地址定义
	// (ClassifyReserved),与自动 responder 的拒绝判定保持一致,避免定义漂移误伤。
	// unblock_ip 是无害的撤销方向,不施加此限制。
	if action == storage.CmdBlockIP {
		if cat, reserved := threatintel.ClassifyReserved(parsed); reserved {
			writeErr(w, http.StatusBadRequest, "refusing to block reserved/non-routable ip ("+cat+")")
			return
		}
	}
	ip = parsed.String()

	// 数据库列为 PostgreSQL INT；先在 HTTP 边界证明可表示，避免超大值被放大为
	// 存储层 500。0 仍表示沿用 Agent 默认/永久策略。
	if body.TTLSec < 0 || int64(body.TTLSec) > math.MaxInt32 {
		writeErr(w, http.StatusBadRequest, "ttl_sec must be between 0 and 2147483647")
		return
	}

	reason := strings.TrimSpace(body.Reason)
	if !validCommandReason(reason) {
		writeErr(w, http.StatusBadRequest, "invalid reason")
		return
	}

	cmd := storage.CommandRow{
		// 租户作用域:有 JWT 声明则取 claims.OrgID,否则回落默认 org(开发/无鉴权)。
		OrgID:       orgScope(r),
		AgentID:     agentID,
		ActorUserID: commandActorUserID(r),
		Action:      action,
		IP:          ip,
		Reason:      reason,
		TTLSec:      body.TTLSec,
		// SourceFinding 刻意留空(人工动作不强绑定 finding,见文件头注释)。
	}

	id, err := callAPIDependency(func() (string, error) {
		return h.store.EnqueueCommand(r.Context(), cmd)
	})
	if isAPIError(err, storage.ErrNotFound) {
		// agent 不存在或不属于 claims org 均返回相同 404,不泄露跨租户资产存在性。
		writeErr(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		logAPIFailure(h.log, apiFailureEnqueueCommand)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if id != "" && !validCanonicalCommandUUID(id) {
		logAPIFailure(h.log, apiFailureEnqueueCommand)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}

	// 持久审计已与新命令在 Store 同一语句提交；这里的 slog 只作诊断，不具备审计权威。
	// actor 取自 JWT 声明(开发/无鉴权 => "-")。
	actorUID, actorRole := actorFrom(r)
	if id == "" {
		// 幂等去重:等价命令已在 pending/delivered。返回 200 让前端提示「已在队列中」。
		response := commandEnqueueResponse{
			AgentID: agentID, Action: action, IP: ip, Status: "duplicate",
		}
		if !writeCommandEnqueueJSON(w, http.StatusOK, response) {
			logAPIFailure(h.log, apiFailureEnqueueCommand)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		logCommandAudit(h.log, false, response, actorUID, actorRole)
		return
	}

	response := commandEnqueueResponse{
		ID: id, AgentID: agentID, Action: action, IP: ip, Status: "queued",
	}
	if !writeCommandEnqueueJSON(w, http.StatusCreated, response) {
		logAPIFailure(h.log, apiFailureEnqueueCommand)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	logCommandAudit(h.log, true, response, actorUID, actorRole)
}

func commandActorUserID(r *http.Request) string {
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		return claims.UserID
	}
	return ""
}

func decodeCommandEnqueueBody(w http.ResponseWriter, r *http.Request) (commandEnqueueBody, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCommandEnqueueBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return commandEnqueueBody{}, false
	}
	var body *commandEnqueueBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || body == nil {
		return commandEnqueueBody{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return commandEnqueueBody{}, false
	}
	return *body, true
}

func validCommandReason(value string) bool {
	if len(value) > storage.MaxCommandReasonBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validCanonicalCommandUUID(value string) bool {
	return value == strings.ToLower(value) && validCommandAgentID(value)
}

type commandEnqueueJSONBuffer struct {
	bytes.Buffer
}

func (b *commandEnqueueJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxCommandEnqueueJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errCommandEnqueueResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeCommandEnqueueJSON(w http.ResponseWriter, status int, response commandEnqueueResponse) bool {
	var body commandEnqueueJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(response); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}

// logCommandAudit 只接收已经冻结并验证的命令结果。日志 Handler 属于可替换依赖，
// panic 只能丢失本条审计诊断，不得把已经提交的命令改写成客户端失败。
func logCommandAudit(log *slog.Logger, queued bool, response commandEnqueueResponse, actorUID, actorRole string) {
	if log == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	if !queued {
		log.Info("manual command deduplicated (already queued)",
			"action", response.Action, "ip", response.IP, "agent", response.AgentID,
			"actor", actorUID, "role", actorRole)
		return
	}
	log.Info("manual command queued", "id", response.ID,
		"action", response.Action, "ip", response.IP, "agent", response.AgentID,
		"actor", actorUID, "role", actorRole)
}

// validCommandAgentID 校验标准 8-4-4-4-12 UUID 文本。agent_id 随后会在 SQL 中转为
// uuid;提前在 HTTP 边界拒绝畸形值,避免把客户端 400 错误放大为 PostgreSQL 500。
func validCommandAgentID(s string) bool {
	return validAPIUUID(s)
}

// actorFrom 从请求 context 取出发起者身份(uid, role),用于 slog 操作留痕。与 orgScope
// 同理:有有效 JWT 声明则回其 UserID/Role,否则回落 "-"(开发/无鉴权模式无 Claims)。
func actorFrom(r *http.Request) (uid, role string) {
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		uid, role = claims.UserID, claims.Role
	}
	if uid == "" {
		uid = "-"
	}
	if role == "" {
		role = "-"
	}
	return uid, role
}
