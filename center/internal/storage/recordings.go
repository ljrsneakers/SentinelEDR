package storage

// M3.8 黑客行为录像的存储契约(会话录像的写入 + 回放读)。与 storage 包其它契约文件一样只
// 依赖 stdlib(time/context/unicode),不引入 pgx —— 契约与其 fake 都不带数据库依赖。pgx
// 实现见 recordings_postgres.go(方法挂在 *Postgres 上,复用 p.pool、nullStr、nullTime、
// ErrNotFound 等既有符号)。
//
// 底层表 session_recordings 在 0001 基线里已存在(列:id/org_id/server_id/session_kind/
// actor_user/src_ip/trace_key/timeline(JSONB)/storage_ref/started_at/ended_at/created_at),
// 故 M3.8 中心侧无需新增迁移 —— 直接复用(与 M3.3a reports、M3.6a honeypot、M3.7b sites
// 同一"零迁移复用基线表"套路)。
//
// 契约按"写入产物"与"回放读"两类拆分:
//   RecordingWriter —— 落一条会话录像(时间线整存 JSONB)
//   RecordingReader —— 录像列表(不含时间线,分页廉价)/ 单条录像(含时间线,供前端回放)
//   RecordingStore  —— 二者并集(单个 *Postgres 即满足);经类型断言在 api/worker 装配处取用,
//                      不并入 Store 主并集(与 ReportStore/CommandStore/ChainStore 一致)。
//
// 凭据脱敏第一纪律:录像只承载"谁(actor_user)、从哪(src_ip)、在何时(ts)、做了什么动作
// 的一行摘要(detail)"。detail 是 agent 侧已脱敏的命令行/文件路径/连接目标摘要 —— 中心侧
// 绝不解析、绝不回显口令/密钥字节;本层只做长度/条数兜底截断与类别归一,不做内容加工。

import (
	"context"
	"time"
	"unicode/utf8"
)

// 录像列表分页与单条录像时间线的边界。时间线设条数/单条长度硬上限,避免畸形或超长会话把
// 巨型 JSONB 灌进一行;写入层命中上限时截断并如实标注(不静默丢弃全部,见 SanitizeTimeline)。
const (
	DefaultRecordingListLimit = 50
	MaxRecordingListLimit     = 200
	MaxRecordingTimeline      = 10000 // 单条录像时间线元素数硬上限(超出截断)
	MaxRecordingDetail        = 4096  // 单条动作 detail 字节上限(超出按 rune 边界截断)
)

// 会话录像的合法类别(session_kind)。与基线表注释 ssh_pty/webshell/reverse_shell 对齐;写入
// 时经 NormalizeSessionKind 归一,未知/空值回落 "other",故新类别永不破坏 INSERT。列本身是
// TEXT NOT NULL(非枚举),归一是数据卫生的软保证 —— 将来新增类别在此加一行即可。
var validSessionKinds = map[string]struct{}{
	"ssh_pty":       {},
	"webshell":      {},
	"reverse_shell": {},
	"other":         {},
}

// 时间线单个动作的合法类别(kind)。与基线表注释 exec/file/net 对齐;归一后未知/空值回落
// "other"。timeline 元素在 JSONB 里是自由结构,归一只为前端渲染分类稳定。
var validRecordingEventKinds = map[string]struct{}{
	"exec":  {},
	"file":  {},
	"net":   {},
	"other": {},
}

// RecordingEvent 是时间线上的一个动作(exec/file/net 之一)。TS 为动作时刻,Kind 为动作类别,
// Detail 为 agent 侧脱敏后的一行摘要(命令行/文件路径/连接目标)。整条 timeline 以 JSONB 数组
// 整存整取,故这是纯数据结构;Detail 绝不含口令/密钥字节(脱敏由 agent 采集侧负责,中心不回显)。
type RecordingEvent struct {
	TS     time.Time `json:"ts"`
	Kind   string    `json:"kind"`             // exec | file | net(经 NormalizeRecordingEventKind 归一)
	Detail string    `json:"detail,omitempty"` // 脱敏摘要;命中 MaxRecordingDetail 按 rune 边界截断
}

// RecordingInput 是一条待落库的会话录像(agent 采集的会话在中心侧的投影)。SessionKind 经归一
// 后必非空;ActorUser/SrcIP/TraceKey/StorageRef 可空(空 => NULL);Timeline 整存为 JSONB;
// Started/Ended 为会话起止(可空 => NULL)。SrcIP 只承载来源地址(非法值落 NULL),绝不承载
// 会话内容。TraceKey 与 findings/attack_chains 关联,是录像缝进攻击链时间线的锚点。
type RecordingInput struct {
	OrgID       string
	ServerID    string
	SessionKind string
	ActorUser   string
	SrcIP       string
	TraceKey    string
	Timeline    []RecordingEvent
	StorageRef  string // 大录像转对象存储的引用;"" => NULL
	StartedAt   time.Time
	EndedAt     time.Time
}

// EventRecordingWriter 是 Worker 专用的录像摄取窄接口。sourceEventID 是已持久
// 原始事件的身份，使 Redis 重放保持幂等；该接口刻意与兼容旧数据的手工
// RecordingWriter 分离。
type EventRecordingWriter interface {
	SaveEventRecording(ctx context.Context, sourceEventID int64, in RecordingInput) (string, error)
}

// RecordingMeta 是录像列表投影(不含 timeline,便于分页廉价返回)。EventCount 由 SQL 的
// jsonb_array_length 在库内算出,故列表端点无需把整条时间线拉进内存。Started/Ended 可空,
// 故用 *time.Time(NULL => nil,避免前端把零值时间误当真实时间)。
type RecordingMeta struct {
	ID          string     `json:"id"`
	ServerID    string     `json:"server_id"`
	SessionKind string     `json:"session_kind"`
	ActorUser   string     `json:"actor_user,omitempty"`
	SrcIP       string     `json:"src_ip,omitempty"`
	TraceKey    string     `json:"trace_key,omitempty"`
	EventCount  int        `json:"event_count"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// StoredRecording 是含时间线的完整录像(GET /recordings/{id},供前端回放)。内嵌 RecordingMeta
// 复用其元字段,Timeline 承载有序动作序列;读时 EventCount 由 len(Timeline) 回填。StorageRef
// 非空表示大录像正文在对象存储(此处只给引用,不代取)。
type StoredRecording struct {
	RecordingMeta
	Timeline   []RecordingEvent `json:"timeline"`
	StorageRef string           `json:"storage_ref,omitempty"`
}

// RecordingListQuery 过滤/分页录像列表。ServerID/TraceKey/SessionKind 为可选精确过滤(空 =>
// 不约束);TraceKey 过滤用于"某攻击链下的全部会话录像"。
type RecordingListQuery struct {
	OrgID       string
	ServerID    string
	TraceKey    string
	SessionKind string
	Limit       int // 经 ClampRecordingListLimit 收束到 [1, MaxRecordingListLimit];0 => Default
	Offset      int // 旧客户端兼容；负数按 0 处理，不能与复合游标混用
	Before      time.Time
	BeforeID    string
}

// ValidateRecordingPagination 验证 direct Store 调用的分页组合。游标必须成对、时间可
// JSON 表示、ID 为规范 UUID，且不得与非零 Offset 混用。HTTP 层还会拒绝显式
// offset=0 与游标并存，避免传输语义歧义。
func ValidateRecordingPagination(q RecordingListQuery) error {
	if q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) ||
			!validFindingUUID(q.BeforeID) || q.Offset != 0)) {
		return ErrInvalidRecordingResult
	}
	return nil
}

// ClampRecordingListLimit 应用录像列表端点的默认/上限边界。
func ClampRecordingListLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultRecordingListLimit
	case n > MaxRecordingListLimit:
		return MaxRecordingListLimit
	default:
		return n
	}
}

// NormalizeSessionKind 把会话类别归一到 validSessionKinds;去空白后未知/空值回落 "other",
// 保证 session_kind 列恒为已知非空值。
func NormalizeSessionKind(s string) string {
	k := trimSpace(s)
	if _, ok := validSessionKinds[k]; ok {
		return k
	}
	return "other"
}

// NormalizeRecordingEventKind 把时间线动作类别归一到 validRecordingEventKinds;未知/空值回落
// "other"。
func NormalizeRecordingEventKind(s string) string {
	k := trimSpace(s)
	if _, ok := validRecordingEventKinds[k]; ok {
		return k
	}
	return "other"
}

// SanitizeTimeline 把 agent 送来的原始时间线收束到可安全落库的形态:条数截到 MaxRecordingTimeline
// (超长会话只保留最早的 N 条,如实截断而非整体丢弃)、每个动作的 Kind 归一、Detail 按 rune 边界
// 截到 MaxRecordingDetail。返回一个全新切片(不改入参);空输入返回 nil(写入层再兜底为 []JSONB)。
func SanitizeTimeline(in []RecordingEvent) []RecordingEvent {
	if len(in) == 0 {
		return nil
	}
	n := len(in)
	if n > MaxRecordingTimeline {
		n = MaxRecordingTimeline
	}
	out := make([]RecordingEvent, 0, n)
	for i := 0; i < n; i++ {
		ev := in[i]
		ev.Kind = NormalizeRecordingEventKind(ev.Kind)
		if len(ev.Detail) > MaxRecordingDetail {
			ev.Detail = truncateRunes(ev.Detail, MaxRecordingDetail)
		}
		out = append(out, ev)
	}
	return out
}

// truncateRunes 把 s 截到至多 max 字节,且不切断一个 UTF-8 rune(从 max 处回退到最近的 rune
// 起始字节)。用于 Detail 的防御性截断,保证落库的 JSONB 恒为合法 UTF-8。
func truncateRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// trimSpace 去除首尾 ASCII 空白(空格/制表/换行/回车)。契约文件不引入 strings 以保持依赖极简,
// 这段归一只需处理归一化前常见的空白,故手写足矣。
func trimSpace(s string) string {
	start := 0
	for start < len(s) && isSpace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// RecordingWriter 落一条会话录像,返回其生成的 uuid。
type RecordingWriter interface {
	SaveRecording(ctx context.Context, in RecordingInput) (string, error)
}

// RecordingReader 录像回放读:列表(不含时间线)+ 单条(含时间线)。
type RecordingReader interface {
	// ListRecordings 返回 org 下匹配 q 的录像元信息(不含时间线),按
	// (created_at,id) 严格倒序分页。
	ListRecordings(ctx context.Context, q RecordingListQuery) ([]RecordingMeta, error)
	// GetRecording 返回单条录像(含时间线);不存在或不属于该 org => ErrNotFound。
	GetRecording(ctx context.Context, orgID, id string) (StoredRecording, error)
}

// RecordingStore 是写入 + 回放读的并集,单个 *Postgres 即满足。经类型断言取用,不并入 Store
// 主并集。
type RecordingStore interface {
	RecordingWriter
	RecordingReader
}
