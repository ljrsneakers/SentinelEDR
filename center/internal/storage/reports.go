package storage

// M3.3 AI 安全报告的存储契约(读窗口聚合源 + 报告产物 CRUD)。与 storage 包其它契约
// 文件一样只依赖 stdlib(time/context),不引入 pgx —— 契约与其 fake 都不带数据库依赖。
// pgx 实现见 reports_postgres.go(方法挂在 *Postgres 上,复用 p.pool、nullStr、nullTime
// 等既有符号)。窗口读取使用报告专用最小投影，不复用管理 API 的完整 Finding/Chain。
//
// 底层表 reports 在 0001 基线里已存在(列:id/org_id/server_id/period_from/period_to/
// kind/format/content/storage_ref/created_at),故 M3.3 无需新增迁移 —— 直接复用。
//
// 契约按"聚合窗口读"与"报告产物读写"两类拆分:
//   ReportReader —— 窗口内 findings/chains 批量读(喂给 report.Aggregate) + 报告列表/详情读
//   ReportWriter —— 落一条渲染完成的报告产物
//   ReportStore  —— 二者并集(单个 *Postgres 即满足);经类型断言在 api/worker 装配处取用,
//                   不并入 Store 主并集(与 CommandStore/ChainStore 一致,保持主并集稳定)。

import (
	"context"
	"errors"
	"net/netip"
	"time"
	"unicode/utf8"
)

// 报告列表分页与窗口扫描的边界。窗口读设硬上限,避免超大时间窗把整表拉进内存;命中上限
// 时由 report.Generator 在 ReportData.Truncated 上如实标注(不静默截断)。
const (
	DefaultReportListLimit = 50
	MaxReportListLimit     = 200
	DefaultReportScan      = 5000  // 单类窗口读默认上限(findings 或 chains 各自)
	MaxReportScan          = 20000 // 单类窗口读绝对上限
	// 报告窗口只读取 Aggregate 真正使用的最小事实。单字段与单类累计预算同时存在：
	// 前者阻止单行放大，后者阻止数千个各自合法的值合计放大。
	MaxReportFactTitleBytes       = 4 << 10
	MaxReportFactStageBytes       = 64
	MaxReportFactIPBytes          = 64
	MaxReportFactIdentifierBytes  = 64
	MaxReportWindowFactBatchBytes = 8 << 20
	// 报告元数据来自无 CHECK 的 TEXT 列，也可能由替代 Store 伪造。列表按 200 行
	// 上限之外再设累计预算，避免多个各自合法的值合计放大。
	MaxReportMetadataKindBytes   = 64
	MaxReportMetadataFormatBytes = 8
	MaxReportMetadataBatchBytes  = 64 << 10
	// MaxReportContentBytes 是渲染、持久化、回读与 HTTP 输出共同遵守的正文硬上限。
	// 按 UTF-8 字节计数而非 rune，避免多字节文本绕过传输/内存预算。
	MaxReportContentBytes = 1 << 20
)

// ErrInvalidReportContent 是报告正文超预算或非 UTF-8 时的固定合成类别。不得把正文或
// 解析细节包装进该错误；调用方只据 errors.Is 分类并返回通用失败。
var ErrInvalidReportContent = errors.New("invalid report content")

// ErrInvalidReportWindowFacts 表示窗口 Store 返回了超量或畸形成功值。错误固定且不携带
// title、IP、阶段或数据库正文；Generator 必须整批失败，不能截断后生成看似完整的报告。
var ErrInvalidReportWindowFacts = errors.New("invalid report window facts")

// ErrInvalidReportMetadata 是报告元数据成功值或写入参数不满足冻结契约时的固定类别。
// 不得把 kind、format、标识或底层解析正文包装进该错误。
var ErrInvalidReportMetadata = errors.New("invalid report metadata")

// ErrReportActorUnauthorized 表示手工报告提交时的 JWT actor 已失效、跨组织或
// 不再具备 analyst 以上角色。底层函数只返回固定权限类别，API 不得回显数据库正文。
var ErrReportActorUnauthorized = errors.New("report actor unauthorized")

// ErrReportRequestConflict 表示同一组织内的手工报告 request_id 已绑定到其它 actor
// 或其它规范化生成参数。调用方只返回固定 409，不得泄露原报告或冲突字段。
var ErrReportRequestConflict = errors.New("report request conflict")

const (
	ReportGenerationManual    = "manual"
	ReportGenerationScheduled = "scheduled"
)

const (
	ReportKindSecuritySummary = "security_summary"
	ReportFormatHTML          = "html"
	ReportFormatMarkdown      = "markdown"
)

// ValidateReportKind 冻结当前唯一受支持的报告种类。它用于请求入口与 Store 写前边界，
// 防止自由文本先消耗窗口查询/AI 成本，最后才在列表读取时失败。
func ValidateReportKind(value string) error {
	if value != ReportKindSecuritySummary {
		return ErrInvalidReportMetadata
	}
	return nil
}

// ValidateOptionalReportServerID 接受机构级报告的空值，非空时只接受规范小写 UUID。
func ValidateOptionalReportServerID(value string) error {
	if value != "" && !validCanonicalReportUUID(value) {
		return ErrInvalidReportMetadata
	}
	return nil
}

// ValidateReportID 验证报告主键的规范 UUID 文本。
func ValidateReportID(value string) error {
	if !validCanonicalReportUUID(value) {
		return ErrInvalidReportMetadata
	}
	return nil
}

// ValidateReportContent 对来自 renderer、Store 或测试替身的成功值做同一份二次验证。
// 空正文保留既有兼容语义；非空与空值都必须在字节预算内且是有效 UTF-8。
func ValidateReportContent(content string) error {
	if len(content) > MaxReportContentBytes || !utf8.ValidString(content) {
		return ErrInvalidReportContent
	}
	return nil
}

// ReportWindowQuery 描述一次聚合窗口读:取 [From, To) 内某 org(可再按 server 收窄)的
// findings/chains,最多 Limit 行(按时间倒序,故命中上限时保留的是最近的)。Limit<=0 或
// 越界由实现用 ClampReportScan 收束。
type ReportWindowQuery struct {
	OrgID    string
	ServerID string    // "" => 该 org 全部服务器
	From     time.Time // 含
	To       time.Time // 不含
	Limit    int       // 行数硬上限;经 ClampReportScan 收束到 [1, MaxReportScan]
}

// ReportFindingFact 是报告聚合所需的最小 finding 投影。Description、AISummary 与完整
// Entities JSON 不属于 Aggregate 输入，禁止重新加入本结构造成窗口读取放大。
type ReportFindingFact struct {
	ID        string
	ServerID  string
	Type      string
	Title     string
	Severity  string
	SourceIP  string
	CreatedAt time.Time
}

// ReportChainFact 是报告聚合所需的最小攻击链头投影。站点、状态与开始时间等列表字段
// 不参与报告聚合，不应由窗口查询物化。
type ReportChainFact struct {
	ID         string
	SrcIP      string
	Title      string
	Stage      string
	TotalScore int
	Severity   string
	EventCount int
	LastAt     *time.Time
	ActivityAt time.Time
}

const reportWindowFactOverheadBytes = 128

// ValidateReportFindingFacts 对不可信 Store 成功值做 Generator 侧二次验证。它与 PostgreSQL
// 扫描层共享字段与累计预算，避免未来替换 Store 后绕过数据库投影边界。
func ValidateReportFindingFacts(facts []ReportFindingFact, limit int) error {
	limit = ClampReportScan(limit)
	if len(facts) > limit {
		return ErrInvalidReportWindowFacts
	}
	used := 0
	seen := make(map[string]struct{}, len(facts))
	for i := range facts {
		cost, ok := reportFindingFactCost(facts[i])
		if !ok || cost > MaxReportWindowFactBatchBytes-used {
			return ErrInvalidReportWindowFacts
		}
		if _, duplicate := seen[facts[i].ID]; duplicate ||
			i > 0 && !reportFactStrictlyBefore(
				facts[i-1].CreatedAt, facts[i-1].ID, facts[i].CreatedAt, facts[i].ID,
			) {
			return ErrInvalidReportWindowFacts
		}
		seen[facts[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

// ValidateReportChainFacts 与 ValidateReportFindingFacts 同义，单独保留函数使 Store 可在
// 逐行扫描时尽早停止，不必等两类事实全部进入内存后再发现越界。
func ValidateReportChainFacts(facts []ReportChainFact, limit int) error {
	limit = ClampReportScan(limit)
	if len(facts) > limit {
		return ErrInvalidReportWindowFacts
	}
	used := 0
	seen := make(map[string]struct{}, len(facts))
	for i := range facts {
		cost, ok := reportChainFactCost(facts[i])
		if !ok || cost > MaxReportWindowFactBatchBytes-used {
			return ErrInvalidReportWindowFacts
		}
		if _, duplicate := seen[facts[i].ID]; duplicate ||
			i > 0 && !reportFactStrictlyBefore(
				facts[i-1].ActivityAt, facts[i-1].ID, facts[i].ActivityAt, facts[i].ID,
			) {
			return ErrInvalidReportWindowFacts
		}
		seen[facts[i].ID] = struct{}{}
		used += cost
	}
	return nil
}

func reportFindingFactCost(f ReportFindingFact) (int, bool) {
	if !validReportFactID(f.ID) || !validReportFactID(f.ServerID) ||
		!validReportFactText(f.Title, MaxReportFactTitleBytes) ||
		!validReportFactIP(f.SourceIP) || !validReportFactTime(f.CreatedAt) {
		return 0, false
	}
	if _, ok := validEventTypes[f.Type]; !ok {
		return 0, false
	}
	if _, ok := validSeverities[f.Severity]; !ok {
		return 0, false
	}
	return reportWindowFactOverheadBytes + len(f.ID) + len(f.ServerID) + len(f.Type) + len(f.Title) +
		len(f.Severity) + len(f.SourceIP), true
}

func reportChainFactCost(f ReportChainFact) (int, bool) {
	if !validReportFactID(f.ID) || !validReportFactText(f.Title, MaxReportFactTitleBytes) ||
		!validReportFactStage(f.Stage) || !validReportFactIP(f.SrcIP) ||
		f.TotalScore < 0 || f.EventCount < 0 {
		return 0, false
	}
	if f.LastAt != nil && !validReportFactTime(*f.LastAt) {
		return 0, false
	}
	if !validReportFactTime(f.ActivityAt) || f.LastAt != nil && !f.LastAt.Equal(f.ActivityAt) {
		return 0, false
	}
	if _, ok := validSeverities[f.Severity]; !ok {
		return 0, false
	}
	return reportWindowFactOverheadBytes + len(f.ID) + len(f.SrcIP) + len(f.Title) +
		len(f.Stage) + len(f.Severity), true
}

func reportFactStrictlyBefore(previousAt time.Time, previousID string, currentAt time.Time, currentID string) bool {
	if previousAt.After(currentAt) {
		return true
	}
	return previousAt.Equal(currentAt) && previousID > currentID
}

func validReportFactID(value string) bool {
	return value != "" && validReportFactText(value, MaxReportFactIdentifierBytes)
}

func validReportFactText(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value)
}

func validReportFactIP(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > MaxReportFactIPBytes || !utf8.ValidString(value) {
		return false
	}
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.String() == value
}

func validReportFactStage(value string) bool {
	if value == "" || len(value) > MaxReportFactStageBytes || !utf8.ValidString(value) {
		return value == ""
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func validReportFactTime(value time.Time) bool {
	year := value.Year()
	return !value.IsZero() && year >= 1 && year <= 9999
}

// ReportRow 是一条待落库的报告产物(渲染完成的正文 + 元信息)。ServerID 为空 => 落 NULL
// (机构级报告);PeriodFrom/PeriodTo 为报告覆盖的时间窗;Format 为 html|markdown;Kind
// 缺省 security_summary(实现层归一)。storage_ref 列(PDF/对象引用)本期不用,留 NULL。
type ReportRow struct {
	OrgID              string
	ActorUserID        string // manual 必填；scheduled 必须为空
	GenerationSource   string // manual | scheduled
	RequestID          string // manual 必填；scheduled 必须为空
	RequestFingerprint string // manual 必须为 64 字节小写 SHA-256；scheduled 必须为空
	ServerID           string // "" => NULL(机构级)
	Kind               string // security_summary(默认)
	Format             string // html | markdown
	PeriodFrom         time.Time
	PeriodTo           time.Time
	Content            string // 渲染后的正文(HTML 或 Markdown)
}

// ReportRequestLookup 是手工报告重放查询的最小不可变事实。Fingerprint 已包含 actor
// 与规范化参数；数据库仍单独复核 actor 当前 active、未删除且至少 Analyst。
type ReportRequestLookup struct {
	OrgID       string
	ActorUserID string
	RequestID   string
	Fingerprint string
}

// ReportMeta 是报告列表投影(不含正文,便于分页廉价返回)。PeriodFrom/PeriodTo 可空,故用
// *time.Time(NULL => nil,避免前端把零值时间误当真实时间)。
type ReportMeta struct {
	ID         string     `json:"id"`
	ServerID   string     `json:"server_id,omitempty"`
	Kind       string     `json:"kind"`
	Format     string     `json:"format"`
	PeriodFrom *time.Time `json:"period_from,omitempty"`
	PeriodTo   *time.Time `json:"period_to,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

const reportMetadataOverheadBytes = 256

// ValidateReportMeta 把数据库或替代 Store 的 ReportMeta 成功值视为不可信输入。ID 与
// ServerID 必须是 PostgreSQL UUID 文本的规范小写形态；当前产品只生成一种 kind。
func ValidateReportMeta(meta ReportMeta) error {
	if ValidateReportID(meta.ID) != nil ||
		ValidateOptionalReportServerID(meta.ServerID) != nil ||
		ValidateReportKind(meta.Kind) != nil ||
		(meta.Format != ReportFormatHTML && meta.Format != ReportFormatMarkdown) ||
		!validReportMetadataTime(meta.CreatedAt, false) ||
		!validReportMetadataPeriod(meta.PeriodFrom, meta.PeriodTo) {
		return ErrInvalidReportMetadata
	}
	return nil
}

// ValidateReportMetaList 对不可信列表成功值同时施加生效页大小与累计成本预算。任一
// 异常必须整批失败，禁止丢弃坏行后返回看似正常的分页结果。
func ValidateReportMetaList(items []ReportMeta, limit int) error {
	limit = ClampReportListLimit(limit)
	if len(items) > limit {
		return ErrInvalidReportMetadata
	}
	used := 0
	seenIDs := make(map[string]struct{}, len(items))
	for i := range items {
		if ValidateReportMeta(items[i]) != nil {
			return ErrInvalidReportMetadata
		}
		if _, exists := seenIDs[items[i].ID]; exists {
			return ErrInvalidReportMetadata
		}
		if i > 0 && !reportMetaStrictlyBefore(items[i-1], items[i]) {
			return ErrInvalidReportMetadata
		}
		seenIDs[items[i].ID] = struct{}{}
		cost := reportMetadataOverheadBytes + len(items[i].ID) + len(items[i].ServerID) +
			len(items[i].Kind) + len(items[i].Format)
		if cost > MaxReportMetadataBatchBytes-used {
			return ErrInvalidReportMetadata
		}
		used += cost
	}
	return nil
}

// reportMetaStrictlyBefore 验证报告列表声明的稳定倒序：(created_at DESC,id DESC)。
func reportMetaStrictlyBefore(previous, current ReportMeta) bool {
	if previous.CreatedAt.After(current.CreatedAt) {
		return true
	}
	return previous.CreatedAt.Equal(current.CreatedAt) && previous.ID > current.ID
}

// ValidateReportRowMetadata 在 pgx 参数编码前验证待写元数据。零时间对表示 SQL NULL；
// 非零 period 必须成对出现且 From 早于 To。
func ValidateReportRowMetadata(row ReportRow) error {
	if ValidateOptionalReportServerID(row.ServerID) != nil {
		return ErrInvalidReportMetadata
	}
	if ValidateReportKind(row.Kind) != nil ||
		(row.Format != ReportFormatHTML && row.Format != ReportFormatMarkdown) {
		return ErrInvalidReportMetadata
	}
	if (row.GenerationSource == ReportGenerationManual &&
		(!validCanonicalReportUUID(row.RequestID) || !validReportRequestFingerprint(row.RequestFingerprint))) ||
		(row.GenerationSource == ReportGenerationScheduled &&
			(row.RequestID != "" || row.RequestFingerprint != "")) {
		return ErrInvalidReportMetadata
	}
	fromZero, toZero := row.PeriodFrom.IsZero(), row.PeriodTo.IsZero()
	if fromZero != toZero {
		return ErrInvalidReportMetadata
	}
	if !fromZero && (!validReportMetadataTime(row.PeriodFrom, false) ||
		!validReportMetadataTime(row.PeriodTo, false) || !row.PeriodFrom.Before(row.PeriodTo)) {
		return ErrInvalidReportMetadata
	}
	return nil
}

func ValidateReportRequestLookup(lookup ReportRequestLookup) error {
	if !ValidLoginUUID(lookup.OrgID) || !ValidLoginUUID(lookup.ActorUserID) ||
		!validCanonicalReportUUID(lookup.RequestID) ||
		!validReportRequestFingerprint(lookup.Fingerprint) {
		return ErrInvalidReportMetadata
	}
	return nil
}

func validReportRequestFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func validReportMetadataPeriod(from, to *time.Time) bool {
	if from == nil || to == nil {
		return from == nil && to == nil
	}
	return validReportMetadataTime(*from, false) && validReportMetadataTime(*to, false) && from.Before(*to)
}

func validReportMetadataTime(value time.Time, allowZero bool) bool {
	if value.IsZero() {
		return allowZero
	}
	_, err := value.MarshalJSON()
	return err == nil
}

func validCanonicalReportUUID(value string) bool {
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

// StoredReport 是含正文的完整报告(GET /reports/{id} 与生成后回读)。内嵌 ReportMeta 复用
// 其元字段,Content 承载渲染正文。
type StoredReport struct {
	ReportMeta
	Content  string `json:"content"`
	Inserted bool   `json:"-"` // 仅写路径状态；不进入公开报告 JSON
}

// ReportListQuery 过滤/分页报告列表。ServerID/Kind 为可选精确过滤(空 => 不约束)。
// Before+BeforeID 组成 (created_at,id) 复合游标；Offset 只为旧客户端兼容，不能与
// 非零复合游标同时使用。
type ReportListQuery struct {
	OrgID    string
	ServerID string
	Kind     string
	Limit    int // 经 ClampReportListLimit 收束到 [1, MaxReportListLimit];0 => Default
	Offset   int // 负数按 0 处理
	Before   time.Time
	BeforeID string
}

// ValidateReportListPagination 验证 direct Store/Service 调用的分页组合。无游标时 Offset
// 保留既有负数归零语义；复合游标存在时必须完整、可表示且不与非零 Offset 混用。
func ValidateReportListPagination(q ReportListQuery) error {
	if q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validReportMetadataTime(q.Before, false) ||
			!validCanonicalReportUUID(q.BeforeID) || q.Offset != 0)) {
		return ErrInvalidReportMetadata
	}
	return nil
}

// ClampReportListLimit 应用报告列表端点的默认/上限边界。
func ClampReportListLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultReportListLimit
	case n > MaxReportListLimit:
		return MaxReportListLimit
	default:
		return n
	}
}

// ClampReportScan 应用窗口读的默认/上限边界(findings/chains 各自适用)。
func ClampReportScan(n int) int {
	switch {
	case n <= 0:
		return DefaultReportScan
	case n > MaxReportScan:
		return MaxReportScan
	default:
		return n
	}
}

// ReportWriter 原子落一条渲染完成的报告产物及其固定审计事实，并直接返回事务内
// INSERT RETURNING 得到的完整投影；禁止提交后再回读制造“已提交但响应失败”窗口。
type ReportWriter interface {
	SaveReport(ctx context.Context, row ReportRow) (StoredReport, error)
}

// ReportReader 聚合读(窗口内 findings/chains)+ 报告产物读(列表/详情)。窗口读只返回
// Aggregate 使用的有界最小事实，聚合逻辑(直方图/TopN/时间线)在纯函数
// report.Aggregate 里做。
type ReportReader interface {
	// FindingsInWindow 返回 [From,To) 内匹配的 findings,按 created_at 倒序,至多 Limit 行。
	FindingsInWindow(ctx context.Context, q ReportWindowQuery) ([]ReportFindingFact, error)
	// ChainsInWindow 返回 [From,To) 内活跃的攻击链(按 COALESCE(last_at,created_at) 落窗),
	// 倒序,至多 Limit 行。
	ChainsInWindow(ctx context.Context, q ReportWindowQuery) ([]ReportChainFact, error)
	// ListReports 返回 org 下匹配 q 的报告元信息(不含正文),按 (created_at,id) 严格倒序分页。
	ListReports(ctx context.Context, q ReportListQuery) ([]ReportMeta, error)
	// GetReport 返回单条报告(含正文);不存在或不属于该 org => ErrNotFound。
	GetReport(ctx context.Context, orgID, id string) (StoredReport, error)
	// GetReportByRequest 返回同 actor、同规范化参数的原报告；request_id 已绑定其它事实
	// 时返回 ErrReportRequestConflict，不存在返回 ErrNotFound。
	GetReportByRequest(ctx context.Context, lookup ReportRequestLookup) (StoredReport, error)
}

// ReportStore 是聚合读 + 产物读写的并集,单个 *Postgres 即满足。经类型断言取用,不并入
// Store 主并集。
type ReportStore interface {
	ReportReader
	ReportWriter
}
