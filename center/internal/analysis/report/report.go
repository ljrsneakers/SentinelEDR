// Package report 生成 center 侧的结构化安全报告(M3.3 AI 安全报告)。
//
// 设计要点:
//   - 确定性内核:聚合(Aggregate)与渲染(Render)是纯函数,不依赖 AI、不读时钟(时间由
//     调用方传入),给定输入必得同一输出 —— 可完全离线单测,AI 关闭时报告照常生成。
//   - AI 增强叙述:Narrate 复用 analysis/ai 的 Provider(单发 Complete)生成"执行摘要 /
//     关键风险 / 处置建议"三段叙述;provider 为 nil 或调用出错时退化为基于聚合数据的
//     规则化中文/英文叙述(优雅降级,永不因 AI 失败而失败)。
//   - 双语:zh/en 由 Lang 选择,渲染层据此出中文或英文正文。
//   - 存储解耦:聚合源与产物读写都走 storage.ReportStore 窄接口(见 storage/reports.go),
//     底层复用已存在的 reports 表,无需新增迁移。
//
// 文件分工(冻结契约 + 并行实现):
//
//	report.go     —— 本文件:类型定义 + 三个协作纯/半纯函数的冻结签名(我方)。
//	generator.go  —— Generator 编排:窗口读 → Aggregate → Narrate → Render → SaveReport(我方)。
//	aggregate.go  —— func Aggregate(...) ReportData,纯函数(Agent A)。
//	render.go     —— func Render(...) (string, error),纯函数,双语 HTML/Markdown(Agent B)。
//	narrate.go    —— func Narrate(...) Narrative,AI 叙述 + 确定性回退(Agent C)。
package report

import "time"

// Lang 选择报告语言。
type Lang string

const (
	LangZH Lang = "zh"
	LangEN Lang = "en"
)

// NormalizeLang 归一化语言,非法值回落到中文(项目默认面向中文运维)。
func NormalizeLang(l Lang) Lang {
	switch l {
	case LangZH, LangEN:
		return l
	default:
		return LangZH
	}
}

// Format 选择渲染产物格式。
type Format string

const (
	FormatHTML     Format = "html"
	FormatMarkdown Format = "markdown"
)

// NormalizeFormat 归一化格式,非法值回落到 HTML(打印/浏览友好)。
func NormalizeFormat(f Format) Format {
	switch f {
	case FormatHTML, FormatMarkdown:
		return f
	default:
		return FormatHTML
	}
}

// KindSecuritySummary 是默认报告类型(与 reports 表 kind 默认值一致)。
const KindSecuritySummary = "security_summary"

// SeverityOrder 是 severity 从低到高的规范次序,供渲染/排序稳定输出。索引即等级序号。
var SeverityOrder = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank 返回 severity 的等级序号(未知 => -1),用于时间线/链排序的"越危越靠前"。
func SeverityRank(s string) int {
	for i, v := range SeverityOrder {
		if v == s {
			return i
		}
	}
	return -1
}

// Window 是报告覆盖的 [From, To) 时间窗。
type Window struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// ServerCount 是"最受影响服务器"一行:findings 落在该服务器的条数与其中最高 severity。
type ServerCount struct {
	ServerID    string `json:"server_id"`
	Count       int    `json:"count"`
	MaxSeverity string `json:"max_severity"`
}

// EntityCount 是"top 攻击来源"一行:某来源值(IP 等)与其计数。
type EntityCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// ChainSummary 是报告里引用的一条攻击链摘要(取自报告专用最小 chain fact,不含时间线)。
type ChainSummary struct {
	ID         string     `json:"id"`
	Title      string     `json:"title,omitempty"`
	Stage      string     `json:"stage,omitempty"`
	Severity   string     `json:"severity"`
	TotalScore int        `json:"total_score"`
	EventCount int        `json:"event_count"`
	SrcIP      string     `json:"src_ip,omitempty"`
	LastAt     *time.Time `json:"last_at,omitempty"`
}

// TimelineItem 是"关键事件时间线"一项(按 severity 高、时间近取 TopN)。
type TimelineItem struct {
	At       time.Time `json:"at"`
	Severity string    `json:"severity"`
	Type     string    `json:"type"`
	Title    string    `json:"title"`
	ServerID string    `json:"server_id,omitempty"`
}

// ReportData 是聚合后的、与 provider 无关的确定性报告数据 —— 既喂给渲染,也喂给叙述。
// 所有 map 字段渲染时必须先对键排序再输出(禁止直接 range map),以保证产物字节稳定。
type ReportData struct {
	OrgID       string    `json:"org_id"`
	ServerID    string    `json:"server_id,omitempty"` // "" => 机构级
	Window      Window    `json:"window"`
	GeneratedAt time.Time `json:"generated_at"`

	// findings 汇总
	TotalFindings int            `json:"total_findings"`
	BySeverity    map[string]int `json:"by_severity"` // 键取自 SeverityOrder
	ByType        map[string]int `json:"by_type"`     // 键为 event_type_t 值
	TopServers    []ServerCount  `json:"top_servers"`
	TopSourceIPs  []EntityCount  `json:"top_source_ips"`

	// 攻击链汇总
	TotalChains   int            `json:"total_chains"`
	ChainsByStage map[string]int `json:"chains_by_stage"`
	CoveredStages []string       `json:"covered_stages"` // 去重且排序的非空 stage 集合
	TopChains     []ChainSummary `json:"top_chains"`

	// 关键事件时间线(TopN)
	Timeline []TimelineItem `json:"timeline"`

	// 窗口读命中上限 => 报告为部分数据,如实标注(不静默截断)。由 Generator 设置。
	Truncated bool `json:"truncated"`
}

// Narrative 是"叙述层":AI 生成或确定性回退。所有切片字段不得为 nil(空切片而非 null),
// 保证渲染稳定。
type Narrative struct {
	ExecutiveSummary string   `json:"executive_summary"`
	KeyRisks         []string `json:"key_risks"`
	Recommendations  []string `json:"recommendations"`
	Source           string   `json:"source"` // "ai:<provider>" 或 "deterministic"
}

// Report 是装配完成、可渲染/落库的报告(数据 + 叙述 + 元信息)。
type Report struct {
	Kind      string     `json:"kind"`
	Lang      Lang       `json:"lang"`
	Data      ReportData `json:"data"`
	Narrative Narrative  `json:"narrative"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 以下三个协作函数由并行 Agent 在各自文件实现,签名在此冻结。Generator 按此调用;
// 任何 Agent 偏离签名都会在集成期编译失败。请严格照抄签名。
// ─────────────────────────────────────────────────────────────────────────────

// Aggregate(aggregate.go / Agent A)—— 纯函数。把窗口内取出的 findings/chains 聚合成
// ReportData。要求:
//   - 不调用 time.Now()/任何时钟:GeneratedAt 直接置为入参 now;窗口置为入参 w。
//   - 不修改入参切片;对所有 map 的呈现由渲染层排序,但 Aggregate 产出的切片(TopServers/
//     TopSourceIPs/TopChains/Timeline/CoveredStages)必须自身按确定性次序排好(见字段注释):
//       TopServers    : Count desc,平手 ServerID asc;取前 N(建议 N=10)。
//       TopSourceIPs  : Count desc,平手 Value asc;取前 N(建议 N=10)。来源取 chains.SrcIP
//                       与报告最小 finding 投影中已经按固定键优先级冻结的 SourceIP。
//       CoveredStages : 去重、升序的非空 stage 集合(取自 chains.Stage)。
//       TopChains     : TotalScore desc,平手 severity 高者先、再 ID asc;取前 N(建议 N=10)。
//       Timeline      : 由 findings 取 SeverityRank desc、平手 CreatedAt desc;取前 N(建议 N=20)。
//   - BySeverity 包含 SeverityOrder 全部 5 个键(计数为 0 也保留,渲染表格稳定)。
//   - ByType/ChainsByStage 仅含出现过的键。
//   - TotalFindings=len(findings),TotalChains=len(chains)。Truncated 不在此设置(留给 Generator)。
//   - 空输入返回结构完整、切片非 nil(空切片)、map 非 nil 的 ReportData。
//
// 签名(务必照抄):
//   func Aggregate(findings []storage.ReportFindingFact, chains []storage.ReportChainFact, w Window, now time.Time) ReportData

// Render(render.go / Agent B)—— 纯函数。把 Report 渲染为 HTML 或 Markdown 字符串。要求:
//   - format==FormatHTML:输出自带内联 CSS 的独立、可打印 HTML 文档(用 html/template 自动转义,
//     防 XSS);format==FormatMarkdown:输出 GitHub 风格 Markdown(text/template)。
//   - rep.Lang 决定中英文标题/表头/固定文案(zh/en);正文数据同源。
//   - 章节(建议顺序):标题与元信息(period/generated/是否 Truncated)、执行摘要(Narrative)、
//     severity 分布表、类型分布、最受影响服务器、Top 攻击来源、攻击链(CoveredStages + TopChains)、
//     关键事件时间线、关键风险、处置建议、页脚。
//   - 稳定输出:渲染任何 map 前必须把键排成确定次序(severity 用 SeverityOrder,其余按键升序),
//     禁止直接 range map。
//   - 未知 format 返回非 nil error。
//
// 签名(务必照抄):
//   func Render(rep Report, format Format) (string, error)

// Narrate(narrate.go / Agent C)—— 依据聚合数据产出叙述。要求:
//   - provider==nil:直接走确定性回退,基于 data 生成中文(LangZH)或英文(LangEN)的
//     执行摘要 + 关键风险 + 处置建议,Source="deterministic"。
//   - provider!=nil:构造结构化 prompt(把 data 的关键计数/TopN 概要喂入,要求模型只回 JSON:
//     {executive_summary, key_risks:[], recommendations:[]}),调用 provider.Complete;成功解析 =>
//     Source="ai:"+共享边界清洗后的 provider 名;任何错误(网络/身份/解析)=> 回退到确定性叙述(不 panic、不返回 error)。
//   - 返回的 KeyRisks/Recommendations 必须为非 nil 切片;整个过程无副作用、对同一输入确定
//     (确定性分支)。
//
// 签名(务必照抄):
//   func Narrate(ctx context.Context, provider ai.Provider, data ReportData, lang Lang) Narrative
