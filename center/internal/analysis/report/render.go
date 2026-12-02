package report

// render.go —— Render(render.go / Agent B):把装配好的 Report 渲染成双语 HTML 或 Markdown。
//
// 设计与 report.go 的"确定性内核"一致:
//   - 纯函数、不读时钟(时间取自 Report 里已固定的值),同一输入必得同一字节输出。
//   - 所有 map(BySeverity / ByType / ChainsByStage)在 Render 里先摊平成"已排序的 []kvRow"
//     再喂模板(severity 用 SeverityOrder,其余按键升序),绝不在模板里直接 range map。
//   - HTML 走 html/template(上下文感知自动转义,防 XSS);Markdown 走 text/template。
//   - 视图模型(reportView)集中承担"排序 + 本地化 + 时间格式化",模板只负责摆放,尽量简单。
//   - 仅用标准库。

import (
	"bytes"
	"fmt"
	htmltmpl "html/template"
	"sort"
	"strings"
	texttmpl "text/template"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// timeLayout 是报告里所有时间的展示格式。直接对传入的时间值做 Format —— 时区是时间值自身的
// 一部分,故渲染确定、可离线复现(不依赖运行环境时区)。
const timeLayout = "2006-01-02 15:04:05 MST"

// Render 把 Report 渲染为 HTML 或 Markdown 字符串。未知 format 返回非 nil error。
func Render(rep Report, format Format) (string, error) {
	switch format {
	case FormatHTML, FormatMarkdown:
		return renderTemplate(buildView(rep), format)
	default:
		// 注意:此处刻意不做 NormalizeFormat 兜底 —— 契约要求未知格式如实报错。
		return "", fmt.Errorf("report: unknown format %q", format)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 视图模型:把 Report 摊平成已排序、已本地化、时间已格式化的结构,喂给模板。
// ─────────────────────────────────────────────────────────────────────────────

// kvRow 是"键 -> 计数"的一行,用于把 map 摊平成确定次序的切片后再渲染。
type kvRow struct {
	Key string
	N   int
}

// chainView 是攻击链的一行视图(时间已格式化为字符串,LastAt 为空指针时置空串)。
type chainView struct {
	ID         string
	Title      string
	Stage      string
	Severity   string
	TotalScore int
	EventCount int
	SrcIP      string
	LastAt     string
}

// timelineView 是时间线的一行视图(时间已格式化)。
type timelineView struct {
	At       string
	Severity string
	Type     string
	Title    string
	ServerID string
}

// reportView 是渲染用的完整视图模型;所有字段导出以便模板访问。
type reportView struct {
	L        labels // 本地化文案
	LangCode string // html lang 属性("zh"/"en")

	// 元信息
	Kind        string
	Scope       string // 服务器级显示 ServerID,机构级显示本地化"机构级"
	PeriodFrom  string
	PeriodTo    string
	GeneratedAt string
	Truncated   bool

	TotalFindings int
	TotalChains   int

	ExecutiveSummary string
	BySeverity       []kvRow
	ByType           []kvRow
	TopServers       []ServerCount
	TopSourceIPs     []EntityCount
	CoveredStages    []string
	ChainsByStage    []kvRow
	TopChains        []chainView
	Timeline         []timelineView
	KeyRisks         []string
	Recommendations  []string
	SourceLabel      string // 页脚:叙述来源(AI / 确定性回退)
}

// buildView 把 rep 摊平成 reportView:集中完成语言归一、map 排序、时间格式化、来源标注。
func buildView(rep Report) reportView {
	lang := NormalizeLang(rep.Lang)
	L := labelsFor(lang)
	d := rep.Data
	n := rep.Narrative

	// 范围:服务器级显示 ServerID,机构级(ServerID 为空)显示本地化文案。
	scope := d.ServerID
	if scope == "" {
		scope = L.ScopeOrg
	}

	// 攻击链:格式化 LastAt(nil => 空串)。
	chains := make([]chainView, 0, len(d.TopChains))
	for _, c := range d.TopChains {
		last := ""
		if c.LastAt != nil {
			last = fmtTime(*c.LastAt)
		}
		chains = append(chains, chainView{
			ID:         c.ID,
			Title:      c.Title,
			Stage:      c.Stage,
			Severity:   c.Severity,
			TotalScore: c.TotalScore,
			EventCount: c.EventCount,
			SrcIP:      c.SrcIP,
			LastAt:     last,
		})
	}

	// 时间线:格式化 At。
	timeline := make([]timelineView, 0, len(d.Timeline))
	for _, it := range d.Timeline {
		timeline = append(timeline, timelineView{
			At:       fmtTime(it.At),
			Severity: it.Severity,
			Type:     it.Type,
			Title:    it.Title,
			ServerID: it.ServerID,
		})
	}

	// 叙述来源标注:优雅解释 "ai:<provider>" / "deterministic",原始值一并附上。
	sourceLabel := n.Source
	switch {
	case strings.HasPrefix(n.Source, "ai:"):
		sourceLabel = L.SourceAI + " (" + n.Source + ")"
	case n.Source == "deterministic":
		sourceLabel = L.SourceDeterministic
	case n.Source == "":
		sourceLabel = L.None
	}

	return reportView{
		L:                L,
		LangCode:         string(lang),
		Kind:             rep.Kind,
		Scope:            scope,
		PeriodFrom:       fmtTime(d.Window.From),
		PeriodTo:         fmtTime(d.Window.To),
		GeneratedAt:      fmtTime(d.GeneratedAt),
		Truncated:        d.Truncated,
		TotalFindings:    d.TotalFindings,
		TotalChains:      d.TotalChains,
		ExecutiveSummary: n.ExecutiveSummary,
		BySeverity:       severityRows(d.BySeverity), // 固定 5 行,SeverityOrder 次序
		ByType:           sortedRows(d.ByType),       // 键升序
		TopServers:       d.TopServers,               // Aggregate 已按确定次序排好
		TopSourceIPs:     d.TopSourceIPs,             // 同上
		CoveredStages:    d.CoveredStages,            // Aggregate 已去重升序
		ChainsByStage:    sortedRows(d.ChainsByStage),
		TopChains:        chains,
		Timeline:         timeline,
		KeyRisks:         n.KeyRisks,
		Recommendations:  n.Recommendations,
		SourceLabel:      sourceLabel,
	}
}

// severityRows 按 SeverityOrder 的固定次序展开 severity 分布(缺键计 0,保证表格稳定 5 行)。
func severityRows(m map[string]int) []kvRow {
	rows := make([]kvRow, 0, len(SeverityOrder))
	for _, s := range SeverityOrder {
		rows = append(rows, kvRow{Key: s, N: m[s]})
	}
	return rows
}

// sortedRows 把任意 map[string]int 摊平成"键升序"的 []kvRow(禁止在模板里直接 range map)。
func sortedRows(m map[string]int) []kvRow {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]kvRow, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, kvRow{Key: k, N: m[k]})
	}
	return rows
}

// fmtTime 格式化时间;零值时间照常格式化(不 panic),便于空数据也能渲染。
func fmtTime(t time.Time) string {
	return t.Format(timeLayout)
}

// mdCell 转义 Markdown 表格单元格里会破坏表格结构的字符(竖线、换行)。
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// renderTemplate 依 format 选模板执行。HTML 用 html/template(自动转义),Markdown 用 text/template。
func renderTemplate(v reportView, format Format) (string, error) {
	var buf boundedReportBuffer
	if format == FormatHTML {
		t, err := htmltmpl.New("report").Parse(htmlTemplate)
		if err != nil {
			return "", fmt.Errorf("report: parse html template: %w", err)
		}
		if err := t.Execute(&buf, v); err != nil {
			return "", fmt.Errorf("report: execute html template: %w", err)
		}
		return validatedRenderedContent(&buf)
	}
	// Markdown
	t, err := texttmpl.New("report").Funcs(texttmpl.FuncMap{
		"mdCell": mdCell,
		"add1":   func(i int) int { return i + 1 },
	}).Parse(markdownTemplate)
	if err != nil {
		return "", fmt.Errorf("report: parse markdown template: %w", err)
	}
	if err := t.Execute(&buf, v); err != nil {
		return "", fmt.Errorf("report: execute markdown template: %w", err)
	}
	return validatedRenderedContent(&buf)
}

// boundedReportBuffer 在模板写入时即截断资源成本，而不是先让 bytes.Buffer 无界增长后
// 再检查长度。失败的缓冲永不返回给调用方，因此不存在半份报告被保存或响应的路径。
type boundedReportBuffer struct {
	bytes.Buffer
}

func (b *boundedReportBuffer) Write(p []byte) (int, error) {
	remaining := storage.MaxReportContentBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, storage.ErrInvalidReportContent
	}
	return b.Buffer.Write(p)
}

func validatedRenderedContent(buf *boundedReportBuffer) (string, error) {
	content := buf.String()
	if err := storage.ValidateReportContent(content); err != nil {
		return "", fmt.Errorf("report: render content: %w", err)
	}
	return content, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// 本地化文案:一个 labels 结构 + 中/英两份常量,按 Lang 选一份。模板只读 .L.XXX。
// ─────────────────────────────────────────────────────────────────────────────

type labels struct {
	DocTitle        string
	MetaReportType  string
	MetaScope       string
	MetaPeriod      string
	MetaGeneratedAt string
	ScopeOrg        string
	TotalFindings   string
	TotalChains     string
	PartialNotice   string

	SecExecutiveSummary string
	SecSeverity         string
	SecType             string
	SecTopServers       string
	SecTopSources       string
	SecChains           string
	SecTimeline         string
	SecKeyRisks         string
	SecRecommendations  string

	ChainsByStageTitle string
	TopChainsTitle     string
	CoveredStages      string

	HdrSeverity    string
	HdrCount       string
	HdrType        string
	HdrStage       string
	HdrServer      string
	HdrMaxSeverity string
	HdrSource      string
	HdrChainID     string
	HdrTitle       string
	HdrScore       string
	HdrEvents      string
	HdrSrcIP       string
	HdrLastSeen    string
	HdrTime        string

	None                string
	FooterGeneratedBy   string
	NarrativeSource     string
	SourceAI            string
	SourceDeterministic string
}

// labelsFor 依语言返回文案集合(NormalizeLang 之后只会是 zh/en)。
func labelsFor(lang Lang) labels {
	if lang == LangEN {
		return enLabels
	}
	return zhLabels
}

var zhLabels = labels{
	DocTitle:        "SentinelEDR 安全分析报告",
	MetaReportType:  "报告类型",
	MetaScope:       "范围",
	MetaPeriod:      "时间窗",
	MetaGeneratedAt: "生成时间",
	ScopeOrg:        "机构级(全部服务器)",
	TotalFindings:   "威胁事件总数",
	TotalChains:     "攻击链总数",
	PartialNotice:   "注意:本报告为部分数据(命中扫描上限,内容已截断)。",

	SecExecutiveSummary: "执行摘要",
	SecSeverity:         "严重级别分布",
	SecType:             "事件类型分布",
	SecTopServers:       "最受影响服务器",
	SecTopSources:       "Top 攻击来源",
	SecChains:           "攻击链分析",
	SecTimeline:         "关键事件时间线",
	SecKeyRisks:         "关键风险",
	SecRecommendations:  "处置建议",

	ChainsByStageTitle: "各阶段攻击链数量",
	TopChainsTitle:     "重点攻击链",
	CoveredStages:      "覆盖的攻击阶段",

	HdrSeverity:    "严重级别",
	HdrCount:       "数量",
	HdrType:        "事件类型",
	HdrStage:       "阶段",
	HdrServer:      "服务器",
	HdrMaxSeverity: "最高级别",
	HdrSource:      "来源",
	HdrChainID:     "链 ID",
	HdrTitle:       "标题",
	HdrScore:       "评分",
	HdrEvents:      "事件数",
	HdrSrcIP:       "来源 IP",
	HdrLastSeen:    "最近活动",
	HdrTime:        "时间",

	None:                "无",
	FooterGeneratedBy:   "本报告由 SentinelEDR 自动生成",
	NarrativeSource:     "叙述来源",
	SourceAI:            "AI 生成",
	SourceDeterministic: "确定性回退(未使用 AI)",
}

var enLabels = labels{
	DocTitle:        "SentinelEDR Security Analysis Report",
	MetaReportType:  "Report Type",
	MetaScope:       "Scope",
	MetaPeriod:      "Period",
	MetaGeneratedAt: "Generated At",
	ScopeOrg:        "Organization-wide (all servers)",
	TotalFindings:   "Total Findings",
	TotalChains:     "Total Attack Chains",
	PartialNotice:   "Notice: this report contains partial data (scan cap reached, content truncated).",

	SecExecutiveSummary: "Executive Summary",
	SecSeverity:         "Severity Distribution",
	SecType:             "Event Type Distribution",
	SecTopServers:       "Most Affected Servers",
	SecTopSources:       "Top Attack Sources",
	SecChains:           "Attack Chain Analysis",
	SecTimeline:         "Key Event Timeline",
	SecKeyRisks:         "Key Risks",
	SecRecommendations:  "Recommendations",

	ChainsByStageTitle: "Chains by Stage",
	TopChainsTitle:     "Top Attack Chains",
	CoveredStages:      "Covered Attack Stages",

	HdrSeverity:    "Severity",
	HdrCount:       "Count",
	HdrType:        "Event Type",
	HdrStage:       "Stage",
	HdrServer:      "Server",
	HdrMaxSeverity: "Max Severity",
	HdrSource:      "Source",
	HdrChainID:     "Chain ID",
	HdrTitle:       "Title",
	HdrScore:       "Score",
	HdrEvents:      "Events",
	HdrSrcIP:       "Source IP",
	HdrLastSeen:    "Last Seen",
	HdrTime:        "Time",

	None:                "none",
	FooterGeneratedBy:   "Generated automatically by SentinelEDR",
	NarrativeSource:     "Narrative Source",
	SourceAI:            "AI-generated",
	SourceDeterministic: "deterministic fallback (no AI)",
}

// ─────────────────────────────────────────────────────────────────────────────
// 模板常量。HTML:自带内联 CSS 的独立可打印文档(html/template 自动转义)。
//            Markdown:GitHub 风格(text/template + mdCell 转义表格单元格)。
// ─────────────────────────────────────────────────────────────────────────────

const htmlTemplate = `<!DOCTYPE html>
<html lang="{{.LangCode}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.L.DocTitle}}</title>
<style>
  :root {
    --fg: #1a1f2b; --muted: #5b6472; --line: #e2e6ec; --bg: #ffffff;
    --accent: #2b4c7e; --head-bg: #f5f7fa;
    --warn-bg: #fff4e5; --warn-fg: #8a4b00; --warn-line: #f0c27b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 32px; background: var(--bg); color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
      "Microsoft YaHei", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.55; font-size: 14px;
  }
  .wrap { max-width: 960px; margin: 0 auto; }
  h1 { font-size: 24px; margin: 0 0 6px; color: var(--accent); }
  h2 { font-size: 17px; margin: 28px 0 10px; padding-bottom: 6px; border-bottom: 2px solid var(--line); }
  h3 { font-size: 15px; margin: 18px 0 6px; color: var(--muted); }
  .meta { color: var(--muted); font-size: 13px; margin: 2px 0; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 13px; }
  th, td { text-align: left; padding: 6px 10px; border: 1px solid var(--line); vertical-align: top; }
  th { background: var(--head-bg); font-weight: 600; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  .prose { white-space: pre-wrap; margin: 6px 0; }
  ul, ol { margin: 6px 0; padding-left: 22px; }
  li { margin: 2px 0; }
  .badge { display: inline-block; padding: 1px 8px; margin: 2px 4px 2px 0; border: 1px solid var(--line); border-radius: 10px; background: var(--head-bg); font-size: 12px; }
  .partial { background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-line); padding: 8px 12px; border-radius: 6px; margin: 12px 0; font-weight: 600; }
  .none { color: var(--muted); font-style: italic; margin: 6px 0; }
  footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
  @media print { body { padding: 0; } .wrap { max-width: none; } h2, h3 { break-after: avoid; } }
</style>
</head>
<body>
<main class="wrap">
<header>
<h1>{{.L.DocTitle}}</h1>
<p class="meta">{{.L.MetaReportType}}: {{.Kind}} · {{.L.MetaScope}}: {{.Scope}}</p>
<p class="meta">{{.L.MetaPeriod}}: {{.PeriodFrom}} ~ {{.PeriodTo}}</p>
<p class="meta">{{.L.MetaGeneratedAt}}: {{.GeneratedAt}}</p>
<p class="meta">{{.L.TotalFindings}}: {{.TotalFindings}} · {{.L.TotalChains}}: {{.TotalChains}}</p>
{{if .Truncated}}<div class="partial">{{.L.PartialNotice}}</div>{{end}}
</header>

<section>
<h2>{{.L.SecExecutiveSummary}}</h2>
{{if .ExecutiveSummary}}<p class="prose">{{.ExecutiveSummary}}</p>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecSeverity}}</h2>
<table>
<thead><tr><th>{{.L.HdrSeverity}}</th><th class="num">{{.L.HdrCount}}</th></tr></thead>
<tbody>
{{range .BySeverity}}<tr><td>{{.Key}}</td><td class="num">{{.N}}</td></tr>
{{end}}</tbody>
</table>
</section>

<section>
<h2>{{.L.SecType}}</h2>
{{if .ByType}}<table>
<thead><tr><th>{{.L.HdrType}}</th><th class="num">{{.L.HdrCount}}</th></tr></thead>
<tbody>
{{range .ByType}}<tr><td>{{.Key}}</td><td class="num">{{.N}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecTopServers}}</h2>
{{if .TopServers}}<table>
<thead><tr><th>{{.L.HdrServer}}</th><th class="num">{{.L.HdrCount}}</th><th>{{.L.HdrMaxSeverity}}</th></tr></thead>
<tbody>
{{range .TopServers}}<tr><td>{{.ServerID}}</td><td class="num">{{.Count}}</td><td>{{.MaxSeverity}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecTopSources}}</h2>
{{if .TopSourceIPs}}<table>
<thead><tr><th>{{.L.HdrSource}}</th><th class="num">{{.L.HdrCount}}</th></tr></thead>
<tbody>
{{range .TopSourceIPs}}<tr><td>{{.Value}}</td><td class="num">{{.Count}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecChains}}</h2>
<p class="meta">{{.L.TotalChains}}: {{.TotalChains}}</p>
<p><strong>{{.L.CoveredStages}}:</strong> {{if .CoveredStages}}{{range .CoveredStages}}<span class="badge">{{.}}</span>{{end}}{{else}}<span class="none">{{.L.None}}</span>{{end}}</p>
<h3>{{.L.ChainsByStageTitle}}</h3>
{{if .ChainsByStage}}<table>
<thead><tr><th>{{.L.HdrStage}}</th><th class="num">{{.L.HdrCount}}</th></tr></thead>
<tbody>
{{range .ChainsByStage}}<tr><td>{{.Key}}</td><td class="num">{{.N}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
<h3>{{.L.TopChainsTitle}}</h3>
{{if .TopChains}}<table>
<thead><tr><th>{{.L.HdrChainID}}</th><th>{{.L.HdrTitle}}</th><th>{{.L.HdrStage}}</th><th>{{.L.HdrSeverity}}</th><th class="num">{{.L.HdrScore}}</th><th class="num">{{.L.HdrEvents}}</th><th>{{.L.HdrSrcIP}}</th><th>{{.L.HdrLastSeen}}</th></tr></thead>
<tbody>
{{range .TopChains}}<tr><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.Stage}}</td><td>{{.Severity}}</td><td class="num">{{.TotalScore}}</td><td class="num">{{.EventCount}}</td><td>{{.SrcIP}}</td><td>{{.LastAt}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecTimeline}}</h2>
{{if .Timeline}}<table>
<thead><tr><th>{{.L.HdrTime}}</th><th>{{.L.HdrSeverity}}</th><th>{{.L.HdrType}}</th><th>{{.L.HdrTitle}}</th><th>{{.L.HdrServer}}</th></tr></thead>
<tbody>
{{range .Timeline}}<tr><td>{{.At}}</td><td>{{.Severity}}</td><td>{{.Type}}</td><td>{{.Title}}</td><td>{{.ServerID}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecKeyRisks}}</h2>
{{if .KeyRisks}}<ul>{{range .KeyRisks}}<li>{{.}}</li>{{end}}</ul>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<section>
<h2>{{.L.SecRecommendations}}</h2>
{{if .Recommendations}}<ol>{{range .Recommendations}}<li>{{.}}</li>{{end}}</ol>{{else}}<p class="none">{{.L.None}}</p>{{end}}
</section>

<footer>
{{.L.FooterGeneratedBy}} · {{.L.NarrativeSource}}: {{.SourceLabel}}
</footer>
</main>
</body>
</html>
`

const markdownTemplate = `# {{.L.DocTitle}}

- **{{.L.MetaReportType}}:** {{.Kind}}
- **{{.L.MetaScope}}:** {{.Scope}}
- **{{.L.MetaPeriod}}:** {{.PeriodFrom}} ~ {{.PeriodTo}}
- **{{.L.MetaGeneratedAt}}:** {{.GeneratedAt}}
- **{{.L.TotalFindings}}:** {{.TotalFindings}}
- **{{.L.TotalChains}}:** {{.TotalChains}}
{{if .Truncated}}
> **{{.L.PartialNotice}}**
{{end}}
## {{.L.SecExecutiveSummary}}

{{if .ExecutiveSummary}}{{.ExecutiveSummary}}{{else}}_{{.L.None}}_{{end}}

## {{.L.SecSeverity}}

| {{.L.HdrSeverity}} | {{.L.HdrCount}} |
| --- | --- |
{{range .BySeverity}}| {{mdCell .Key}} | {{.N}} |
{{end}}
## {{.L.SecType}}

{{if .ByType}}| {{.L.HdrType}} | {{.L.HdrCount}} |
| --- | --- |
{{range .ByType}}| {{mdCell .Key}} | {{.N}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecTopServers}}

{{if .TopServers}}| {{.L.HdrServer}} | {{.L.HdrCount}} | {{.L.HdrMaxSeverity}} |
| --- | --- | --- |
{{range .TopServers}}| {{mdCell .ServerID}} | {{.Count}} | {{mdCell .MaxSeverity}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecTopSources}}

{{if .TopSourceIPs}}| {{.L.HdrSource}} | {{.L.HdrCount}} |
| --- | --- |
{{range .TopSourceIPs}}| {{mdCell .Value}} | {{.Count}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecChains}}

**{{.L.TotalChains}}:** {{.TotalChains}}

**{{.L.CoveredStages}}:** {{if .CoveredStages}}{{range $i, $s := .CoveredStages}}{{if $i}}, {{end}}{{mdCell $s}}{{end}}{{else}}_{{.L.None}}_{{end}}

### {{.L.ChainsByStageTitle}}

{{if .ChainsByStage}}| {{.L.HdrStage}} | {{.L.HdrCount}} |
| --- | --- |
{{range .ChainsByStage}}| {{mdCell .Key}} | {{.N}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
### {{.L.TopChainsTitle}}

{{if .TopChains}}| {{.L.HdrChainID}} | {{.L.HdrTitle}} | {{.L.HdrStage}} | {{.L.HdrSeverity}} | {{.L.HdrScore}} | {{.L.HdrEvents}} | {{.L.HdrSrcIP}} | {{.L.HdrLastSeen}} |
| --- | --- | --- | --- | --- | --- | --- | --- |
{{range .TopChains}}| {{mdCell .ID}} | {{mdCell .Title}} | {{mdCell .Stage}} | {{mdCell .Severity}} | {{.TotalScore}} | {{.EventCount}} | {{mdCell .SrcIP}} | {{mdCell .LastAt}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecTimeline}}

{{if .Timeline}}| {{.L.HdrTime}} | {{.L.HdrSeverity}} | {{.L.HdrType}} | {{.L.HdrTitle}} | {{.L.HdrServer}} |
| --- | --- | --- | --- | --- |
{{range .Timeline}}| {{mdCell .At}} | {{mdCell .Severity}} | {{mdCell .Type}} | {{mdCell .Title}} | {{mdCell .ServerID}} |
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecKeyRisks}}

{{if .KeyRisks}}{{range .KeyRisks}}- {{.}}
{{end}}{{else}}_{{.L.None}}_
{{end}}
## {{.L.SecRecommendations}}

{{if .Recommendations}}{{range $i, $r := .Recommendations}}{{add1 $i}}. {{$r}}
{{end}}{{else}}_{{.L.None}}_
{{end}}
---

{{.L.FooterGeneratedBy}} · {{.L.NarrativeSource}}: {{.SourceLabel}}
`
