package report

// narrate.go(Agent C)—— 报告的"叙述层":在确定性聚合数据 ReportData 之上,产出
// 执行摘要 / 关键风险 / 处置建议 三段文字。
//
// 设计要点(与 report.go 冻结契约一致):
//   - 优雅降级:provider 为 nil,或 AI 调用/解析出任何错,一律回退到基于 data 的规则化
//     中/英文叙述(deterministicNarrative),绝不 panic、绝不返回 error —— 报告永不因 AI 失败而失败。
//   - 确定性:回退分支是纯函数,只读 data/lang,给定输入必得同一输出,可完全离线单测。
//   - 稳定切片:KeyRisks/Recommendations 始终为非 nil 切片(空也用 []string{}),让渲染层稳定。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sentineledr/center/internal/analysis/ai"
)

const (
	maxNarrativeResponseBytes = 256 << 10
	maxNarrativePromptBytes   = 96 << 10
	maxExecutiveSummaryBytes  = 4096
	maxNarrativeItems         = 16
	maxNarrativeItemBytes     = 1024
	maxNarrativeStages        = 16
)

// Narrate 依据聚合数据产出叙述。provider 为 nil 走确定性回退;非 nil 时构造结构化 prompt
// 请模型只回 JSON,成功解析则 Source="ai:<provider>",任何失败回退确定性叙述。
func Narrate(ctx context.Context, provider ai.Provider, data ReportData, lang Lang) Narrative {
	lang = NormalizeLang(lang)

	// 无 provider:直接走确定性回退。
	if provider == nil {
		return deterministicNarrative(data, lang)
	}

	// 有 provider:构造 prompt → 调用 → 健壮解析。任一环节失败即回退。
	redactedData := redactNarrateData(data, ai.NewRedactor())
	system, user := buildNarratePrompts(redactedData, lang)
	if len(user) > maxNarrativePromptBytes {
		return deterministicNarrative(data, lang)
	}
	raw, providerInfo, err := ai.CompleteProvider(ctx, provider, system, user)
	if err != nil {
		return deterministicNarrative(data, lang)
	}
	n, ok := parseNarrativeJSON(raw)
	if !ok {
		// 解析失败 / 结果为空 => 回退,Source 标 deterministic(表示最终叙述来自回退)。
		return deterministicNarrative(data, lang)
	}
	n.Source = "ai:" + providerInfo.Name
	return n
}

// redactNarrateData 对会进入模型的事件/攻击链字符串逐字段脱敏并复制切片,
// 既避免行级规则破坏序列化 JSON,也不修改调用方持有的 ReportData。
func redactNarrateData(data ReportData, redactor *ai.Redactor) ReportData {
	redact := func(s string, maxBytes int) string {
		out, _ := redactor.Redact(s)
		return ai.SanitizeModelText(out, maxBytes)
	}

	if len(data.TopServers) > topServersN {
		data.TopServers = data.TopServers[:topServersN]
	}
	data.TopServers = append([]ServerCount(nil), data.TopServers...)
	for i := range data.TopServers {
		data.TopServers[i].ServerID = redact(data.TopServers[i].ServerID, 256)
		data.TopServers[i].MaxSeverity = redact(data.TopServers[i].MaxSeverity, 32)
	}
	if len(data.TopSourceIPs) > topSourceIPsN {
		data.TopSourceIPs = data.TopSourceIPs[:topSourceIPsN]
	}
	data.TopSourceIPs = append([]EntityCount(nil), data.TopSourceIPs...)
	for i := range data.TopSourceIPs {
		data.TopSourceIPs[i].Value = redact(data.TopSourceIPs[i].Value, 64)
	}
	if len(data.CoveredStages) > maxNarrativeStages {
		data.CoveredStages = data.CoveredStages[:maxNarrativeStages]
	}
	data.CoveredStages = append([]string(nil), data.CoveredStages...)
	for i := range data.CoveredStages {
		data.CoveredStages[i] = redact(data.CoveredStages[i], 64)
	}
	if len(data.TopChains) > 5 {
		data.TopChains = data.TopChains[:5]
	}
	data.TopChains = append([]ChainSummary(nil), data.TopChains...)
	for i := range data.TopChains {
		data.TopChains[i].ID = redact(data.TopChains[i].ID, 128)
		data.TopChains[i].Title = redact(data.TopChains[i].Title, 1024)
		data.TopChains[i].Stage = redact(data.TopChains[i].Stage, 64)
		data.TopChains[i].Severity = redact(data.TopChains[i].Severity, 32)
		data.TopChains[i].SrcIP = redact(data.TopChains[i].SrcIP, 64)
	}
	return data
}

// ─────────────────────────────────────────────────────────────────────────────
// AI 分支:prompt 构造与响应解析
// ─────────────────────────────────────────────────────────────────────────────

// narrateInput 是喂给模型的精简数据摘要(只取关键计数与 TopN,避免 prompt 过长)。
type narrateInput struct {
	Window        Window         `json:"window"`
	TotalFindings int            `json:"total_findings"`
	BySeverity    map[string]int `json:"by_severity"`
	TopServers    []ServerCount  `json:"top_servers"`
	TopSourceIPs  []EntityCount  `json:"top_source_ips"`
	TotalChains   int            `json:"total_chains"`
	CoveredStages []string       `json:"covered_stages"`
	TopChains     []ChainSummary `json:"top_chains"`
	Truncated     bool           `json:"truncated"`
}

// buildNarratePrompts 生成 system/user 两段提示:system 约束模型只输出规定形状的 JSON,
// user 携带数据摘要与期望语言。
func buildNarratePrompts(data ReportData, lang Lang) (system, user string) {
	langName := "中文(简体)"
	if lang == LangEN {
		langName = "English"
	}

	system = "你是一名资深安全运营分析师(SOC analyst)。" +
		"请依据用户提供的安全数据摘要,撰写一份简洁、专业、可执行的叙述。" +
		"必须严格只输出一个 JSON 对象,形如:" +
		`{"executive_summary":"...","key_risks":["...","..."],"recommendations":["...","..."]}` +
		"。不要输出任何 JSON 以外的文字,不要使用 Markdown 代码围栏。" +
		"executive_summary 为一到两句概述;key_risks 与 recommendations 为要点数组。" +
		"全部文字使用" + langName + "书写。"

	// user:关键概要序列化为 JSON 摘要,连同期望语言一并喂入。TopChains 截断到前 5 条,控体积。
	in := narrateInput{
		Window:        data.Window,
		TotalFindings: data.TotalFindings,
		BySeverity:    data.BySeverity,
		TopServers:    data.TopServers,
		TopSourceIPs:  data.TopSourceIPs,
		TotalChains:   data.TotalChains,
		CoveredStages: data.CoveredStages,
		TopChains:     capChains(data.TopChains, 5),
		Truncated:     data.Truncated,
	}
	b, _ := json.Marshal(in) // 输入均为可序列化的基础类型,Marshal 不会失败。
	user = "期望语言:" + langName + "\n" +
		"以下是本期安全数据摘要(JSON),请据此撰写叙述并只回 JSON:\n" +
		string(b)
	return system, user
}

// parseNarrativeJSON 健壮解析模型响应:先剥离代码围栏,再截取第一个 '{' 到最后一个 '}' 做
// Unmarshal;executive_summary 为空或 JSON 非法均视为失败。返回的切片保证非 nil。
func parseNarrativeJSON(raw string) (Narrative, bool) {
	if len(raw) > maxNarrativeResponseBytes {
		return Narrative{}, false
	}
	body, ok := extractJSONObject(raw)
	if !ok {
		return Narrative{}, false
	}
	var payload struct {
		ExecutiveSummary string   `json:"executive_summary"`
		KeyRisks         []string `json:"key_risks"`
		Recommendations  []string `json:"recommendations"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return Narrative{}, false
	}
	payload.ExecutiveSummary = ai.SanitizeModelText(payload.ExecutiveSummary, maxExecutiveSummaryBytes)
	if payload.ExecutiveSummary == "" {
		return Narrative{}, false
	}
	return Narrative{
		ExecutiveSummary: payload.ExecutiveSummary,
		KeyRisks:         sanitizeNarrativeItems(payload.KeyRisks),
		Recommendations:  sanitizeNarrativeItems(payload.Recommendations),
	}, true
}

func sanitizeNarrativeItems(items []string) []string {
	if len(items) > maxNarrativeItems {
		items = items[:maxNarrativeItems]
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item = ai.SanitizeModelText(item, maxNarrativeItemBytes); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// extractJSONObject 从原始响应中提取 JSON 对象文本:先剥离 ``` 代码围栏,再取第一个 '{' 到
// 最后一个 '}' 之间的子串。取不到成对花括号则失败。
func extractJSONObject(raw string) (string, bool) {
	s := stripCodeFences(raw)
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < 0 || end < start {
		return "", false
	}
	return s[start : end+1], true
}

// stripCodeFences 去掉整体被 ```...``` 包裹时的代码围栏(支持 ```json 等语言标记)。
// 未以围栏开头则原样返回。
func stripCodeFences(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	// 去掉首行围栏(``` 或 ```json 等)。
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	} else {
		return s
	}
	// 去掉结尾围栏。
	if j := strings.LastIndex(s, "```"); j >= 0 {
		s = s[:j]
	}
	return strings.TrimSpace(s)
}

// ─────────────────────────────────────────────────────────────────────────────
// 确定性回退:纯函数,只读 data/lang
// ─────────────────────────────────────────────────────────────────────────────

// deterministicNarrative 基于聚合数据生成规则化中/英文叙述。同一输入必得同一输出。
func deterministicNarrative(data ReportData, lang Lang) Narrative {
	return Narrative{
		ExecutiveSummary: executiveSummary(data, lang),
		KeyRisks:         keyRisks(data, lang),
		Recommendations:  recommendations(data, lang),
		Source:           "deterministic",
	}
}

// executiveSummary 拼装一两句概述,计数取自 data 的真实字段。
func executiveSummary(data ReportData, lang Lang) string {
	high := data.BySeverity["high"]
	crit := data.BySeverity["critical"]
	stages := len(data.CoveredStages)

	var s string
	if lang == LangEN {
		s = fmt.Sprintf(
			"During this reporting window, %d alert(s) were generated (%d high, %d critical); "+
				"%d attack chain(s) were reconstructed, covering %d stage(s).",
			data.TotalFindings, high, crit, data.TotalChains, stages)
		if data.Truncated {
			s += " Data hit the scan cap, so this report is partial."
		}
		return s
	}
	s = fmt.Sprintf(
		"本期(时间窗内)共产生 %d 条告警,其中高危 %d 条、严重 %d 条;重建攻击链 %d 条,覆盖 %d 个阶段。",
		data.TotalFindings, high, crit, data.TotalChains, stages)
	if data.Truncated {
		s += "(数据命中扫描上限,本报告为部分数据。)"
	}
	return s
}

// keyRisks 从 data 派生有序风险要点:severity 分布(高→低)、Top 攻击来源、得分最高攻击链、
// 最受影响服务器、以及截断提示。返回非 nil 切片。
func keyRisks(data ReportData, lang Lang) []string {
	risks := []string{}
	en := lang == LangEN

	// severity 分布:按 SeverityOrder 从高到低列出非零项。
	sevParts := []string{}
	for i := len(SeverityOrder) - 1; i >= 0; i-- {
		s := SeverityOrder[i]
		if c := data.BySeverity[s]; c > 0 {
			sevParts = append(sevParts, fmt.Sprintf("%s %d", severityLabel(s, lang), c))
		}
	}
	if len(sevParts) > 0 {
		if en {
			risks = append(risks, "Alerts by severity: "+strings.Join(sevParts, ", ")+".")
		} else {
			risks = append(risks, "告警按危险级分布:"+strings.Join(sevParts, "、")+"。")
		}
	}

	// Top 攻击来源(前 3)。
	if len(data.TopSourceIPs) > 0 {
		parts := []string{}
		for _, e := range capEntities(data.TopSourceIPs, 3) {
			if en {
				parts = append(parts, fmt.Sprintf("%s (%d hits)", e.Value, e.Count))
			} else {
				parts = append(parts, fmt.Sprintf("%s(%d 次)", e.Value, e.Count))
			}
		}
		if en {
			risks = append(risks, "Top attack sources: "+strings.Join(parts, ", ")+".")
		} else {
			risks = append(risks, "主要攻击来源:"+strings.Join(parts, "、")+"。")
		}
	}

	// 得分最高攻击链(TopChains 已按 TotalScore desc 排序,取首个)。
	if len(data.TopChains) > 0 {
		top := data.TopChains[0]
		title := chainTitle(top)
		if en {
			risks = append(risks, fmt.Sprintf(
				"Highest-scoring attack chain: %s (score %d, %s).",
				title, top.TotalScore, severityLabel(top.Severity, lang)))
		} else {
			risks = append(risks, fmt.Sprintf(
				"得分最高攻击链:%s(得分 %d,%s级)。",
				title, top.TotalScore, severityLabel(top.Severity, lang)))
		}
	}

	// 最受影响服务器(TopServers 已按 Count desc 排序,取首个)。
	if len(data.TopServers) > 0 {
		sv := data.TopServers[0]
		if en {
			risks = append(risks, fmt.Sprintf(
				"Most affected server: %s (%d alerts, max %s).",
				sv.ServerID, sv.Count, severityLabel(sv.MaxSeverity, lang)))
		} else {
			risks = append(risks, fmt.Sprintf(
				"最受影响服务器:%s(%d 条告警,最高 %s级)。",
				sv.ServerID, sv.Count, severityLabel(sv.MaxSeverity, lang)))
		}
	}

	// 截断提示。
	if data.Truncated {
		if en {
			risks = append(risks, "Scan cap reached; findings/chains may be under-counted.")
		} else {
			risks = append(risks, "数据命中扫描上限,本报告仅为部分数据,实际风险可能被低估。")
		}
	}

	// 无任何要点(空窗口)时给出明确结论,避免空叙述。
	if len(risks) == 0 {
		if en {
			risks = append(risks, "No significant alerts or attack chains in this window.")
		} else {
			risks = append(risks, "本时间窗内未发现显著告警或攻击链。")
		}
	}
	return risks
}

// recommendations 给出与风险对应的规则化处置建议。返回非 nil 切片。
func recommendations(data ReportData, lang Lang) []string {
	recs := []string{}
	en := lang == LangEN

	// 封禁 Top 来源 IP。
	if len(data.TopSourceIPs) > 0 {
		top := data.TopSourceIPs[0]
		if en {
			recs = append(recs, fmt.Sprintf(
				"Block the top source IP (e.g. %s) and review its access history.", top.Value))
		} else {
			recs = append(recs, fmt.Sprintf(
				"及时封禁 Top 来源 IP(如 %s),并核查其历史访问记录。", top.Value))
		}
	}

	// 排查高危/严重 finding 所涉服务器。
	if data.BySeverity["high"] > 0 || data.BySeverity["critical"] > 0 {
		if en {
			recs = append(recs, "Prioritise investigation of servers involved in high/critical findings; isolate affected hosts and preserve forensic evidence.")
		} else {
			recs = append(recs, "优先排查高危/严重 finding 所涉服务器,隔离受影响主机并留存取证。")
		}
	}

	// 复核得分最高攻击链的处置状态。
	if len(data.TopChains) > 0 {
		title := chainTitle(data.TopChains[0])
		if en {
			recs = append(recs, fmt.Sprintf(
				"Review the disposition status of attack chain %q and confirm the intrusion is contained.", title))
		} else {
			recs = append(recs, fmt.Sprintf(
				"复核攻击链《%s》的处置状态,确认相关入侵是否已被阻断。", title))
		}
	}

	// 截断时建议重跑取全量。
	if data.Truncated {
		if en {
			recs = append(recs, "Re-run with a narrower window or a higher scan cap to obtain complete data.")
		} else {
			recs = append(recs, "收窄报告时间窗或提高扫描上限后重跑,以获取完整数据。")
		}
	}

	// 兜底建议,保证非空。
	if len(recs) == 0 {
		if en {
			recs = append(recs, "Maintain current monitoring and baselines; periodically review detection rules.")
		} else {
			recs = append(recs, "维持现有监控与基线,定期复盘告警规则的有效性。")
		}
	}
	return recs
}

// ─────────────────────────────────────────────────────────────────────────────
// 小工具
// ─────────────────────────────────────────────────────────────────────────────

// severityLabel 返回 severity 的本地化标签(未知值原样返回)。
func severityLabel(s string, lang Lang) string {
	if lang == LangEN {
		switch s {
		case "info", "low", "medium", "high", "critical":
			return s
		}
		return s
	}
	switch s {
	case "info":
		return "信息"
	case "low":
		return "低危"
	case "medium":
		return "中危"
	case "high":
		return "高危"
	case "critical":
		return "严重"
	}
	return s
}

// chainTitle 取攻击链展示名:优先 Title,缺失则回落到 ID。
func chainTitle(c ChainSummary) string {
	if strings.TrimSpace(c.Title) != "" {
		return c.Title
	}
	return c.ID
}

// capChains 取前 n 条攻击链(不改动入参)。
func capChains(list []ChainSummary, n int) []ChainSummary {
	if len(list) > n {
		return list[:n]
	}
	return list
}

// capEntities 取前 n 条来源(不改动入参)。
func capEntities(list []EntityCount, n int) []EntityCount {
	if len(list) > n {
		return list[:n]
	}
	return list
}
