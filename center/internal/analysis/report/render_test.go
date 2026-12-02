package report

// render_test.go —— 纯 stdlib testing,覆盖渲染层的语言、章节、XSS 转义、截断标注、
// 未知格式报错、空数据健壮性与确定性。不依赖 Go 工具链以外的任何东西。

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

func TestBoundedReportBufferExactLimit(t *testing.T) {
	var buf boundedReportBuffer
	payload := make([]byte, storage.MaxReportContentBytes)
	if n, err := buf.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("exact-limit write = n:%d err:%v", n, err)
	}
	if n, err := buf.Write([]byte{'x'}); !errors.Is(err, storage.ErrInvalidReportContent) || n != 0 {
		t.Fatalf("limit+1 write = n:%d err:%v, want fixed rejection", n, err)
	}
	if buf.Len() != storage.MaxReportContentBytes {
		t.Fatalf("buffer len = %d, want %d", buf.Len(), storage.MaxReportContentBytes)
	}
}

func TestRenderRejectsOversizedOutputWithoutPartialResult(t *testing.T) {
	for _, format := range []Format{FormatHTML, FormatMarkdown} {
		t.Run(string(format), func(t *testing.T) {
			rep := sampleReport(LangZH)
			rep.Narrative.ExecutiveSummary = strings.Repeat("x", storage.MaxReportContentBytes)
			out, err := Render(rep, format)
			if !errors.Is(err, storage.ErrInvalidReportContent) {
				t.Fatalf("Render err = %v, want ErrInvalidReportContent", err)
			}
			if out != "" {
				t.Fatalf("Render returned %d partial bytes", len(out))
			}
		})
	}
}

// sampleReport 构造一份内容完整的报告,供多个用例复用(lang 决定语言)。
func sampleReport(lang Lang) Report {
	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	gen := time.Date(2026, 8, 6, 12, 30, 0, 0, time.UTC)
	last := time.Date(2026, 8, 5, 9, 15, 0, 0, time.UTC)
	evtAt := time.Date(2026, 8, 5, 9, 14, 0, 0, time.UTC)

	return Report{
		Kind: KindSecuritySummary,
		Lang: lang,
		Data: ReportData{
			OrgID:         "org-1",
			ServerID:      "", // 机构级
			Window:        Window{From: from, To: to},
			GeneratedAt:   gen,
			TotalFindings: 42,
			BySeverity: map[string]int{
				"info": 3, "low": 10, "medium": 20, "high": 7, "critical": 2,
			},
			ByType: map[string]int{
				"process_exec": 18,
				"auth_failed":  14,
				"file_write":   10,
			},
			TopServers: []ServerCount{
				{ServerID: "srv-a", Count: 20, MaxSeverity: "critical"},
				{ServerID: "srv-b", Count: 12, MaxSeverity: "high"},
			},
			TopSourceIPs: []EntityCount{
				{Value: "203.0.113.9", Count: 15},
				{Value: "198.51.100.4", Count: 8},
			},
			TotalChains:   3,
			ChainsByStage: map[string]int{"recon": 1, "exploit": 1, "exfil": 1},
			CoveredStages: []string{"exfil", "exploit", "recon"},
			TopChains: []ChainSummary{
				{ID: "c-1", Title: "SSH 暴力破解链", Stage: "exploit", Severity: "critical", TotalScore: 95, EventCount: 12, SrcIP: "203.0.113.9", LastAt: &last},
				{ID: "c-2", Title: "数据外泄", Stage: "exfil", Severity: "high", TotalScore: 70, EventCount: 6, SrcIP: "198.51.100.4", LastAt: nil},
			},
			Timeline: []TimelineItem{
				{At: evtAt, Severity: "critical", Type: "process_exec", Title: "可疑进程启动", ServerID: "srv-a"},
			},
			Truncated: false,
		},
		Narrative: Narrative{
			ExecutiveSummary: "过去一周内共观测到 42 起威胁事件,其中 2 起为 critical 级别。",
			KeyRisks:         []string{"SSH 暴力破解持续", "存在数据外泄迹象"},
			Recommendations:  []string{"封禁高风险来源 IP", "轮换受影响主机凭据"},
			Source:           "ai:deepseek",
		},
	}
}

// 1. HTML + zh:文档骨架、执行摘要、severity 表头与各章节中文标题齐全。
func TestRenderHTMLZH(t *testing.T) {
	out, err := Render(sampleReport(LangZH), FormatHTML)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	musts := []string{
		"<!DOCTYPE html>",
		`<meta charset="utf-8">`,
		"<style>",
		"SentinelEDR 安全分析报告",
		"过去一周内共观测到 42 起威胁事件", // 执行摘要正文
		"严重级别", // severity 表头
		"执行摘要",
		"严重级别分布",
		"事件类型分布",
		"最受影响服务器",
		"Top 攻击来源",
		"攻击链分析",
		"关键事件时间线",
		"关键风险",
		"处置建议",
		"叙述来源", // 页脚
		"SSH 暴力破解链",
	}
	for _, m := range musts {
		if !strings.Contains(out, m) {
			t.Errorf("HTML/zh output missing %q", m)
		}
	}
}

// 2. Markdown + en:Markdown 标题符号 + 英文表头与各章节。
func TestRenderMarkdownEN(t *testing.T) {
	out, err := Render(sampleReport(LangEN), FormatMarkdown)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	musts := []string{
		"# SentinelEDR Security Analysis Report",
		"## Executive Summary",
		"## Severity Distribution",
		"| Severity | Count |",
		"| --- | --- |",
		"## Event Type Distribution",
		"## Most Affected Servers",
		"## Top Attack Sources",
		"## Attack Chain Analysis",
		"### Top Attack Chains",
		"## Key Event Timeline",
		"## Key Risks",
		"## Recommendations",
		"Narrative Source",
	}
	for _, m := range musts {
		if !strings.Contains(out, m) {
			t.Errorf("Markdown/en output missing %q", m)
		}
	}
	// 应含 markdown 标题符号
	if !strings.HasPrefix(out, "# ") {
		t.Errorf("Markdown output should start with an ATX heading")
	}
}

// 3. XSS:执行摘要与时间线标题含 <script>,HTML 输出必须转义,不得含裸 <script>。
func TestRenderHTMLEscapesXSS(t *testing.T) {
	rep := sampleReport(LangZH)
	payload := "<script>alert(1)</script>"
	rep.Narrative.ExecutiveSummary = payload
	rep.Data.Timeline = []TimelineItem{
		{At: time.Date(2026, 8, 5, 9, 14, 0, 0, time.UTC), Severity: "high", Type: "xss", Title: payload, ServerID: "srv-a"},
	}

	out, err := Render(rep, FormatHTML)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "<script>") {
		t.Errorf("HTML output must not contain a raw <script> tag")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("HTML output should contain the escaped payload &lt;script&gt;")
	}
}

// 4. Truncated==true:zh 含"部分",en 含"partial"。
func TestRenderTruncatedNotice(t *testing.T) {
	repZH := sampleReport(LangZH)
	repZH.Data.Truncated = true
	outZH, err := Render(repZH, FormatHTML)
	if err != nil {
		t.Fatalf("unexpected error (zh): %v", err)
	}
	if !strings.Contains(outZH, "部分") {
		t.Errorf("truncated zh output should mention 部分")
	}

	repEN := sampleReport(LangEN)
	repEN.Data.Truncated = true
	outEN, err := Render(repEN, FormatMarkdown)
	if err != nil {
		t.Fatalf("unexpected error (en): %v", err)
	}
	if !strings.Contains(outEN, "partial") {
		t.Errorf("truncated en output should mention partial")
	}
}

// 5. 未知 format 返回 error。
func TestRenderUnknownFormat(t *testing.T) {
	_, err := Render(sampleReport(LangZH), Format("pdf"))
	if err == nil {
		t.Fatalf("expected error for unknown format, got nil")
	}
}

// 6. 空数据(nil map / 空切片 / 空叙述)不 panic 且产出非空且结构完整的文档。
func TestRenderEmptyData(t *testing.T) {
	empty := Report{Kind: KindSecuritySummary, Lang: LangZH} // 全零值:nil map、nil 切片

	for _, f := range []Format{FormatHTML, FormatMarkdown} {
		out, err := Render(empty, f)
		if err != nil {
			t.Fatalf("empty render (%s) error: %v", f, err)
		}
		if strings.TrimSpace(out) == "" {
			t.Errorf("empty render (%s) produced empty output", f)
		}
		// severity 表始终有 5 行(SeverityOrder),故一定含 "critical"
		if !strings.Contains(out, "critical") {
			t.Errorf("empty render (%s) should still list all severities", f)
		}
		// 空表用本地化占位符
		if !strings.Contains(out, "无") {
			t.Errorf("empty render (%s) should contain the zh placeholder 无", f)
		}
	}

	// 非 zh/en 语言应回落到中文(NormalizeLang)。
	weird := Report{Kind: KindSecuritySummary, Lang: Lang("fr")}
	out, err := Render(weird, FormatHTML)
	if err != nil {
		t.Fatalf("weird-lang render error: %v", err)
	}
	if !strings.Contains(out, "执行摘要") {
		t.Errorf("non zh/en lang should fall back to Chinese labels")
	}
}

// 7. 确定性:同一 Report 渲染两次得到完全相同的字符串(HTML 与 Markdown 各测)。
func TestRenderDeterministic(t *testing.T) {
	for _, tc := range []struct {
		lang   Lang
		format Format
	}{
		{LangZH, FormatHTML},
		{LangEN, FormatHTML},
		{LangZH, FormatMarkdown},
		{LangEN, FormatMarkdown},
	} {
		a, err := Render(sampleReport(tc.lang), tc.format)
		if err != nil {
			t.Fatalf("render #1 (%s/%s) error: %v", tc.lang, tc.format, err)
		}
		b, err := Render(sampleReport(tc.lang), tc.format)
		if err != nil {
			t.Fatalf("render #2 (%s/%s) error: %v", tc.lang, tc.format, err)
		}
		if a != b {
			t.Errorf("render not deterministic for %s/%s", tc.lang, tc.format)
		}
	}
}
