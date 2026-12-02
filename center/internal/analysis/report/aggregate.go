package report

// Aggregate 的确定性内核实现(见 report.go 冻结契约)。之所以把聚合做成纯函数、时间由外部
// 注入,是为了让报告在 AI 关闭/离线时照常生成,并可用固定输入做字节级稳定的单测:同一输入
// 必得同一 ReportData。本文件不读时钟、不触网、不修改入参,只做 findings/chains → 汇总的映射。

import (
	"sort"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// 各 TopN 字段的取用上限。集中成常量而非散落魔数,便于与契约注释(建议 10/10/10/20)对齐。
const (
	topServersN   = 10
	topSourceIPsN = 10
	topChainsN    = 10
	timelineN     = 20
)

// Aggregate 把窗口内取出的 findings/chains 聚合为确定性 ReportData。契约要点:
//   - 纯函数:GeneratedAt=now、Window=w 均来自入参,不读时钟;不修改 findings/chains。
//   - 所有 map 字段非 nil(BySeverity 恒含 SeverityOrder 全部 5 键);所有切片字段非 nil。
//   - Truncated 不在此设置(是否命中窗口上限由 Generator 判定)。
func Aggregate(findings []storage.ReportFindingFact, chains []storage.ReportChainFact, w Window, now time.Time) ReportData {
	return ReportData{
		Window:        w,
		GeneratedAt:   now,
		TotalFindings: len(findings),
		BySeverity:    severityHistogram(findings),
		ByType:        typeHistogram(findings),
		TopServers:    topServers(findings),
		TopSourceIPs:  topSourceIPs(findings, chains),
		TotalChains:   len(chains),
		ChainsByStage: chainsByStage(chains),
		CoveredStages: coveredStages(chains),
		TopChains:     topChains(chains),
		Timeline:      timeline(findings),
	}
}

// severityHistogram 按 finding.Severity 计数。预置 SeverityOrder 全部 5 键(即使计数为 0 也
// 保留,让渲染表格行数稳定);severity 不在这 5 值内的 finding 被忽略而非 panic。
func severityHistogram(findings []storage.ReportFindingFact) map[string]int {
	hist := make(map[string]int, len(SeverityOrder))
	for _, s := range SeverityOrder {
		hist[s] = 0
	}
	for _, f := range findings {
		// 仅当 severity 命中预置的 5 键之一才计数;其余(空/未知)静默跳过。
		if _, ok := hist[f.Severity]; ok {
			hist[f.Severity]++
		}
	}
	return hist
}

// typeHistogram 按 finding.Type 计数,仅含出现过的键(与 severity 直方图刻意不同:类型枚举
// 由 storage 归一,不需要预置全集)。
func typeHistogram(findings []storage.ReportFindingFact) map[string]int {
	hist := make(map[string]int)
	for _, f := range findings {
		hist[f.Type]++
	}
	return hist
}

// serverAcc 是单个服务器的聚合累加器:finding 条数与其中最高 severity(按 SeverityRank 比较)。
type serverAcc struct {
	count   int
	maxSev  string
	maxRank int
}

// topServers 按 ServerID 聚合 finding 计数与最高 severity,再按 Count desc、平手 ServerID asc
// 排序取前 topServersN。MaxSeverity 取该服务器下 SeverityRank 最大者;等级相同(含全为未知
// 时的 rank=-1)时首次出现者胜,保证对同一输入结果确定。
func topServers(findings []storage.ReportFindingFact) []ServerCount {
	accs := make(map[string]*serverAcc)
	for _, f := range findings {
		r := SeverityRank(f.Severity)
		a, ok := accs[f.ServerID]
		if !ok {
			accs[f.ServerID] = &serverAcc{count: 1, maxSev: f.Severity, maxRank: r}
			continue
		}
		a.count++
		if r > a.maxRank {
			a.maxRank = r
			a.maxSev = f.Severity
		}
	}

	out := make([]ServerCount, 0, len(accs))
	for id, a := range accs {
		out = append(out, ServerCount{ServerID: id, Count: a.count, MaxSeverity: a.maxSev})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count // 计数多者靠前
		}
		return out[i].ServerID < out[j].ServerID // 平手时 ID 升序,稳定输出
	})
	return topN(out, topServersN)
}

// topSourceIPs 统计攻击来源:每条 chain 的非空 SrcIP 计 1,并入报告最小 finding 投影中
// 已由 SQL 按固定实体键优先级冻结的 SourceIP。两路计数合并后排序取前 topSourceIPsN。
func topSourceIPs(findings []storage.ReportFindingFact, chains []storage.ReportChainFact) []EntityCount {
	counts := make(map[string]int)
	for _, c := range chains {
		if c.SrcIP != "" {
			counts[c.SrcIP]++
		}
	}
	for _, f := range findings {
		if f.SourceIP != "" {
			counts[f.SourceIP]++
		}
	}

	out := make([]EntityCount, 0, len(counts))
	for v, n := range counts {
		out = append(out, EntityCount{Value: v, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	return topN(out, topSourceIPsN)
}

// chainsByStage 按 chain.Stage 计数,跳过空 Stage,仅含出现过的键。
func chainsByStage(chains []storage.ReportChainFact) map[string]int {
	hist := make(map[string]int)
	for _, c := range chains {
		if c.Stage != "" {
			hist[c.Stage]++
		}
	}
	return hist
}

// coveredStages 返回去重、升序的非空 Stage 集合。复用 chainsByStage 的键集天然去重,再排序
// 以稳定输出。
func coveredStages(chains []storage.ReportChainFact) []string {
	seen := chainsByStage(chains)
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// topChains 把 chains 投影为 ChainSummary,按 TotalScore desc、平手 severity 高者先
// (SeverityRank 大者先)、再 ID asc 排序,取前 topChainsN。LastAt 直接复用指针(只读不改,
// 不违反"不修改入参")。
func topChains(chains []storage.ReportChainFact) []ChainSummary {
	out := make([]ChainSummary, 0, len(chains))
	for _, c := range chains {
		out = append(out, ChainSummary{
			ID:         c.ID,
			Title:      c.Title,
			Stage:      c.Stage,
			Severity:   c.Severity,
			TotalScore: c.TotalScore,
			EventCount: c.EventCount,
			SrcIP:      c.SrcIP,
			LastAt:     c.LastAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.TotalScore != b.TotalScore {
			return a.TotalScore > b.TotalScore // 总分高者靠前
		}
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb // 平手时越危险越靠前
		}
		return a.ID < b.ID // 再平手时 ID 升序,稳定输出
	})
	return topN(out, topChainsN)
}

// timeline 把 findings 投影为 TimelineItem,按 SeverityRank desc、平手 CreatedAt desc 排序,
// 取前 timelineN(默认 20)。severity 与时间都相同时,再以 Title/Type/ServerID 升序兜底,
// 确保相同输入得到确定的字节顺序。
func timeline(findings []storage.ReportFindingFact) []TimelineItem {
	out := make([]TimelineItem, 0, len(findings))
	for _, f := range findings {
		out = append(out, TimelineItem{
			At:       f.CreatedAt,
			Severity: f.Severity,
			Type:     f.Type,
			Title:    f.Title,
			ServerID: f.ServerID,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb // 越危险越靠前
		}
		if !a.At.Equal(b.At) {
			return a.At.After(b.At) // 时间近者靠前
		}
		// 严重度与时间皆相同 => 追加确定性平手键,避免非稳定排序抖动。
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.ServerID < b.ServerID
	})
	return topN(out, timelineN)
}

// topN 截取切片前 n 个元素(n<0 视为 0),并保证返回非 nil 空切片(契约要求所有切片字段非
// nil)。入参均为本包新建的切片,原地截断不会别名到 Aggregate 的入参。
func topN[T any](s []T, n int) []T {
	if n < 0 {
		n = 0
	}
	if len(s) > n {
		s = s[:n]
	}
	if s == nil {
		return []T{}
	}
	return s
}
