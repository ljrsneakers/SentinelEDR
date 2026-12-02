package report

// aggregate_test.go —— Aggregate 纯函数的确定性单测(仅 stdlib testing)。覆盖:空输入结构
// 完整性、severity/type 直方图、TopServers/TopSourceIPs 排序与合并、CoveredStages/ChainsByStage、
// TopChains/Timeline 排序与截断,以及"GeneratedAt==now、Window==w、入参不被修改"这几条纯函数
// 不变式。

import (
	"reflect"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// mkFinding 是构造报告最小 finding fact 的测试便捷函数。
func mkFinding(server, typ, sev string, at time.Time, sourceIP string) storage.ReportFindingFact {
	return storage.ReportFindingFact{
		ServerID:  server,
		Type:      typ,
		Severity:  sev,
		Title:     typ + "@" + server,
		SourceIP:  sourceIP,
		CreatedAt: at,
	}
}

var testNow = time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
var testWin = Window{From: testNow.Add(-24 * time.Hour), To: testNow}

// ── 1. 空输入:所有切片非 nil 且空,BySeverity 含 5 键且均为 0,不 panic ────────────────
func TestAggregate_EmptyInput(t *testing.T) {
	got := Aggregate(nil, nil, testWin, testNow)

	if got.TotalFindings != 0 || got.TotalChains != 0 {
		t.Fatalf("totals = (%d,%d), want (0,0)", got.TotalFindings, got.TotalChains)
	}
	if got.Truncated {
		t.Fatalf("Truncated must not be set by Aggregate")
	}

	// 切片字段必须非 nil 且为空。
	if got.TopServers == nil || len(got.TopServers) != 0 {
		t.Errorf("TopServers = %#v, want non-nil empty", got.TopServers)
	}
	if got.TopSourceIPs == nil || len(got.TopSourceIPs) != 0 {
		t.Errorf("TopSourceIPs = %#v, want non-nil empty", got.TopSourceIPs)
	}
	if got.TopChains == nil || len(got.TopChains) != 0 {
		t.Errorf("TopChains = %#v, want non-nil empty", got.TopChains)
	}
	if got.Timeline == nil || len(got.Timeline) != 0 {
		t.Errorf("Timeline = %#v, want non-nil empty", got.Timeline)
	}
	if got.CoveredStages == nil || len(got.CoveredStages) != 0 {
		t.Errorf("CoveredStages = %#v, want non-nil empty", got.CoveredStages)
	}

	// map 字段必须非 nil。
	if got.ByType == nil {
		t.Errorf("ByType must be non-nil")
	}
	if got.ChainsByStage == nil {
		t.Errorf("ChainsByStage must be non-nil")
	}

	// BySeverity 恒含 SeverityOrder 全部 5 键且计数为 0。
	if got.BySeverity == nil {
		t.Fatalf("BySeverity must be non-nil")
	}
	if len(got.BySeverity) != len(SeverityOrder) {
		t.Errorf("BySeverity has %d keys, want %d", len(got.BySeverity), len(SeverityOrder))
	}
	for _, s := range SeverityOrder {
		v, ok := got.BySeverity[s]
		if !ok {
			t.Errorf("BySeverity missing key %q", s)
		}
		if v != 0 {
			t.Errorf("BySeverity[%q] = %d, want 0", s, v)
		}
	}
}

// ── 2. severity 直方图:混合 severity 计数正确且 5 键齐全;ByType 计数正确 ──────────────
func TestAggregate_SeverityAndTypeHistogram(t *testing.T) {
	findings := []storage.ReportFindingFact{
		mkFinding("s1", "fim", "info", testNow, ""),
		mkFinding("s1", "fim", "low", testNow, ""),
		mkFinding("s1", "ssh", "low", testNow, ""),
		mkFinding("s1", "ssh", "medium", testNow, ""),
		mkFinding("s1", "webshell", "high", testNow, ""),
		mkFinding("s1", "webshell", "high", testNow, ""),
		mkFinding("s1", "webshell", "high", testNow, ""),
		mkFinding("s1", "network", "critical", testNow, ""),
		mkFinding("s1", "network", "bogus", testNow, ""), // 非法 severity:被忽略,不计入任何键
	}
	got := Aggregate(findings, nil, testWin, testNow)

	if got.TotalFindings != len(findings) {
		t.Errorf("TotalFindings = %d, want %d", got.TotalFindings, len(findings))
	}
	wantSev := map[string]int{"info": 1, "low": 2, "medium": 1, "high": 3, "critical": 1}
	if !reflect.DeepEqual(got.BySeverity, wantSev) {
		t.Errorf("BySeverity = %#v, want %#v", got.BySeverity, wantSev)
	}
	wantType := map[string]int{"fim": 2, "ssh": 2, "webshell": 3, "network": 2}
	if !reflect.DeepEqual(got.ByType, wantType) {
		t.Errorf("ByType = %#v, want %#v", got.ByType, wantType)
	}
}

// ── 3. TopServers:Count desc,平手 ServerID asc;MaxSeverity 取最高 ───────────────────
func TestAggregate_TopServers(t *testing.T) {
	findings := []storage.ReportFindingFact{
		mkFinding("b", "fim", "low", testNow, ""),
		mkFinding("b", "fim", "critical", testNow, ""),
		mkFinding("a", "fim", "medium", testNow, ""),
		mkFinding("a", "fim", "high", testNow, ""),
		mkFinding("c", "fim", "info", testNow, ""),
	}
	got := Aggregate(findings, nil, testWin, testNow).TopServers

	want := []ServerCount{
		{ServerID: "a", Count: 2, MaxSeverity: "high"},     // 与 b 平手 count=2 => ID 升序在前
		{ServerID: "b", Count: 2, MaxSeverity: "critical"}, // 最高 severity 取 critical
		{ServerID: "c", Count: 1, MaxSeverity: "info"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TopServers = %#v, want %#v", got, want)
	}
}

// ── 4. TopSourceIPs:chains.SrcIP 与已冻结的 finding SourceIP 合并计数;排序正确 ──
func TestAggregate_TopSourceIPs(t *testing.T) {
	chains := []storage.ReportChainFact{
		{ID: "c1", SrcIP: "1.1.1.1"},
		{ID: "c2", SrcIP: "1.1.1.1"},
		{ID: "c3", SrcIP: "2.2.2.2"},
		{ID: "c4", SrcIP: ""}, // 空 SrcIP 跳过
	}
	findings := []storage.ReportFindingFact{
		mkFinding("s", "fim", "low", testNow, "1.1.1.1"),
		mkFinding("s", "fim", "low", testNow, "3.3.3.3"),
		mkFinding("s", "fim", "low", testNow, "2.2.2.2"),
		mkFinding("s", "fim", "low", testNow, "1.1.1.1"),
		mkFinding("s", "fim", "low", testNow, "4.4.4.4"),
		mkFinding("s", "fim", "low", testNow, ""),
		mkFinding("s", "fim", "low", testNow, ""),
	}
	got := Aggregate(findings, chains, testWin, testNow).TopSourceIPs

	want := []EntityCount{
		{Value: "1.1.1.1", Count: 4}, // chains 2 + src_ip 1 + client_ip 1
		{Value: "2.2.2.2", Count: 2}, // chains 1 + remote_addr 1
		{Value: "3.3.3.3", Count: 1}, // 平手 count=1 => Value 升序在前
		{Value: "4.4.4.4", Count: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TopSourceIPs = %#v, want %#v", got, want)
	}
}

// ── 5. CoveredStages 去重升序;ChainsByStage 计数正确(跳过空 Stage）──────────────────
func TestAggregate_Stages(t *testing.T) {
	chains := []storage.ReportChainFact{
		{ID: "c1", Stage: "recon"},
		{ID: "c2", Stage: "exploit"},
		{ID: "c3", Stage: "recon"},
		{ID: "c4", Stage: ""}, // 空 Stage 跳过
		{ID: "c5", Stage: "c2"},
	}
	got := Aggregate(nil, chains, testWin, testNow)

	wantByStage := map[string]int{"recon": 2, "exploit": 1, "c2": 1}
	if !reflect.DeepEqual(got.ChainsByStage, wantByStage) {
		t.Errorf("ChainsByStage = %#v, want %#v", got.ChainsByStage, wantByStage)
	}
	wantStages := []string{"c2", "exploit", "recon"} // 去重且升序
	if !reflect.DeepEqual(got.CoveredStages, wantStages) {
		t.Errorf("CoveredStages = %#v, want %#v", got.CoveredStages, wantStages)
	}
}

// ── 6. TopChains:TotalScore desc,平手 severity 高者先、再 ID asc;字段映射正确 ─────────
func TestAggregate_TopChains(t *testing.T) {
	last := testNow.Add(-time.Hour)
	chains := []storage.ReportChainFact{
		{ID: "c1", TotalScore: 50, Severity: "low"},
		{ID: "c2", TotalScore: 80, Severity: "high"},
		{ID: "c3", TotalScore: 80, Severity: "critical", Title: "T3", Stage: "exploit", EventCount: 5, SrcIP: "9.9.9.9", LastAt: &last},
		{ID: "c4", TotalScore: 80, Severity: "high"},
	}
	got := Aggregate(nil, chains, testWin, testNow).TopChains

	gotIDs := make([]string, len(got))
	for i, c := range got {
		gotIDs[i] = c.ID
	}
	wantIDs := []string{"c3", "c2", "c4", "c1"} // 80(critical) > 80(high,c2) > 80(high,c4) > 50
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("TopChains order = %v, want %v", gotIDs, wantIDs)
	}
	// 字段映射:c3 的全部字段应原样搬运。
	want0 := ChainSummary{
		ID: "c3", Title: "T3", Stage: "exploit", Severity: "critical",
		TotalScore: 80, EventCount: 5, SrcIP: "9.9.9.9", LastAt: &last,
	}
	if !reflect.DeepEqual(got[0], want0) {
		t.Errorf("TopChains[0] = %#v, want %#v", got[0], want0)
	}
}

// ── 7. Timeline:severity 高先、时间近先,并截断到 20 ────────────────────────────────
func TestAggregate_TimelineOrderAndTruncation(t *testing.T) {
	// 7a. severity 优先于时间:critical(旧) 应排在 low(新) 之前。
	older := testNow.Add(-2 * time.Hour)
	newer := testNow.Add(-1 * time.Hour)
	mixed := []storage.ReportFindingFact{
		mkFinding("s", "fim", "low", newer, ""),
		mkFinding("s", "ssh", "critical", older, ""),
	}
	tl := Aggregate(mixed, nil, testWin, testNow).Timeline
	if len(tl) != 2 || tl[0].Severity != "critical" || tl[1].Severity != "low" {
		t.Fatalf("severity ordering wrong: %#v", tl)
	}

	// 7b. 同 severity 下时间近者先,且截断到 20:构造 25 条 high,时间递增。
	base := testNow.Add(-100 * time.Hour)
	var many []storage.ReportFindingFact
	for i := 0; i < 25; i++ {
		many = append(many, mkFinding("s", "fim", "high", base.Add(time.Duration(i)*time.Minute), ""))
	}
	got := Aggregate(many, nil, testWin, testNow).Timeline
	if len(got) != 20 {
		t.Fatalf("Timeline len = %d, want 20 (truncated)", len(got))
	}
	// 保留的应是时间最近的 20 条(i=24..5),按时间降序。
	if !got[0].At.Equal(base.Add(24 * time.Minute)) {
		t.Errorf("Timeline[0].At = %v, want %v", got[0].At, base.Add(24*time.Minute))
	}
	if !got[19].At.Equal(base.Add(5 * time.Minute)) {
		t.Errorf("Timeline[19].At = %v, want %v", got[19].At, base.Add(5*time.Minute))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].At.Before(got[i].At) {
			t.Fatalf("Timeline not sorted by time desc at %d: %v then %v", i, got[i-1].At, got[i].At)
		}
	}
}

// ── 8. GeneratedAt==now 且 Window==w,入参切片未被修改 ────────────────────────────────
func TestAggregate_PurityInvariants(t *testing.T) {
	findings := []storage.ReportFindingFact{
		mkFinding("b", "fim", "low", testNow, "1.1.1.1"),
		mkFinding("a", "ssh", "critical", testNow.Add(-time.Hour), ""),
	}
	chains := []storage.ReportChainFact{
		{ID: "c2", TotalScore: 10, Severity: "low", Stage: "recon", SrcIP: "2.2.2.2"},
		{ID: "c1", TotalScore: 20, Severity: "high", Stage: "exploit", SrcIP: "3.3.3.3"},
	}
	// 备份入参用于事后比对(检测是否被就地修改/重排)。
	findingsCopy := append([]storage.ReportFindingFact(nil), findings...)
	chainsCopy := append([]storage.ReportChainFact(nil), chains...)

	got := Aggregate(findings, chains, testWin, testNow)

	if !got.GeneratedAt.Equal(testNow) {
		t.Errorf("GeneratedAt = %v, want %v", got.GeneratedAt, testNow)
	}
	if got.Window != testWin {
		t.Errorf("Window = %#v, want %#v", got.Window, testWin)
	}
	if !reflect.DeepEqual(findings, findingsCopy) {
		t.Errorf("findings slice was modified:\n got  %#v\n want %#v", findings, findingsCopy)
	}
	if !reflect.DeepEqual(chains, chainsCopy) {
		t.Errorf("chains slice was modified:\n got  %#v\n want %#v", chains, chainsCopy)
	}
}
