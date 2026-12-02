package chain

// chain_test.go 是关联器的白盒单元测试(同 package,可触达未导出字段如
// Correlator.window)。所有事件时间都由一个手动推进的「逻辑时钟」构造 —— base 加
// 偏移 —— 与墙钟彻底解耦,保证测试完全确定、可复现。

import (
	"testing"
	"time"
)

// base 是逻辑时钟原点;at(d) 生成相对原点的事件时间。测试只用它构造 OccurredAt,
// 不触碰 time.Now。
var base = time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return base.Add(d) }

// sig 是紧凑的信号构造器,减少各用例样板。ent 传 nil 表示无 Entities。
func sig(server, src, trace string, ent map[string]string, tactic string, score int, sev, title string, occ time.Time) Signal {
	return Signal{
		ServerID:   server,
		SrcIP:      src,
		TraceKey:   trace,
		Entities:   ent,
		Tactic:     tactic,
		Score:      score,
		Severity:   sev,
		Title:      title,
		OccurredAt: occ,
	}
}

// --- 构造 / 默认值 ---

// TestNew_DefaultWindow 断言 window<=0 回落到 DefaultWindow,正值原样保留。
func TestNew_DefaultWindow(t *testing.T) {
	if got := New(0).window; got != DefaultWindow {
		t.Errorf("New(0).window = %v, 期望 %v", got, DefaultWindow)
	}
	if got := New(-time.Second).window; got != DefaultWindow {
		t.Errorf("New(负值).window = %v, 期望 %v", got, DefaultWindow)
	}
	if got := New(time.Minute).window; got != time.Minute {
		t.Errorf("New(1m).window = %v, 期望 1m", got)
	}
}

// --- 同链判定:主机 / 实体 / 窗口 ---

// TestSameSrcIP_WithinWindow_JoinsOneChain:同主机同源 IP 且窗口内 => 归入同一条链,
// 仅首个 IsNew。
func TestSameSrcIP_WithinWindow_JoinsOneChain(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "initial_access", 40, "medium", "落地", at(0)))
	if !r1.IsNew {
		t.Fatalf("首个信号应新建链,IsNew=%v", r1.IsNew)
	}
	if r1.Seq != 1 {
		t.Fatalf("首个信号 Seq 应为 1,得 %d", r1.Seq)
	}
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 50, "high", "执行", at(5*time.Minute)))
	if r2.IsNew {
		t.Fatalf("窗口内同源信号应并入既有链,却新建了链")
	}
	if r2.Key != r1.Key {
		t.Fatalf("应为同一链 %q,得 %q", r1.Key, r2.Key)
	}
	if r2.Seq != 2 {
		t.Fatalf("第二个信号 Seq 应为 2,得 %d", r2.Seq)
	}
	if chains := c.Chains(); len(chains) != 1 || len(chains[0].Members) != 2 {
		t.Fatalf("应为 1 条链 2 个成员,得 %d 条链", len(chains))
	}
}

// TestBeyondWindow_NewChain:超过 window 的间隔 => 新建链。
func TestBeyondWindow_NewChain(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 40, "medium", "a", at(0)))
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 40, "medium", "b", at(31*time.Minute)))
	if !r2.IsNew {
		t.Fatalf("超窗信号应新建链")
	}
	if r2.Key == r1.Key {
		t.Fatalf("超窗应得不同链 Key")
	}
	if len(c.Chains()) != 2 {
		t.Fatalf("应为 2 条独立链")
	}
}

// TestWindowBoundary_ExactlyWindowActive:间隔恰好 == window 视为仍活跃(闭区间);
// 再多 1ns 则新建。
func TestWindowBoundary_ExactlyWindowActive(t *testing.T) {
	// 恰好 == window。
	c := New(30 * time.Minute)
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(0)))
	r := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "b", at(30*time.Minute)))
	if r.IsNew {
		t.Fatalf("间隔恰好等于 window 应仍活跃并归入同链")
	}

	// window + 1ns。
	c2 := New(30 * time.Minute)
	c2.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(0)))
	r2 := c2.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "b", at(30*time.Minute+time.Nanosecond)))
	if !r2.IsNew {
		t.Fatalf("超出 window 1ns 应新建链")
	}
}

// TestDifferentServer_NoMerge:不同 ServerID 即便同 IP 也互不归并(链按主机隔离)。
func TestDifferentServer_NoMerge(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "9.9.9.9", "", nil, "", 40, "medium", "a", at(0)))
	r2 := c.Observe(sig("srvB", "9.9.9.9", "", nil, "", 40, "medium", "b", at(1*time.Minute)))
	if !r1.IsNew || !r2.IsNew {
		t.Fatalf("跨主机同 IP 应各自成链,IsNew=%v/%v", r1.IsNew, r2.IsNew)
	}
	if len(c.Chains()) != 2 {
		t.Fatalf("跨主机应为 2 条链")
	}
}

// TestTraceKey_StitchesAcrossIPs:TraceKey 跨不同源 IP 缝合到同一条链;代表 SrcIP
// 取首个非空。
func TestTraceKey_StitchesAcrossIPs(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "sess-42", nil, "", 40, "medium", "a", at(0)))
	r2 := c.Observe(sig("srvA", "2.2.2.2", "sess-42", nil, "", 40, "medium", "b", at(2*time.Minute)))
	if r2.IsNew || r2.Key != r1.Key {
		t.Fatalf("同 TraceKey 应缝合为一条链")
	}
	chains := c.Chains()
	if len(chains) != 1 {
		t.Fatalf("应为 1 条链,得 %d", len(chains))
	}
	if chains[0].SrcIP != "1.1.1.1" {
		t.Fatalf("代表 SrcIP 应取首个非空 1.1.1.1,得 %q", chains[0].SrcIP)
	}
}

// TestUnrelatedSignals_IndependentChains:不同实体、互不相关的信号相互独立成链。
func TestUnrelatedSignals_IndependentChains(t *testing.T) {
	c := New(30 * time.Minute)
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 30, "low", "a", at(0)))
	c.Observe(sig("srvA", "2.2.2.2", "", nil, "", 30, "low", "b", at(1*time.Minute)))
	c.Observe(sig("srvA", "3.3.3.3", "", nil, "", 30, "low", "c", at(2*time.Minute)))
	if len(c.Chains()) != 3 {
		t.Fatalf("互不共享实体的信号应各自成链,得 %d 条", len(c.Chains()))
	}
}

// TestNoEntities_AlwaysNewChain:无任何关联实体(无 IP/Trace/相关 Entities)的信号
// 无从关联,恒新建链。
func TestNoEntities_AlwaysNewChain(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "", "", nil, "", 30, "low", "a", at(0)))
	r2 := c.Observe(sig("srvA", "", "", nil, "", 30, "low", "b", at(1*time.Minute)))
	if !r1.IsNew || !r2.IsNew || r1.Key == r2.Key {
		t.Fatalf("无关联实体的信号应各自独立成链")
	}
}

// TestSharedEntityDimension_File:Entities["file"] 相同即缝合;跨维度取值相同不误缝。
func TestSharedEntityDimension_File(t *testing.T) {
	c := New(30 * time.Minute)
	// 两条共享 file 的信号应归为一链。
	r1 := c.Observe(sig("srvA", "", "", map[string]string{"file": "/var/www/x.php"}, "", 60, "high", "webshell", at(0)))
	r2 := c.Observe(sig("srvA", "", "", map[string]string{"file": "/var/www/x.php"}, "", 60, "high", "webshell2", at(3*time.Minute)))
	if r2.IsNew || r2.Key != r1.Key {
		t.Fatalf("同 file 实体应缝合为一条链")
	}

	// 跨维度串味防护:一条信号的 user 取值等于另一条的 file 取值,不应共享。
	c2 := New(30 * time.Minute)
	a := c2.Observe(sig("srvA", "", "", map[string]string{"file": "shared-value"}, "", 10, "low", "a", at(0)))
	b := c2.Observe(sig("srvA", "", "", map[string]string{"user": "shared-value"}, "", 10, "low", "b", at(1*time.Minute)))
	if !b.IsNew || b.Key == a.Key {
		t.Fatalf("不同维度取值相同不应被判定为共享实体")
	}
}

// --- 桥接合并(union-find) ---

// TestBridgeMerge:两段各自成链,再来一条同时共享两边实体的信号 => 合并为一,
// Result.Merged 非空,成员数 = 三者之和,Seq 按 OccurredAt 重排正确。
func TestBridgeMerge(t *testing.T) {
	c := New(30 * time.Minute)

	// chain-1:仅有源 IP。
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "initial_access", 40, "medium", "落地", at(0)))
	// chain-2:仅有 user 实体,与 chain-1 无共享 => 独立新链。
	r2 := c.Observe(sig("srvA", "", "", map[string]string{"user": "root"}, "execution", 50, "high", "提权准备", at(1*time.Minute)))
	if !r1.IsNew || !r2.IsNew || r1.Key == r2.Key {
		t.Fatalf("前置:两条信号应各自独立成链")
	}

	// 桥梁信号:同时带 IP(接 chain-1)与 user(接 chain-2)=> 触发合并。
	r3 := c.Observe(sig("srvA", "1.1.1.1", "", map[string]string{"user": "root"}, "persistence", 30, "low", "驻留", at(2*time.Minute)))
	if r3.IsNew {
		t.Fatalf("桥梁信号应触发合并而非新建")
	}
	if r3.Key != r1.Key {
		t.Fatalf("存活链应为 id 最小者 %q,得 %q", r1.Key, r3.Key)
	}
	if len(r3.Merged) != 1 || r3.Merged[0] != r2.Key {
		t.Fatalf("Merged 应恰含被并掉的 %q,得 %v", r2.Key, r3.Merged)
	}

	chains := c.Chains()
	if len(chains) != 1 {
		t.Fatalf("合并后应仅剩 1 条链,得 %d", len(chains))
	}
	m := chains[0].Members
	if len(m) != 3 {
		t.Fatalf("合并后成员数应为 3,得 %d", len(m))
	}
	// Seq 按 OccurredAt 升序重排:at(0) -> at(1m) -> at(2m)。
	wantTitles := []string{"落地", "提权准备", "驻留"}
	for i, mm := range m {
		if mm.Seq != i+1 {
			t.Errorf("成员[%d].Seq = %d, 期望 %d", i, mm.Seq, i+1)
		}
		if mm.Signal.Title != wantTitles[i] {
			t.Errorf("成员[%d] 标题 = %q, 期望 %q(应按时间重排)", i, mm.Signal.Title, wantTitles[i])
		}
	}
	// 桥梁信号(at(2m))是最后一步,其 Result.Seq 应为 3。
	if r3.Seq != 3 {
		t.Fatalf("桥梁信号 Result.Seq 应为 3,得 %d", r3.Seq)
	}
}

// TestBridgeMerge_ThreeChains:一条信号同时桥接三条既有链 => 全部并入一条,
// Merged 列出另外两条(按 id 升序)。
func TestBridgeMerge_ThreeChains(t *testing.T) {
	c := New(30 * time.Minute)
	a := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(0)))
	b := c.Observe(sig("srvA", "", "", map[string]string{"user": "u"}, "", 10, "low", "b", at(1*time.Minute)))
	d := c.Observe(sig("srvA", "", "", map[string]string{"file": "/f"}, "", 10, "low", "d", at(2*time.Minute)))
	if a.Key == b.Key || b.Key == d.Key || a.Key == d.Key {
		t.Fatalf("前置:三条应各自独立")
	}
	// 桥梁:同时带 IP + user + file。
	r := c.Observe(sig("srvA", "1.1.1.1", "", map[string]string{"user": "u", "file": "/f"}, "", 10, "low", "bridge", at(3*time.Minute)))
	if r.Key != a.Key {
		t.Fatalf("存活链应为最早的 %q,得 %q", a.Key, r.Key)
	}
	if len(r.Merged) != 2 || r.Merged[0] != b.Key || r.Merged[1] != d.Key {
		t.Fatalf("Merged 应按 id 升序为 [%q %q],得 %v", b.Key, d.Key, r.Merged)
	}
	if len(c.Chains()) != 1 || len(c.Chains()[0].Members) != 4 {
		t.Fatalf("合并后应为 1 条链 4 个成员")
	}
}

// TestPostMergeJoinOnMigratedToken 锁定 CHAIN-C3 的正确性:桥接合并后,被迁入链成员
// 的令牌必须改挂到存活链名下;否则仅共享「只存在于被迁入成员」令牌的后续信号将无法归并。
// C3 优化只重挂迁入成员(而非重扫全体),此用例专门验证「仅登记桥梁信号自身令牌」是不够的。
func TestPostMergeJoinOnMigratedToken(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(0))) // 存活链:仅 IP
	// 迁入链:成员同时带 user 与 file 两个令牌。
	c.Observe(sig("srvA", "", "", map[string]string{"user": "root", "file": "/f"}, "", 10, "low", "b", at(1*time.Minute)))
	// 桥梁:IP + user => 合并;注意桥梁自身不带 file。
	c.Observe(sig("srvA", "1.1.1.1", "", map[string]string{"user": "root"}, "", 10, "low", "bridge", at(2*time.Minute)))

	// 仅带「只存在于被迁入成员」的令牌(file=/f)的后续信号,应并入存活链 —— 证明迁入
	// 成员的令牌确实被改挂,而非仅登记了桥梁信号自身的令牌。
	r := c.Observe(sig("srvA", "", "", map[string]string{"file": "/f"}, "", 10, "low", "later", at(3*time.Minute)))
	if r.IsNew || r.Key != r1.Key {
		t.Fatalf("共享被迁入成员令牌(file)的后续信号应并入存活链 %q,得 IsNew=%v Key=%q", r1.Key, r.IsNew, r.Key)
	}
	if len(c.Chains()) != 1 || len(c.Chains()[0].Members) != 4 {
		t.Fatalf("应为 1 条链 4 个成员,得 %d 条", len(c.Chains()))
	}
}

// --- 汇总语义:Stage / TotalScore / Severity / Title ---

// TestStageProgression:Stage 取链上最靠后阶段,随并入单调推进
// (initial_access -> execution -> persistence)。
func TestStageProgression(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "initial_access", 30, "low", "a", at(0)))
	if r1.Stage != "initial_access" {
		t.Fatalf("Stage 应为 initial_access,得 %q", r1.Stage)
	}
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 30, "low", "b", at(1*time.Minute)))
	if r2.Stage != "execution" {
		t.Fatalf("Stage 应推进到 execution,得 %q", r2.Stage)
	}
	r3 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "persistence", 30, "low", "c", at(2*time.Minute)))
	if r3.Stage != "persistence" {
		t.Fatalf("Stage 应推进到 persistence,得 %q", r3.Stage)
	}

	// 再并入一条更靠前阶段的信号,Stage 不回退(取最靠后)。
	r4 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 30, "low", "d", at(3*time.Minute)))
	if r4.Stage != "persistence" {
		t.Fatalf("并入较早阶段后 Stage 不应回退,得 %q", r4.Stage)
	}
}

// TestTotalScore_Chain:构造多 tactic 成员,断言汇总分精确值与封顶 100。
func TestTotalScore_Chain(t *testing.T) {
	c := New(30 * time.Minute)
	// 峰值 50,三个不同战术 => 50 + 10*(3-1) = 70。
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "initial_access", 50, "medium", "a", at(0)))
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 40, "medium", "b", at(1*time.Minute)))
	r3 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "persistence", 30, "low", "c", at(2*time.Minute)))
	if r3.TotalScore != 70 {
		t.Fatalf("三战术峰值 50 => 期望 70,得 %d", r3.TotalScore)
	}
	// 再并入峰值 95、第四个战术 => 95 + 10*3 = 125 => 封顶 100。
	r4 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "impact", 95, "critical", "d", at(3*time.Minute)))
	if r4.TotalScore != 100 {
		t.Fatalf("高峰值多战术应封顶 100,得 %d", r4.TotalScore)
	}
}

// TestTotalScore_SameTacticNoBreadthBonus:多成员同一战术只算一个阶段,无广度加成。
func TestTotalScore_SameTacticNoBreadthBonus(t *testing.T) {
	c := New(30 * time.Minute)
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 40, "medium", "a", at(0)))
	r := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 60, "high", "b", at(1*time.Minute)))
	if r.TotalScore != 60 { // 峰值 60,distinctTactics=1,无加成
		t.Fatalf("同战术无广度加成,期望 60,得 %d", r.TotalScore)
	}
}

// TestUnrecognizedTactic_NoBreadthBonus 锁定 CHAIN-C1:非空但未登记的 tactic 串不得
// 计入杀伤链广度。stageRank 对未知 slug 返回 0,过去把这类串计入 distinctTactics 会
// 虚增 totalScore,而 Stage 仍停留 —— 形成「高分但阶段落后/为空」的自相矛盾链。
func TestUnrecognizedTactic_NoBreadthBonus(t *testing.T) {
	c := New(30 * time.Minute)
	// 峰值 60,一个可识别战术(execution)+ 一个无效战术串。
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 60, "high", "a", at(0)))
	r := c.Observe(sig("srvA", "1.1.1.1", "", nil, "totally-not-a-tactic", 40, "medium", "b", at(1*time.Minute)))
	// 仅可识别战术计数:distinctTactics=1 => 无广度加成,汇总分停在峰值 60;
	// Stage 只反映可识别战术。修复前该串会让分数虚增到 70。
	if r.TotalScore != 60 {
		t.Fatalf("未登记战术不应带来广度加成,期望 60,得 %d", r.TotalScore)
	}
	if r.Stage != "execution" {
		t.Fatalf("Stage 只应跟踪可识别战术,期望 execution,得 %q", r.Stage)
	}
}

// TestSeverity_TakesMax:Severity 取成员中的最高严重度。
func TestSeverity_TakesMax(t *testing.T) {
	c := New(30 * time.Minute)
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(0)))
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "critical", "b", at(1*time.Minute)))
	r := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "medium", "c", at(2*time.Minute)))
	if r.Severity != "critical" {
		t.Fatalf("Severity 应取最高 critical,得 %q", r.Severity)
	}
}

// TestTitle_HighestScoreThenFirstArrived:代表标题取风险分最高成员;并列取先到者。
func TestTitle_HighestScoreThenFirstArrived(t *testing.T) {
	c := New(30 * time.Minute)
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 40, "medium", "低分", at(0)))
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 90, "high", "峰值", at(1*time.Minute)))
	if r2.Title != "峰值" {
		t.Fatalf("代表标题应取最高分成员,得 %q", r2.Title)
	}
	// 再来一条同为最高分 90 的成员,应保留先到者「峰值」。
	r3 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 90, "high", "并列后到", at(2*time.Minute)))
	if r3.Title != "峰值" {
		t.Fatalf("同分并列应取先到者「峰值」,得 %q", r3.Title)
	}
}

// --- Seq / 时间 / 顺序 ---

// TestOutOfOrderJoin_KeepsArrivalSeq:轻微乱序(迟到但更早的事件)仍缝入同链;未合并
// 的普通并入按「并入顺序」而非事件时间分配 Seq,同时 StartedAt/LastAt 取时间极值。
func TestOutOfOrderJoin_KeepsArrivalSeq(t *testing.T) {
	c := New(30 * time.Minute)
	// 先到的事件时间更晚。
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 20, "low", "晚事件先到", at(5*time.Minute)))
	// 后到的事件时间更早,但仍在活跃窗口内 => 并入。
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 20, "low", "早事件后到", at(0)))
	if r2.IsNew {
		t.Fatalf("窗口内的乱序信号应并入既有链")
	}
	if r2.Seq != 2 {
		t.Fatalf("普通并入按并入顺序,Seq 应为 2,得 %d", r2.Seq)
	}
	chains := c.Chains()
	if !chains[0].StartedAt.Equal(at(0)) || !chains[0].LastAt.Equal(at(5*time.Minute)) {
		t.Fatalf("StartedAt/LastAt 应取时间极值 [at(0), at(5m)],得 [%v, %v]",
			chains[0].StartedAt, chains[0].LastAt)
	}
	// Members 按 Seq 升序:member[0] 是先到的「晚事件」。
	if chains[0].Members[0].Signal.Title != "晚事件先到" {
		t.Fatalf("member[0] 应为先到者,得 %q", chains[0].Members[0].Signal.Title)
	}
}

// TestChains_DeterministicOrder:Chains() 按 StartedAt 再按 Key 的确定顺序返回。
func TestChains_DeterministicOrder(t *testing.T) {
	c := New(30 * time.Minute)
	// 三条不同主机(避免相互关联),StartedAt 故意乱序创建。
	c.Observe(sig("srvA", "1.1.1.1", "", nil, "", 10, "low", "a", at(20*time.Minute))) // chain-1 @20m
	c.Observe(sig("srvB", "1.1.1.1", "", nil, "", 10, "low", "b", at(10*time.Minute))) // chain-2 @10m
	c.Observe(sig("srvC", "1.1.1.1", "", nil, "", 10, "low", "c", at(30*time.Minute))) // chain-3 @30m

	chains := c.Chains()
	if len(chains) != 3 {
		t.Fatalf("应为 3 条链,得 %d", len(chains))
	}
	wantStart := []time.Time{at(10 * time.Minute), at(20 * time.Minute), at(30 * time.Minute)}
	for i, ch := range chains {
		if !ch.StartedAt.Equal(wantStart[i]) {
			t.Errorf("chains[%d].StartedAt = %v, 期望 %v(应按 StartedAt 升序)", i, ch.StartedAt, wantStart[i])
		}
	}
	// 二次调用顺序稳定。
	again := c.Chains()
	for i := range chains {
		if chains[i].Key != again[i].Key {
			t.Fatalf("Chains() 两次调用顺序应稳定,位置 %d 不一致", i)
		}
	}
}

// TestResult_CarriesSummaryFields:Result 携带并入后链的完整汇总投影。
func TestResult_CarriesSummaryFields(t *testing.T) {
	c := New(30 * time.Minute)
	r := c.Observe(sig("srvA", "1.2.3.4", "", nil, "execution", 70, "high", "标题", at(7*time.Minute)))
	if r.ServerID != "srvA" || r.SrcIP != "1.2.3.4" {
		t.Errorf("Result 应回填 ServerID/SrcIP,得 %q/%q", r.ServerID, r.SrcIP)
	}
	if !r.StartedAt.Equal(at(7*time.Minute)) || !r.LastAt.Equal(at(7*time.Minute)) {
		t.Errorf("单成员链 StartedAt/LastAt 应等于其事件时间")
	}
	if r.Stage != "execution" || r.Severity != "high" || r.Title != "标题" {
		t.Errorf("Result 汇总字段回填错误:stage=%q sev=%q title=%q", r.Stage, r.Severity, r.Title)
	}
	if r.Merged != nil {
		t.Errorf("未发生合并时 Merged 应为 nil,得 %v", r.Merged)
	}
}

// --- 快照隔离(商用级健壮性) ---

// TestSnapshot_EntitiesIsolation:并入时对 Entities 做了防御性拷贝,调用方事后修改
// 原始 map 不会污染关联器内部状态;快照返回的也是副本。
func TestSnapshot_EntitiesIsolation(t *testing.T) {
	c := New(30 * time.Minute)
	m := map[string]string{"file": "/orig"}
	c.Observe(sig("srvA", "", "", m, "", 30, "low", "a", at(0)))

	// 并入后修改调用方持有的原始 map。
	m["file"] = "/tampered"

	chains := c.Chains()
	if got := chains[0].Members[0].Signal.Entities["file"]; got != "/orig" {
		t.Fatalf("内部状态应与调用方 map 隔离,得 %q", got)
	}

	// 修改快照也不应回灌内部:再取一次仍为原值。
	chains[0].Members[0].Signal.Entities["file"] = "/snapshot-edit"
	again := c.Chains()
	if got := again[0].Members[0].Signal.Entities["file"]; got != "/orig" {
		t.Fatalf("修改快照不应污染内部,得 %q", got)
	}
}

// TestMonotonicScore:并入更多证据时汇总分单调不减(即便新证据本身分更低)。
func TestMonotonicScore(t *testing.T) {
	c := New(30 * time.Minute)
	r1 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 80, "high", "a", at(0)))
	r2 := c.Observe(sig("srvA", "1.1.1.1", "", nil, "execution", 5, "info", "b", at(1*time.Minute)))
	if r2.TotalScore < r1.TotalScore {
		t.Fatalf("汇总分应单调不减:%d -> %d", r1.TotalScore, r2.TotalScore)
	}
}
