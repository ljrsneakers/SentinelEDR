package chain

// stage_test.go 逐点钉死 stage.go 里的纯函数:ATT&CK 战术排序、严重度排序、
// 汇总分公式。它们无状态、无时钟依赖,可直接断言精确值。

import "testing"

// TestStageRank_TableOrder 断言内置 ATT&CK 战术表按契约给定的顺序赋 1..14,
// 且未知/空/大小写变体的处理正确。
func TestStageRank_TableOrder(t *testing.T) {
	want := []string{
		"reconnaissance", "resource_development", "initial_access", "execution",
		"persistence", "privilege_escalation", "defense_evasion", "credential_access",
		"discovery", "lateral_movement", "collection", "command_and_control",
		"exfiltration", "impact",
	}
	if len(want) != 14 {
		t.Fatalf("测试自检:期望 14 个战术,写了 %d 个", len(want))
	}
	for i, tac := range want {
		if got := stageRank(tac); got != i+1 {
			t.Errorf("stageRank(%q) = %d, 期望 %d", tac, got, i+1)
		}
	}

	// 后续阶段必须严格大于前序阶段(单调递增标尺)。
	for i := 1; i < len(want); i++ {
		if stageRank(want[i]) <= stageRank(want[i-1]) {
			t.Errorf("阶段序未严格递增:%q(%d) 未大于 %q(%d)",
				want[i], stageRank(want[i]), want[i-1], stageRank(want[i-1]))
		}
	}

	// 未知 / 空 => 0;大小写与首尾空白不敏感。
	if got := stageRank(""); got != 0 {
		t.Errorf("stageRank(空) = %d, 期望 0", got)
	}
	if got := stageRank("not_a_tactic"); got != 0 {
		t.Errorf("stageRank(未知) = %d, 期望 0", got)
	}
	if got := stageRank("  Initial_Access  "); got != 3 {
		t.Errorf("stageRank(带空白大小写) = %d, 期望 3", got)
	}
}

// TestSeverityRankAndString 断言严重度排序与其规范化回写。
func TestSeverityRankAndString(t *testing.T) {
	order := []string{"info", "low", "medium", "high", "critical"}
	for i, sev := range order {
		if got := severityRank(sev); got != i+1 {
			t.Errorf("severityRank(%q) = %d, 期望 %d", sev, got, i+1)
		}
		if got := severityString(i + 1); got != sev {
			t.Errorf("severityString(%d) = %q, 期望 %q", i+1, got, sev)
		}
	}
	if got := severityRank("CRITICAL"); got != 5 {
		t.Errorf("severityRank 应大小写不敏感,得 %d", got)
	}
	if got := severityRank("weird"); got != 0 {
		t.Errorf("severityRank(未知) = %d, 期望 0", got)
	}
	if got := severityString(0); got != "" {
		t.Errorf("severityString(0) = %q, 期望空串", got)
	}
	if got := severityString(99); got != "" {
		t.Errorf("severityString(越界) = %q, 期望空串", got)
	}
}

// TestTotalScore_Formula 钉死汇总分公式:峰值分 + 10*(distinctTactics-1),封顶 100,
// 且 distinctTactics 为 0/1 时无广度加成(不倒扣、不越界)。
func TestTotalScore_Formula(t *testing.T) {
	cases := []struct {
		name     string
		peak     int
		distinct int
		want     int
	}{
		{"无战术不加成", 40, 0, 40},
		{"单战术不加成", 40, 1, 40},
		{"三战术加二十", 50, 3, 70},
		{"两战术加十", 55, 2, 65},
		{"高峰值多战术封顶", 95, 4, 100},
		{"恰好封顶", 80, 3, 100},
		{"峰值本已满分", 100, 1, 100},
	}
	for _, tc := range cases {
		if got := totalScore(tc.peak, tc.distinct); got != tc.want {
			t.Errorf("%s: totalScore(%d,%d) = %d, 期望 %d",
				tc.name, tc.peak, tc.distinct, got, tc.want)
		}
	}
}
