package threatintel

// blocklist.go 的单元测试:解析(注释/空行/默认分与类别/坏分行报错)、最长前缀优先、
// 同前缀高分优先、无匹配、以及非法 CIDR 汇总报错但合法条目仍可用。

import (
	"context"
	"net"
	"strings"
	"testing"
)

func lookup(t *testing.T, b *Blocklist, ipStr string) (Assessment, bool) {
	t.Helper()
	ip := net.ParseIP(ipStr)
	if ip == nil {
		t.Fatalf("bad test ip %q", ipStr)
	}
	a, ok, err := b.Lookup(context.Background(), ip)
	if err != nil {
		t.Fatalf("Lookup(%s): unexpected err %v", ipStr, err)
	}
	return a, ok
}

func TestBlocklistLongestPrefixWins(t *testing.T) {
	b, err := NewBlocklist([]BlocklistRule{
		{CIDR: "10.0.0.0/8", Score: 30, Category: "broad"},
		{CIDR: "10.1.2.0/24", Score: 90, Category: "specific"},
	})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	// 命中 /24(更具体)优先,即便 /8 也覆盖它。
	a, ok := lookup(t, b, "10.1.2.3")
	if !ok {
		t.Fatal("expected a match for 10.1.2.3")
	}
	if a.Score != 90 || len(a.Categories) != 1 || a.Categories[0] != "specific" {
		t.Errorf("got score=%d cats=%v, want 90 [specific]", a.Score, a.Categories)
	}
	// 只被 /8 覆盖的地址取 /8。
	a, ok = lookup(t, b, "10.9.9.9")
	if !ok || a.Score != 30 || a.Categories[0] != "broad" {
		t.Errorf("got %+v ok=%v, want score 30 [broad]", a, ok)
	}
}

func TestBlocklistSamePrefixHigherScoreWins(t *testing.T) {
	b, err := NewBlocklist([]BlocklistRule{
		{CIDR: "203.0.113.0/24", Score: 40, Category: "low"},
		{CIDR: "203.0.113.0/24", Score: 80, Category: "high"},
	})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	a, ok := lookup(t, b, "203.0.113.7")
	if !ok || a.Score != 80 || a.Categories[0] != "high" {
		t.Errorf("got %+v ok=%v, want score 80 [high]", a, ok)
	}
}

func TestBlocklistNoMatch(t *testing.T) {
	b, _ := NewBlocklist([]BlocklistRule{{CIDR: "10.0.0.0/8", Score: 50}})
	if _, ok := lookup(t, b, "8.8.8.8"); ok {
		t.Error("8.8.8.8 must not match a 10/8 blocklist")
	}
}

func TestBlocklistInvalidCIDRAggregatedButUsable(t *testing.T) {
	b, err := NewBlocklist([]BlocklistRule{
		{CIDR: "not-a-cidr", Score: 100},
		{CIDR: "1.2.3.0/24", Score: 70, Category: "bad"},
	})
	if err == nil {
		t.Fatal("expected an error naming the invalid CIDR")
	}
	if !strings.Contains(err.Error(), "not-a-cidr") {
		t.Errorf("error should name the bad CIDR, got %v", err)
	}
	// 合法条目仍然装入并可命中。
	if a, ok := lookup(t, b, "1.2.3.4"); !ok || a.Score != 70 {
		t.Errorf("valid rule must still match: %+v ok=%v", a, ok)
	}
}

func TestParseBlocklist(t *testing.T) {
	feed := `
# 注释行
10.0.0.0/8

192.0.2.0/24 60 scanner
203.0.113.0/24 85
`
	rules, err := ParseBlocklist(strings.NewReader(feed))
	if err != nil {
		t.Fatalf("ParseBlocklist: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("got %d rules, want 3", len(rules))
	}
	// 仅 CIDR:默认 score 100、category blocklist。
	if rules[0].CIDR != "10.0.0.0/8" || rules[0].Score != 100 || rules[0].Category != "blocklist" {
		t.Errorf("rule0 = %+v, want defaults", rules[0])
	}
	// CIDR + score + category。
	if rules[1].Score != 60 || rules[1].Category != "scanner" {
		t.Errorf("rule1 = %+v, want score 60 scanner", rules[1])
	}
	// CIDR + score(category 仍默认)。
	if rules[2].Score != 85 || rules[2].Category != "blocklist" {
		t.Errorf("rule2 = %+v, want score 85 blocklist", rules[2])
	}
}

func TestParseBlocklistBadScore(t *testing.T) {
	_, err := ParseBlocklist(strings.NewReader("10.0.0.0/8 notanumber cat"))
	if err == nil {
		t.Fatal("expected an error for a non-integer score")
	}
	if !strings.Contains(err.Error(), "line 1") {
		t.Errorf("error should carry the line number, got %v", err)
	}
}

// 空/默认类别经 NewBlocklist 落到 "blocklist"。
func TestBlocklistDefaultCategory(t *testing.T) {
	b, _ := NewBlocklist([]BlocklistRule{{CIDR: "5.5.5.0/24", Score: 50}})
	a, ok := lookup(t, b, "5.5.5.5")
	if !ok || a.Categories[0] != "blocklist" {
		t.Errorf("got %+v, want default category blocklist", a)
	}
}
