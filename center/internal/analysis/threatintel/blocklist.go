package threatintel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// BlocklistRule 是一条离线黑名单规则:一个 CIDR 段及其命中时贡献的分与类别。
type BlocklistRule struct {
	CIDR     string
	Score    int
	Category string
}

type blocklistEntry struct {
	net      *net.IPNet
	ones     int // 前缀长度,用于最长前缀优先
	score    int
	category string
}

// Blocklist 是一个纯离线、确定性的 CIDR 黑名单情报提供方。命中时取最长前缀匹配项
// (更具体者优先);同前缀长度下取更高分者。它不做任何网络访问,故 Docker 门禁下
// 完全可复现。适合装载本地威胁情报订阅(Spamhaus DROP、Feodo、自建黑名单等)。
type Blocklist struct {
	entries []blocklistEntry
}

// NewBlocklist 从规则集构建黑名单。非法 CIDR 被跳过并汇总进返回的 error(便于加载
// 方决定是否容忍部分坏行);合法条目照常装入,故返回的 *Blocklist 始终可用(最坏
// 情况是永不命中)。
func NewBlocklist(rules []BlocklistRule) (*Blocklist, error) {
	b := &Blocklist{}
	var bad []string
	for _, r := range rules {
		_, n, err := net.ParseCIDR(strings.TrimSpace(r.CIDR))
		if err != nil {
			bad = append(bad, r.CIDR)
			continue
		}
		ones, _ := n.Mask.Size()
		cat := strings.TrimSpace(r.Category)
		if cat == "" {
			cat = "blocklist"
		}
		b.entries = append(b.entries, blocklistEntry{
			net:      n,
			ones:     ones,
			score:    clampScore(r.Score),
			category: cat,
		})
	}
	if len(bad) > 0 {
		return b, fmt.Errorf("threatintel: %d invalid blocklist CIDR(s): %s", len(bad), strings.Join(bad, ", "))
	}
	return b, nil
}

func (b *Blocklist) Name() string { return "blocklist" }

// Lookup 返回最长前缀匹配规则的评估;无匹配返回 (_, false, nil)。
func (b *Blocklist) Lookup(_ context.Context, ip net.IP) (Assessment, bool, error) {
	best := -1
	for i := range b.entries {
		e := &b.entries[i]
		if !e.net.Contains(ip) {
			continue
		}
		if best < 0 {
			best = i
			continue
		}
		cur := &b.entries[best]
		if e.ones > cur.ones || (e.ones == cur.ones && e.score > cur.score) {
			best = i
		}
	}
	if best < 0 {
		return Assessment{}, false, nil
	}
	e := b.entries[best]
	return Assessment{Score: e.score, Categories: []string{e.category}}, true, nil
}

// ParseBlocklist 解析文本黑名单:每行 "CIDR [score] [category]",以 # 起行为注释、
// 空行忽略。score 缺省 100,category 缺省 "blocklist"。返回的规则可直接交给
// NewBlocklist。一行的 score 字段非整数时返回带行号的错误(拒绝静默吞坏行)。
func ParseBlocklist(r io.Reader) ([]BlocklistRule, error) {
	var rules []BlocklistRule
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		rule := BlocklistRule{CIDR: fields[0], Score: 100, Category: "blocklist"}
		if len(fields) >= 2 {
			n, err := strconv.Atoi(fields[1])
			if err != nil {
				return nil, fmt.Errorf("threatintel: blocklist line %d: bad score %q", line, fields[1])
			}
			rule.Score = n
		}
		if len(fields) >= 3 {
			rule.Category = fields[2]
		}
		rules = append(rules, rule)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}
