package storage

import (
	"errors"
	"net/netip"
	"time"
)

// 威胁情报读取预算复用 M4.32a 已冻结的 Verdict 语义。本文件只保护
// PostgreSQL/替代 Reader 的成功值，不改变 Provider、写穿或缓存行为。
const (
	MaxThreatIntelCategories       = 64
	MaxThreatIntelCategoryBytes    = 64
	MaxThreatIntelSources          = 32
	MaxThreatIntelSourceNameBytes  = 64
	MaxThreatIntelSourcesJSONBytes = 4 << 10
	MaxThreatIntelCountryBytes     = 2
)

// ErrInvalidThreatIntelResult 表示持久化 Reader 返回了畸形或超预算成功值。
// 错误不得包装 IP、类别、来源或 JSON 正文。
var ErrInvalidThreatIntelResult = errors.New("invalid threat intel result")

// ValidateThreatIntel 验证单条持久化信誉，并将身份冻结到本次规范查询键。
// 任一异常整条失败，禁止静默排序、截断或清洗旧事实。
func ValidateThreatIntel(item ThreatIntel, expectedIP string) error {
	expected, ok := canonicalThreatIntelIP(expectedIP)
	if !ok || item.IP != expected || item.Score < 0 || item.Score > 100 {
		return ErrInvalidThreatIntelResult
	}
	if item.Country != "" && !validThreatIntelCountry(item.Country) {
		return ErrInvalidThreatIntelResult
	}
	if !item.ExpiresAt.IsZero() && !validThreatIntelTime(item.ExpiresAt) {
		return ErrInvalidThreatIntelResult
	}
	if len(item.Categories) > MaxThreatIntelCategories || len(item.Sources) > MaxThreatIntelSources {
		return ErrInvalidThreatIntelResult
	}
	for i, category := range item.Categories {
		if !validThreatIntelToken(category, MaxThreatIntelCategoryBytes) ||
			(i > 0 && item.Categories[i-1] >= category) {
			return ErrInvalidThreatIntelResult
		}
	}
	for name, score := range item.Sources {
		if !validThreatIntelToken(name, MaxThreatIntelSourceNameBytes) || score < 0 || score > 100 {
			return ErrInvalidThreatIntelResult
		}
	}
	return nil
}

// CloneThreatIntel 冻结替代 Reader 可能继续修改的集合。
func CloneThreatIntel(item ThreatIntel) ThreatIntel {
	item.Categories = append([]string(nil), item.Categories...)
	if item.Sources != nil {
		sources := make(map[string]int, len(item.Sources))
		for name, score := range item.Sources {
			sources[name] = score
		}
		item.Sources = sources
	}
	return item
}

func canonicalThreatIntelIP(value string) (string, bool) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func validThreatIntelToken(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum || !isThreatIntelAlphaNumeric(value[0]) ||
		!isThreatIntelAlphaNumeric(value[len(value)-1]) {
		return false
	}
	separator := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case isThreatIntelAlphaNumeric(c):
			separator = false
		case c == '.', c == '_', c == '-':
			if separator {
				return false
			}
			separator = true
		default:
			return false
		}
	}
	return true
}

func isThreatIntelAlphaNumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func validThreatIntelCountry(value string) bool {
	return len(value) == MaxThreatIntelCountryBytes &&
		value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z'
}

func validThreatIntelTime(value time.Time) bool {
	_, err := value.MarshalJSON()
	return err == nil
}
