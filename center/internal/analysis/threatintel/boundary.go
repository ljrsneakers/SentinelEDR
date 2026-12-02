package threatintel

import (
	"errors"
	"io"
	"sort"
	"strings"
)

const (
	maxProviderResponseBytes int64 = 1 << 20
	maxProviders                   = 32
	maxAssessmentCategories        = 32
	maxVerdictCategories           = 64
	maxCategoryBytes               = 64
	categoryScanBytes              = 256
	maxVerdictSources              = 32
)

// readProviderBody 多读一个字节以区分“恰好到上限”与“已经超限”。读取错误和
// 超限均返回合成错误,绝不携带响应正文或 Reader 的原始 error。
func readProviderBody(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxProviderResponseBytes+1))
	if err != nil {
		return nil, errors.New("threatintel response read failed")
	}
	if int64(len(raw)) > maxProviderResponseBytes {
		return nil, errors.New("threatintel response exceeds limit")
	}
	return raw, nil
}

func sanitizeAssessment(a Assessment) Assessment {
	a.Score = clampScore(a.Score)
	a.Country = sanitizeCountry(a.Country)
	a.Categories = sanitizeCategories(a.Categories, maxAssessmentCategories)
	return a
}

// sanitizeVerdict 不信任持久化适配器返回的 JSONB 投影。IP 恒绑定当前查询键,
// 公网查询不得被 Store 伪造成 Reserved,其余动态集合按与 Provider 相同的预算收敛。
func sanitizeVerdict(key string, v Verdict) Verdict {
	v.IP = key
	v.Score = clampScore(v.Score)
	v.Reserved = false
	v.Country = sanitizeCountry(v.Country)
	v.Categories = sanitizeCategories(v.Categories, maxVerdictCategories)

	sources := make(map[string]int, min(len(v.Sources), maxVerdictSources))
	if len(v.Sources) <= maxVerdictSources {
		names := make([]string, 0, len(v.Sources))
		for name := range v.Sources {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, rawName := range names {
			name := sanitizeProviderName(rawName)
			if name == "" {
				continue
			}
			score := clampScore(v.Sources[rawName])
			if previous, exists := sources[name]; !exists || score > previous {
				sources[name] = score
			}
		}
	}
	v.Sources = sources
	return v
}

func sanitizeCategories(categories []string, limit int) []string {
	if limit <= 0 || len(categories) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(categories), limit))
	scanLimit := min(len(categories), limit*4)
	for _, category := range categories[:scanLimit] {
		if len(seen) >= limit {
			break
		}
		category = sanitizeCategory(category)
		if category != "" {
			seen[category] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

func sanitizeCategory(category string) string {
	if len(category) > categoryScanBytes {
		category = category[:categoryScanBytes]
	}
	category = strings.ToLower(strings.TrimSpace(category))
	var b strings.Builder
	b.Grow(min(len(category), maxCategoryBytes))
	separator := false
	for i := 0; i < len(category) && b.Len() < maxCategoryBytes; i++ {
		c := category[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
			separator = false
		case c == '.', c == '_', c == '-':
			if b.Len() > 0 && !separator {
				b.WriteByte(c)
				separator = true
			}
		default:
			if b.Len() > 0 && !separator {
				b.WriteByte('_')
				separator = true
			}
		}
	}
	return strings.Trim(b.String(), "._-")
}

func sanitizeCountry(country string) string {
	country = strings.TrimSpace(country)
	if len(country) != 2 {
		return ""
	}
	a, b := country[0], country[1]
	if a >= 'a' && a <= 'z' {
		a -= 'a' - 'A'
	}
	if b >= 'a' && b <= 'z' {
		b -= 'a' - 'A'
	}
	if a < 'A' || a > 'Z' || b < 'A' || b > 'Z' {
		return ""
	}
	return string([]byte{a, b})
}
