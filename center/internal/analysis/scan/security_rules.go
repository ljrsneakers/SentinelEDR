package scan

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/rules"
	"github.com/sentineledr/center/internal/storage"
)

const defaultSecurityRuleCacheTTL = 30 * time.Second

const (
	maxEnabledSecurityRules      = storage.MaxEnabledSecurityRules
	maxRuntimeRuleNameBytes      = rules.MaxNameRunes * 4
	maxRuntimeRuleTokenBytes     = 64
	maxRuntimeRuleDataValueBytes = 128 * 4
	maxRuntimeSourceSeverities   = 5
	maxRuntimeRequiredEntityKeys = 6
	maxRuntimeDataEquals         = 8
)

var errSecurityRuleLoad = errors.New("security rule load failed")

type cachedSecurityRules struct {
	rules     []rules.Rule
	expiresAt time.Time
}

// securityRuleEvaluator 是 Worker 的租户规则缓存。规则切片只在装载时创建，此后只读，
// 因而并发消费者可安全共享；singleflight 折叠同租户同时过期造成的数据库尖峰。
type securityRuleEvaluator struct {
	reader storage.SecurityRuleReader
	ttl    time.Duration
	now    func() time.Time
	mu     sync.RWMutex
	cache  map[string]cachedSecurityRules
	group  singleflight.Group
}

func newSecurityRuleEvaluator(reader storage.SecurityRuleReader, ttl time.Duration) *securityRuleEvaluator {
	if reader == nil {
		return nil
	}
	if ttl <= 0 {
		ttl = defaultSecurityRuleCacheTTL
	}
	return &securityRuleEvaluator{
		reader: reader,
		ttl:    ttl,
		now:    time.Now,
		cache:  make(map[string]cachedSecurityRules),
	}
}

// bestMatch 返回确定性的最高优先命中：先严重度、再分数、最后按 id 排序。加载错误
// 交给 Processor 记录并按“无租户规则”降级，不影响 Agent/AI 原有检测链。
func (e *securityRuleEvaluator) bestMatch(ctx context.Context, orgID string, event model.Event) (rules.Rule, bool, error) {
	if e == nil {
		return rules.Rule{}, false, nil
	}
	loaded, err := e.load(ctx, orgID)
	if err != nil {
		return rules.Rule{}, false, err
	}
	for _, rule := range loaded {
		if rules.Match(rule, event) {
			return rule, true, nil
		}
	}
	return rules.Rule{}, false, nil
}

func (e *securityRuleEvaluator) load(ctx context.Context, orgID string) ([]rules.Rule, error) {
	now := e.now()
	e.mu.RLock()
	cached, ok := e.cache[orgID]
	e.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.rules, nil
	}

	value, err, _ := e.group.Do(orgID, func() (any, error) {
		now := e.now()
		e.mu.RLock()
		cached, ok := e.cache[orgID]
		e.mu.RUnlock()
		if ok && now.Before(cached.expiresAt) {
			return cached.rules, nil
		}
		loaded, failed := callListEnabledSecurityRules(e.reader, ctx, orgID)
		if failed {
			return nil, errSecurityRuleLoad
		}
		loaded, valid := normalizeRuntimeSecurityRules(loaded)
		if !valid {
			return nil, errSecurityRuleLoad
		}
		// 存储查询已经按 schema 隔离；这里再稳定排序，避免 PostgreSQL 枚举排序或
		// 同分记录顺序变化导致不同 Worker 选择不同的 rule_id。
		sort.Slice(loaded, func(i, j int) bool {
			left, right := loaded[i], loaded[j]
			if rules.SeverityRank(left.Severity) != rules.SeverityRank(right.Severity) {
				return rules.SeverityRank(left.Severity) > rules.SeverityRank(right.Severity)
			}
			if left.Score != right.Score {
				return left.Score > right.Score
			}
			return left.ID < right.ID
		})
		e.mu.Lock()
		e.cache[orgID] = cachedSecurityRules{rules: loaded, expiresAt: now.Add(e.ttl)}
		e.mu.Unlock()
		return loaded, nil
	})
	if err != nil {
		return nil, err
	}
	loaded, ok := value.([]rules.Rule)
	if !ok {
		return nil, nil
	}
	return loaded, nil
}

// callListEnabledSecurityRules 隔离可选租户规则读取器。规则加载发生在原始事件已经
// 持久化之后，Reader panic/error 只能让本次处理回退内置检测，不能触发事件重投。
// 原始 error 与 recovered value 均不越过本函数，避免数据库或扩展正文进入日志。
func callListEnabledSecurityRules(reader storage.SecurityRuleReader, ctx context.Context, orgID string) (loaded []rules.Rule, failed bool) {
	defer func() {
		if recover() != nil {
			loaded = nil
			failed = true
		}
	}()
	loaded, err := reader.ListEnabledSecurityRules(ctx, orgID)
	return loaded, err != nil
}

// normalizeRuntimeSecurityRules 对 Reader 的成功值做 Worker 侧二次围栏。API 校验不能
// 代替接口边界校验：测试替身、未来适配器或异常存量数据都可能绕过写入口。整批超过
// 上限或任一规则畸形时失败关闭为“无租户规则”，不截断执行一个依赖返回顺序的子集。
// 返回值深拷贝所有可变集合，防止 Reader 在缓存期修改原对象造成规则漂移或数据竞态。
func normalizeRuntimeSecurityRules(loaded []rules.Rule) ([]rules.Rule, bool) {
	if len(loaded) > maxEnabledSecurityRules {
		return nil, false
	}
	normalized := make([]rules.Rule, 0, len(loaded))
	seen := make(map[string]struct{}, len(loaded))
	for _, rule := range loaded {
		if !validRuntimeRuleShape(rule) {
			return nil, false
		}
		// PostgreSQL UUID 文本是小写，但替代 Reader 可能返回大小写别名。同一身份
		// 携带不同内容时不得让输入顺序决定 bestMatch；先冻结规范身份再去重。
		rule.ID = strings.ToLower(rule.ID)
		if _, exists := seen[rule.ID]; exists {
			return nil, false
		}
		seen[rule.ID] = struct{}{}
		input, err := rules.NormalizeAndValidate(rules.Input{
			Name:       rule.Name,
			Category:   rule.Category,
			Conditions: rule.Conditions,
			Score:      rule.Score,
			Severity:   rule.Severity,
			Enabled:    rule.Enabled,
		})
		if err != nil {
			return nil, false
		}
		rule.Name = input.Name
		rule.Category = input.Category
		rule.Conditions = input.Conditions
		rule.Conditions.DataEquals = cloneStringMap(input.Conditions.DataEquals)
		rule.Score = input.Score
		rule.Severity = input.Severity
		rule.Enabled = input.Enabled
		normalized = append(normalized, rule)
	}
	return normalized, true
}

func validRuntimeRuleShape(rule rules.Rule) bool {
	if !rule.Enabled || rule.Conditions.Schema != rules.SchemaEventV1 || !validUUIDText(rule.ID) {
		return false
	}
	if len(rule.Name) > maxRuntimeRuleNameBytes ||
		len(rule.Category) > maxRuntimeRuleTokenBytes ||
		len(rule.Severity) > maxRuntimeRuleTokenBytes ||
		len(rule.Conditions.Schema) > maxRuntimeRuleTokenBytes ||
		len(rule.Conditions.SourceSeverities) > maxRuntimeSourceSeverities ||
		len(rule.Conditions.RequiredEntityKeys) > maxRuntimeRequiredEntityKeys ||
		len(rule.Conditions.DataEquals) > maxRuntimeDataEquals {
		return false
	}
	for _, value := range rule.Conditions.SourceSeverities {
		if len(value) > maxRuntimeRuleTokenBytes {
			return false
		}
	}
	for _, value := range rule.Conditions.RequiredEntityKeys {
		if len(value) > maxRuntimeRuleTokenBytes {
			return false
		}
	}
	for key, value := range rule.Conditions.DataEquals {
		if len(key) > maxRuntimeRuleTokenBytes || len(value) > maxRuntimeRuleDataValueBytes {
			return false
		}
	}
	return true
}

func validUUIDText(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return false
			}
			continue
		}
		if !isHexASCII(value[i]) {
			return false
		}
	}
	return true
}

func isHexASCII(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func cloneStringMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}
