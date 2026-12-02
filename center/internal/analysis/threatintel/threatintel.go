// Package threatintel 为 center 提供 IP 信誉富化:给定一个 IP,聚合若干可注入的
// 情报来源(内建的保留地址分类器、离线 CIDR 黑名单、AbuseIPDB/OTX 等网络提供方),
// 产出一个 0-100 的确定性信誉分及类别集合,并带内存 TTL 缓存。它被分析流水线在
// finding 落库前调用,用于抬升携带网络实体的 finding 的严重度、标注情报,并据此
// 喂给 M2.6 自动封禁响应器 —— 从而闭合"检测 → 情报 → 处置"回路。
//
// 安全约束:本包只读地查询信誉,绝不回显任何凭据/密钥字节;网络提供方一律经由可
// 注入的 Doer 接口访问,故 Docker 门禁下的单测全部离线、确定性(httptest 打桩)。
// 缺少 API Key 时对应提供方直接禁用(构造函数返回 nil),优雅降级。
package threatintel

import (
	"context"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// 服务默认值。
const (
	// DefaultTTL 是内存缓存的默认存活时长。信誉变化缓慢,1h 足以显著削减重复查询,
	// 又不至于让新近拉黑迟迟不生效。
	DefaultTTL = time.Hour
	// DefaultMinScore 是抬升严重度的默认阈值信誉分:达到即视为值得处置。
	DefaultMinScore = 50
	// DefaultNegativeTTL 是"降级"裁决(本轮有提供方报错、聚合分可能被低估)的短缓存
	// 时长。它远短于 DefaultTTL:一次瞬时故障(429 限速/超时)不该让一个恶意 IP 按
	// 完整 TTL 被当作"干净"长期放过 —— 提供方几秒后恢复即应被重查;同时又不能为 0
	// (那样持续故障下每次查询都重打爆提供方,反而加剧限速)。
	DefaultNegativeTTL = 30 * time.Second
	// defaultCacheCap 是缓存条目上限,防止在遭遇海量独立 IP 扫描时内存无界增长。
	defaultCacheCap = 8192
	// provider 名称会进入裁决 Sources、数据库和日志上下文,必须是短小稳定标识。
	maxProviderNameBytes  = 64
	providerNameScanBytes = 256
)

// Assessment 是单个提供方对某 IP 的评估。Score 为该来源给出的 0-100 分;Categories
// 为其归类标签(如 "abuse"、"c2"、"scanner");Country 为其观测到的国家/地区码
// (best-effort,可空)。
type Assessment struct {
	Score      int
	Categories []string
	Country    string
}

// Provider 是一个可注入的情报来源。Lookup 返回该来源对 ip 的评估:当该来源对此 IP
// 无观点时返回 (Assessment{}, false, nil);网络错误经 error 返回,由 Service 记录
// 并跳过(best-effort:任一来源故障都不拖垮聚合)。实现必须并发安全。
type Provider interface {
	Name() string
	Lookup(ctx context.Context, ip net.IP) (Assessment, bool, error)
}

// Store 是可选的裁决持久化后端(M2.8),经 WithStore 注入。它把内存缓存扩展成一个
// 跨 worker、跨重启共享的信誉层:一个 worker 查到的恶意 IP 立即对全体可见,冷启动的
// worker 也无需重新拉打网络提供方。契约刻意窄且 best-effort —— 任一方法报错都由
// Service 记日志并跳过,绝不拖垮富化(检测→情报→处置回路不能因 DB 抖动而断)。
//
// 实现必须并发安全(Score 会被多协程并发调用)。约定:
//   - Get 只返回未过期的持久化裁决;缺失/已过期一律返回 found=false(非 error)。
//     返回的 expiresAt 供调用方据此为内存缓存计算剩余存活时长。
//   - Put 写入/刷新一条新鲜、完整的裁决及其过期时刻。仅由 Service 在"完整且有观点
//     (Score>0)"时调用 —— 保留地址、降级裁决、纯净(0 分)裁决都不会落库(见 Score)。
type Store interface {
	Get(ctx context.Context, ip string) (v Verdict, expiresAt time.Time, found bool, err error)
	Put(ctx context.Context, v Verdict, expiresAt time.Time) error
}

// Verdict 是聚合后的 IP 信誉裁决。
type Verdict struct {
	IP         string         // 规范化后的 IP 文本
	Score      int            // 0-100 聚合分(各来源取最大)
	Categories []string       // 去重、排序后的类别并集
	Sources    map[string]int // 来源名 -> 其给出的分
	Country    string         // 首个非空来源观测到的国家/地区码
	Reserved   bool           // 非路由/保留地址(私网、环回、链路本地……):短路,分为 0
}

// Service 聚合多个提供方并缓存裁决。对并发使用安全。
type Service struct {
	providers []Provider
	ttl       time.Duration
	log       *slog.Logger
	now       func() time.Time // 可注入时钟,便于缓存 TTL 的确定性测试
	store     Store            // 可选持久化后端(M2.8);nil => 仅用内存缓存

	mu    sync.Mutex
	cache map[string]cacheEntry
	cap   int
}

type cacheEntry struct {
	verdict   Verdict
	expiresAt time.Time
}

// NewService 组装信誉服务。传入的 nil 提供方会被过滤(便于把"无 Key 时返回 nil"的
// 构造结果直接传进来 —— 但注意 Go 的"带类型 nil 指针装入接口非 nil"陷阱:调用方应
// 用具体指针的非空判断后再追加,见 cmd/worker 的 buildThreatIntel)。ttl<=0 回落到
// DefaultTTL;log 为 nil 用 slog.Default()。
func NewService(ttl time.Duration, log *slog.Logger, providers ...Provider) *Service {
	ps := make([]Provider, 0, min(len(providers), maxProviders))
	providerScanLimit := min(len(providers), maxProviders*4)
	for _, p := range providers[:providerScanLimit] {
		if len(ps) >= maxProviders {
			break
		}
		if p != nil {
			ps = append(ps, p)
		}
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		providers: ps,
		ttl:       ttl,
		log:       log,
		now:       time.Now,
		cache:     make(map[string]cacheEntry),
		cap:       defaultCacheCap,
	}
}

// WithStore 挂上一个可选的持久化后端(M2.8),开启裁决的读穿/写穿,返回接收者便于
// 链式调用。与 WithThreatIntel 等 opt-in 一致:store 为 nil(或 s 为 nil)时原样返回、
// 持久化保持关闭,行为与之前逐字一致。store 非 nil 时,Score 会在查询提供方前先读库
// (冷启动/跨 worker 复用),并在得到完整且有观点的裁决后写库 —— 全程 best-effort。
func (s *Service) WithStore(store Store) *Service {
	if s == nil || store == nil {
		return s
	}
	s.store = store
	return s
}

// Providers 返回已装配的评分提供方数目(内建的保留地址分类器不计入)。调用方据此
// 判断是否值得启用富化:0 => 无评分来源,启用无从抬升任何严重度。
func (s *Service) Providers() int {
	if s == nil {
		return 0
	}
	return len(s.providers)
}

// Score 计算 ip 的聚合信誉裁决。ipStr 不可解析或 s 为 nil 时返回 (Verdict{}, false)。
// 保留/非路由地址短路返回 Reserved 裁决(分为 0,不触达任何网络提供方,也绝不读写
// 持久化后端 —— 既省成本,又避免把内网/保留地址误当外部威胁)。其余先看内存缓存,
// 未命中再读持久化后端(M2.8 冷启动/跨 worker 复用),仍未命中才查询全部提供方并聚合;
// 得到完整且有观点的裁决后写回持久化后端。全部持久化交互均 best-effort。
func (s *Service) Score(ctx context.Context, ipStr string) (Verdict, bool) {
	if s == nil {
		return Verdict{}, false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return Verdict{}, false
	}
	key := ip.String() // 规范化(压缩 v6、去多余零),使缓存键与来源查询一致
	if cat, ok := classifyReserved(ip); ok {
		return Verdict{IP: key, Reserved: true, Categories: []string{cat}}, true
	}
	if v, ok := s.cacheGet(key); ok {
		return v, true
	}
	// 读穿:内存未命中时先问持久化后端。命中则按其剩余存活时长回填内存缓存(不超过
	// 库里记录的 expires_at,避免本进程把已判过期的裁决续命),直接返回,省掉提供方查询。
	if v, ok := s.loadFromStore(ctx, key); ok {
		return v, true
	}
	v, complete := s.query(ctx, key, ip)
	// 完整裁决按正常 TTL 缓存;降级裁决(有提供方报错、分可能被低估)只按短负缓存
	// TTL 存,确保提供方恢复后很快重查,而不会把恶意 IP 掩盖一整个 TTL。
	ttl := s.ttl
	if !complete {
		ttl = s.negativeTTL()
	}
	s.cacheSet(key, v, ttl)
	// 写穿:仅把"完整(无提供方报错)且有观点(Score>0)"的新鲜裁决落库。降级裁决可能
	// 被低估、纯净的 0 分裁决无情报价值且在扫描风暴下会撑爆表 —— 都不写。保留地址已在
	// 上方短路,不会走到这里。best-effort:落库失败只记日志,照常返回裁决。
	if s.store != nil && complete && v.Score > 0 {
		if failed := callStorePut(s.store, ctx, v, s.now().Add(s.ttl)); failed {
			s.log.Warn("threatintel: persist verdict failed", "ip", key)
		}
	}
	return v, true
}

// loadFromStore 尝试从持久化后端读取一条未过期的裁决。store 未注入、未命中或后端报错
// (best-effort,记日志后当作未命中)时返回 ok=false,让调用方回落到提供方查询。命中
// 时按 expiresAt 相对当前时钟的剩余时长回填内存缓存(剩余<=0 则不回填,极端时钟边界的
// 兜底),使后续同进程查询走内存。
func (s *Service) loadFromStore(ctx context.Context, key string) (Verdict, bool) {
	if s.store == nil {
		return Verdict{}, false
	}
	v, expiresAt, ok, failed := callStoreGet(s.store, ctx, key)
	if failed {
		s.log.Warn("threatintel: load verdict failed", "ip", key)
		return Verdict{}, false
	}
	if !ok {
		return Verdict{}, false
	}
	v = sanitizeVerdict(key, v)
	if rem := expiresAt.Sub(s.now()); rem > 0 {
		s.cacheSet(key, v, rem)
	}
	return v, true
}

// query 顺序访问全部提供方并聚合:分取最大、类别取并集、国家取首个非空、逐来源记
// 其原始分。任一提供方报错记日志并跳过(best-effort)。返回的 complete 表示本轮是否
// 每个提供方都无错误应答:任一提供方报错即为 false —— 此时聚合分可能被低估(漏掉了
// 报错来源的观点),调用方据此改用更短的负缓存 TTL。注意:提供方返回 (_, false, nil)
// 是"无观点"的正常结果,不算降级。
func (s *Service) query(ctx context.Context, key string, ip net.IP) (Verdict, bool) {
	v := Verdict{IP: key, Sources: map[string]int{}}
	catSet := map[string]struct{}{}
	complete := true
	for i, p := range s.providers {
		name, a, ok, failed := callProvider(ctx, p, ip)
		if failed {
			s.log.Warn("threatintel: provider lookup failed",
				"provider_index", i, "ip", key)
			complete = false
			continue
		}
		if !ok {
			continue
		}
		score := clampScore(a.Score)
		v.Sources[name] = score
		if score > v.Score {
			v.Score = score
		}
		for _, c := range a.Categories {
			if len(catSet) >= maxVerdictCategories {
				break
			}
			if c = strings.TrimSpace(c); c != "" {
				catSet[c] = struct{}{}
			}
		}
		if v.Country == "" && a.Country != "" {
			v.Country = a.Country
		}
	}
	v.Categories = sortedKeys(catSet)
	return v, complete
}

// callProvider 在同一 goroutine 隔离 Provider 的 Name/Lookup panic 与 error。
// recovered value 和 error 正文绝不越过此边界；名称必须先规范化才可进入裁决。
func callProvider(ctx context.Context, p Provider, ip net.IP) (name string, a Assessment, ok, failed bool) {
	defer func() {
		if recover() != nil {
			name = ""
			a = Assessment{}
			ok = false
			failed = true
		}
	}()
	name = sanitizeProviderName(p.Name())
	if name == "" {
		return "", Assessment{}, false, true
	}
	a, ok, err := p.Lookup(ctx, ip)
	if err != nil {
		return "", Assessment{}, false, true
	}
	return name, sanitizeAssessment(a), ok, false
}

// sanitizeProviderName 只保留小写 ASCII 标识字符。先限制原始扫描量,避免一个很短的
// Sources 键仍要求遍历任意大的扩展元数据。
func sanitizeProviderName(name string) string {
	if len(name) > providerNameScanBytes {
		name = name[:providerNameScanBytes]
	}
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	b.Grow(min(len(name), maxProviderNameBytes))
	separator := false
	for i := 0; i < len(name) && b.Len() < maxProviderNameBytes; i++ {
		c := name[i]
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

// callStoreGet/Put 维持 Store 的 best-effort 契约：panic 与 error 都只表示本次
// 后端交互失败,绝不把扩展错误对象或 recovered value 带回上层。
func callStoreGet(store Store, ctx context.Context, ip string) (v Verdict, expiresAt time.Time, found, failed bool) {
	defer func() {
		if recover() != nil {
			v = Verdict{}
			expiresAt = time.Time{}
			found = false
			failed = true
		}
	}()
	v, expiresAt, found, err := store.Get(ctx, ip)
	return v, expiresAt, found, err != nil
}

func callStorePut(store Store, ctx context.Context, v Verdict, expiresAt time.Time) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.Put(ctx, v, expiresAt) != nil
}

// negativeTTL 是降级裁决的短缓存时长:取 DefaultNegativeTTL 与正缓存 TTL 的较小者,
// 使配置了极短 TTL 的部署下负缓存也不会反而更长。
func (s *Service) negativeTTL() time.Duration {
	if s.ttl < DefaultNegativeTTL {
		return s.ttl
	}
	return DefaultNegativeTTL
}

func (s *Service) cacheGet(key string) (Verdict, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[key]
	if !ok {
		return Verdict{}, false
	}
	if !s.now().Before(e.expiresAt) { // 已过期
		delete(s.cache, key)
		return Verdict{}, false
	}
	return e.verdict, true
}

func (s *Service) cacheSet(key string, v Verdict, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= s.cap {
		s.purgeExpiredLocked()
		if len(s.cache) >= s.cap {
			// 仍超上限:丢弃任意一个条目以留出空间(近似,非严格 LRU;正常负载下
			// 极难触发,此处仅为无界增长兜底)。
			for k := range s.cache {
				delete(s.cache, k)
				break
			}
		}
	}
	s.cache[key] = cacheEntry{verdict: v, expiresAt: s.now().Add(ttl)}
}

func (s *Service) purgeExpiredLocked() {
	now := s.now()
	for k, e := range s.cache {
		if !now.Before(e.expiresAt) {
			delete(s.cache, k)
		}
	}
}

// Severity 把信誉分映射到 severity_t 词表,供富化处 只抬升 使用:分数低于 minScore
// 返回 ""(不足以改变严重度);达到阈值抬到 "high"(与自动封禁默认阈值对齐),极高
// (>=85)抬到 "critical"。故意不返回 medium/low —— 情报富化只用于把边界事件推过
// 处置线,而非下调既有判定。
func Severity(score, minScore int) string {
	if score < minScore {
		return ""
	}
	if score >= 85 {
		return "critical"
	}
	return "high"
}

func clampScore(n int) int {
	switch {
	case n < 0:
		return 0
	case n > 100:
		return 100
	default:
		return n
	}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
