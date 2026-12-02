package threatintel

// threatintel.go 的白盒单元测试:保留地址短路(不触达提供方)、多来源聚合(取最大分/
// 类别并集/来源逐记/首个国家)、不可解析 IP 与 nil 服务、缓存命中与过期(注入时钟)、
// Providers 计数与 nil 过滤,以及 Severity/clampScore 纯函数。

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeProvider 是一个记账式 Provider:统计被调用次数,并按配置返回评估/错误。
type fakeProvider struct {
	name   string
	assess Assessment
	ok     bool
	err    error
	calls  int
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Lookup(_ context.Context, _ net.IP) (Assessment, bool, error) {
	f.calls++
	return f.assess, f.ok, f.err
}

func TestScoreNilServiceAndBadIP(t *testing.T) {
	var s *Service
	if _, ok := s.Score(context.Background(), "8.8.8.8"); ok {
		t.Error("nil service must return ok=false")
	}
	s = NewService(0, nil)
	if _, ok := s.Score(context.Background(), "not-an-ip"); ok {
		t.Error("unparseable ip must return ok=false")
	}
}

func TestScoreReservedShortCircuits(t *testing.T) {
	fp := &fakeProvider{name: "should-not-run", assess: Assessment{Score: 100}, ok: true}
	s := NewService(time.Hour, nil, fp)
	v, ok := s.Score(context.Background(), "10.0.0.1")
	if !ok {
		t.Fatal("reserved ip should still return a verdict")
	}
	if !v.Reserved || v.Score != 0 {
		t.Errorf("reserved verdict = %+v, want Reserved score 0", v)
	}
	if len(v.Categories) != 1 || v.Categories[0] != "private" {
		t.Errorf("categories = %v, want [private]", v.Categories)
	}
	if fp.calls != 0 {
		t.Errorf("provider was called %d times for a reserved ip; must be short-circuited", fp.calls)
	}
}

func TestScoreAggregatesMaxUnionSources(t *testing.T) {
	a := &fakeProvider{name: "a", assess: Assessment{Score: 40, Categories: []string{"scanner"}, Country: "NL"}, ok: true}
	b := &fakeProvider{name: "b", assess: Assessment{Score: 90, Categories: []string{"c2", "scanner"}}, ok: true}
	c := &fakeProvider{name: "c", ok: false}               // 无观点
	d := &fakeProvider{name: "d", err: errors.New("boom")} // 报错被跳过
	s := NewService(time.Hour, nil, a, b, c, d)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok {
		t.Fatal("expected a verdict")
	}
	if v.Score != 90 {
		t.Errorf("aggregate score = %d, want 90 (max)", v.Score)
	}
	if !reflect.DeepEqual(v.Categories, []string{"c2", "scanner"}) {
		t.Errorf("categories = %v, want sorted union [c2 scanner]", v.Categories)
	}
	if v.Country != "NL" {
		t.Errorf("country = %q, want NL (first non-empty)", v.Country)
	}
	wantSources := map[string]int{"a": 40, "b": 90}
	if !reflect.DeepEqual(v.Sources, wantSources) {
		t.Errorf("sources = %v, want %v (no-opinion/errored providers absent)", v.Sources, wantSources)
	}
}

type panicProvider struct {
	namePanic   any
	lookupPanic any
}

func (p *panicProvider) Name() string {
	if p.namePanic != nil {
		panic(p.namePanic)
	}
	return "panic-provider"
}

func (p *panicProvider) Lookup(_ context.Context, _ net.IP) (Assessment, bool, error) {
	panic(p.lookupPanic)
}

func TestScoreProviderPanicIsolatedWithoutLeakingValue(t *testing.T) {
	const secret = "sensitive-threatintel-provider-panic-sentinel"
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	healthy := &fakeProvider{name: "healthy", assess: Assessment{Score: 90, Categories: []string{"c2"}}, ok: true}
	s := NewService(time.Hour, log,
		&panicProvider{namePanic: secret},
		&panicProvider{lookupPanic: secret},
		healthy,
	)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 90 || v.Sources["healthy"] != 90 {
		t.Fatalf("healthy provider did not survive peer panic: verdict=%+v ok=%v", v, ok)
	}
	if got := logs.String(); strings.Count(got, "provider lookup failed") != 2 || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic provider logs: %q", got)
	}
}

func TestScoreProviderErrorAndNameAreSanitized(t *testing.T) {
	const secret = "sensitive-threatintel-provider-error-sentinel"
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	bad := &fakeProvider{name: "bad", err: errors.New(secret)}
	good := &fakeProvider{
		name:   "  Mixed\nProvider/" + strings.Repeat("X", 100),
		assess: Assessment{Score: 70},
		ok:     true,
	}
	s := NewService(time.Hour, log, bad, good)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 70 {
		t.Fatalf("unexpected verdict: %+v ok=%v", v, ok)
	}
	for name := range v.Sources {
		if len(name) == 0 || len(name) > maxProviderNameBytes || strings.ContainsAny(name, "\r\n/") {
			t.Fatalf("unsafe provider name survived: %q", name)
		}
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("provider error leaked: %q", logs.String())
	}
}

func TestScoreClampsProviderScore(t *testing.T) {
	over := &fakeProvider{name: "over", assess: Assessment{Score: 250}, ok: true}
	s := NewService(time.Hour, nil, over)
	v, _ := s.Score(context.Background(), "45.9.148.99")
	if v.Score != 100 || v.Sources["over"] != 100 {
		t.Errorf("out-of-range score not clamped: %+v", v)
	}
}

func TestScoreCachesUntilExpiry(t *testing.T) {
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 70}, ok: true}
	s := NewService(time.Hour, nil, fp)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	if _, ok := s.Score(context.Background(), "45.9.148.99"); !ok {
		t.Fatal("first score should succeed")
	}
	if fp.calls != 1 {
		t.Fatalf("first call should hit the provider once, got %d", fp.calls)
	}
	// 同一 IP 在 TTL 内再查:命中缓存,不再触达提供方。
	if _, ok := s.Score(context.Background(), "45.9.148.99"); !ok {
		t.Fatal("cached score should succeed")
	}
	if fp.calls != 1 {
		t.Errorf("second call within TTL should be cached, provider calls = %d, want 1", fp.calls)
	}
	// 越过 TTL 后:缓存失效,重新查询。
	now = now.Add(time.Hour + time.Second)
	if _, ok := s.Score(context.Background(), "45.9.148.99"); !ok {
		t.Fatal("post-expiry score should succeed")
	}
	if fp.calls != 2 {
		t.Errorf("after expiry the provider should be re-queried, calls = %d, want 2", fp.calls)
	}
}

// flakyProvider 前 failCalls 次调用返回错误(模拟 429/超时),之后恢复并返回预置评估。
type flakyProvider struct {
	failCalls int
	assess    Assessment
	calls     int
}

func (f *flakyProvider) Name() string { return "flaky" }
func (f *flakyProvider) Lookup(_ context.Context, _ net.IP) (Assessment, bool, error) {
	f.calls++
	if f.calls <= f.failCalls {
		return Assessment{}, false, errors.New("429 rate limited")
	}
	return f.assess, true, nil
}

// TestScoreDegradedVerdictUsesShortNegativeCache 锁定评审发现 #2 的修复:提供方报错
// 导致的降级裁决(分被低估,常为 0)只能按短负缓存 TTL 缓存 —— 提供方恢复后须很快被
// 重查,而不是把一个恶意 IP 按完整 TTL(默认 1h)当作"干净"长期放过。
func TestScoreDegradedVerdictUsesShortNegativeCache(t *testing.T) {
	fp := &flakyProvider{failCalls: 1, assess: Assessment{Score: 90, Categories: []string{"c2"}}}
	s := NewService(time.Hour, nil, fp)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	// T0:提供方报错 => 降级裁决(Score 0),入短负缓存。
	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 0 {
		t.Fatalf("degraded verdict = %+v ok=%v, want Score 0", v, ok)
	}
	if fp.calls != 1 {
		t.Fatalf("first call should hit the provider once, got %d", fp.calls)
	}

	// 负缓存 TTL 内(< 30s):仍读缓存、不重查(持续故障下不反复打爆提供方)。
	now = now.Add(DefaultNegativeTTL - time.Second)
	if v, _ := s.Score(context.Background(), "45.9.148.99"); v.Score != 0 {
		t.Errorf("within negative TTL should serve cached degraded verdict, got %+v", v)
	}
	if fp.calls != 1 {
		t.Errorf("within negative TTL provider must not be re-queried, calls = %d, want 1", fp.calls)
	}

	// 越过负缓存 TTL(但远未到正 TTL 1h):重查 => 提供方已恢复 => 恶意分 90 不再被掩盖。
	now = now.Add(2 * time.Second) // 现在 = T0 + 31s,仍 << 1h
	v, ok = s.Score(context.Background(), "45.9.148.99")
	if !ok {
		t.Fatal("post-negative-TTL score should succeed")
	}
	if fp.calls != 2 {
		t.Fatalf("after negative TTL the provider should be re-queried, calls = %d, want 2", fp.calls)
	}
	if v.Score != 90 {
		t.Errorf("recovered verdict score = %d, want 90 (malicious IP no longer masked)", v.Score)
	}

	// 恢复后的完整裁决按正 TTL 缓存:再过一个负缓存 TTL 仍命中缓存、不重查。
	now = now.Add(DefaultNegativeTTL + time.Second)
	if v, _ := s.Score(context.Background(), "45.9.148.99"); v.Score != 90 {
		t.Errorf("complete verdict should persist for the full TTL, got %+v", v)
	}
	if fp.calls != 2 {
		t.Errorf("complete verdict cached for full TTL, provider calls = %d, want 2", fp.calls)
	}
}

// TestNegativeTTLClampsToConfiguredTTL:负缓存 TTL 取 DefaultNegativeTTL 与正 TTL 的
// 较小者,配置了极短正 TTL 的部署下不会反而更长。
func TestNegativeTTLClampsToConfiguredTTL(t *testing.T) {
	if got := NewService(5*time.Second, nil).negativeTTL(); got != 5*time.Second {
		t.Errorf("negativeTTL() = %v, want 5s (clamped to configured TTL)", got)
	}
	if got := NewService(time.Hour, nil).negativeTTL(); got != DefaultNegativeTTL {
		t.Errorf("negativeTTL() = %v, want %v", got, DefaultNegativeTTL)
	}
}

func TestProvidersCountAndNilFilter(t *testing.T) {
	var typedNil *fakeProvider // 具体类型的 nil —— NewService 的接口 nil 过滤不会误删非 nil 接口
	_ = typedNil
	s := NewService(time.Hour, nil, &fakeProvider{name: "a"}, nil, &fakeProvider{name: "b"})
	if s.Providers() != 2 {
		t.Errorf("Providers() = %d, want 2 (nil interface filtered)", s.Providers())
	}
	var nilSvc *Service
	if nilSvc.Providers() != 0 {
		t.Errorf("nil service Providers() = %d, want 0", nilSvc.Providers())
	}
}

func TestSeverityMapping(t *testing.T) {
	cases := []struct {
		score, min int
		want       string
	}{
		{10, 50, ""},         // 未达阈值
		{49, 50, ""},         // 差 1 分
		{50, 50, "high"},     // 恰达阈值
		{84, 50, "high"},     // 高但非极高
		{85, 50, "critical"}, // 极高
		{100, 50, "critical"},
		{70, 80, ""}, // 阈值抬高后不再触发
	}
	for _, c := range cases {
		if got := Severity(c.score, c.min); got != c.want {
			t.Errorf("Severity(%d, %d) = %q, want %q", c.score, c.min, got, c.want)
		}
	}
}

func TestClampScore(t *testing.T) {
	cases := map[int]int{-5: 0, 0: 0, 50: 50, 100: 100, 101: 100, 9999: 100}
	for in, want := range cases {
		if got := clampScore(in); got != want {
			t.Errorf("clampScore(%d) = %d, want %d", in, got, want)
		}
	}
}

// fakeStore 是 Store 的测试替身:记账 Get/Put 调用并按配置返回命中/过期/错误,便于断言
// 读穿(命中跳过提供方并回填内存)与写穿(仅完整且有观点的裁决落库)的边界(M2.8)。
type fakeStore struct {
	getVerdict Verdict
	getExpires time.Time
	getFound   bool
	getErr     error
	getCalls   int

	putErr    error
	putCalls  int
	putLast   Verdict
	putExpiry time.Time
}

type panicStore struct {
	secret string
}

func (p *panicStore) Get(context.Context, string) (Verdict, time.Time, bool, error) {
	panic(p.secret)
}

func (p *panicStore) Put(context.Context, Verdict, time.Time) error {
	panic(p.secret)
}

func (f *fakeStore) Get(_ context.Context, _ string) (Verdict, time.Time, bool, error) {
	f.getCalls++
	return f.getVerdict, f.getExpires, f.getFound, f.getErr
}

func (f *fakeStore) Put(_ context.Context, v Verdict, expiresAt time.Time) error {
	f.putCalls++
	f.putLast = v
	f.putExpiry = expiresAt
	return f.putErr
}

// 读穿:内存未命中但库命中(未过期)时,直接返回库里裁决、绝不触达提供方,并按剩余
// 存活时长回填内存,使同进程二次查询既不打提供方也不再读库。
func TestScoreReadThroughServesStoreAndSkipsProviders(t *testing.T) {
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 100}, ok: true}
	st := &fakeStore{
		getFound:   true,
		getVerdict: Verdict{IP: "45.9.148.99", Score: 88, Categories: []string{"c2"}, Sources: map[string]int{"blocklist": 88}},
	}
	s := NewService(time.Hour, nil, fp).WithStore(st)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	st.getExpires = now.Add(30 * time.Minute) // 剩余 30m > 0 => 回填内存

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 88 {
		t.Fatalf("verdict = %+v ok=%v, want store hit score 88", v, ok)
	}
	if fp.calls != 0 {
		t.Errorf("provider called %d times; a store hit must skip providers", fp.calls)
	}
	if st.getCalls != 1 {
		t.Errorf("store Get calls = %d, want 1", st.getCalls)
	}
	if st.putCalls != 0 {
		t.Errorf("read-through must not write back; Put calls = %d", st.putCalls)
	}
	// 二次查询:回填的内存缓存命中,不再打提供方、也不再读库。
	if _, ok := s.Score(context.Background(), "45.9.148.99"); !ok {
		t.Fatal("second score should hit the memory cache")
	}
	if fp.calls != 0 || st.getCalls != 1 {
		t.Errorf("second call should be memory-cached; provider=%d storeGet=%d", fp.calls, st.getCalls)
	}
}

// 写穿:内存与库都未命中时查提供方,得到完整且有观点(Score>0)的裁决后落库一次,
// 过期时刻为 now + 正 TTL。
func TestScoreWriteThroughPersistsCompleteVerdict(t *testing.T) {
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 90, Categories: []string{"c2"}}, ok: true}
	st := &fakeStore{} // getFound=false => 读穿未命中
	s := NewService(time.Hour, nil, fp).WithStore(st)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 90 {
		t.Fatalf("verdict = %+v ok=%v, want provider score 90", v, ok)
	}
	if st.getCalls != 1 {
		t.Errorf("store Get = %d, want 1 (read-through miss)", st.getCalls)
	}
	if st.putCalls != 1 {
		t.Fatalf("store Put = %d, want 1 (write-through)", st.putCalls)
	}
	if st.putLast.Score != 90 {
		t.Errorf("persisted score = %d, want 90", st.putLast.Score)
	}
	if !st.putExpiry.Equal(now.Add(time.Hour)) {
		t.Errorf("persisted expiry = %v, want now+1h (%v)", st.putExpiry, now.Add(time.Hour))
	}
}

// 降级裁决(有提供方报错、分可能被低估)绝不写穿 —— 避免把一个可能被低估的裁决按完整
// TTL 长期播撒给全体 worker。
func TestScoreWriteThroughSkipsDegradedVerdict(t *testing.T) {
	fp := &flakyProvider{failCalls: 1, assess: Assessment{Score: 90}}
	st := &fakeStore{}
	s := NewService(time.Hour, nil, fp).WithStore(st)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	v, _ := s.Score(context.Background(), "45.9.148.99")
	if v.Score != 0 {
		t.Fatalf("degraded score = %d, want 0", v.Score)
	}
	if st.putCalls != 0 {
		t.Errorf("degraded verdict must not persist; Put = %d", st.putCalls)
	}
}

// 纯净裁决(所有提供方无观点、聚合 0 分)无情报价值,且扫描风暴下会把表撑爆:不写穿。
func TestScoreWriteThroughSkipsCleanVerdict(t *testing.T) {
	fp := &fakeProvider{name: "net", ok: false} // 无观点 => Score 0,但 complete
	st := &fakeStore{}
	s := NewService(time.Hour, nil, fp).WithStore(st)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 0 {
		t.Fatalf("verdict = %+v ok=%v, want clean score 0", v, ok)
	}
	if st.putCalls != 0 {
		t.Errorf("clean 0-score verdict must not persist; Put = %d", st.putCalls)
	}
}

// 保留/私网地址短路:绝不读也绝不写持久化后端(既省成本又避免把内网当外部威胁)。
func TestScoreReservedNeverTouchesStore(t *testing.T) {
	st := &fakeStore{getFound: true, getVerdict: Verdict{Score: 100}}
	s := NewService(time.Hour, nil, &fakeProvider{name: "x", ok: false}).WithStore(st)

	v, ok := s.Score(context.Background(), "10.0.0.1")
	if !ok || !v.Reserved {
		t.Fatalf("verdict = %+v ok=%v, want reserved", v, ok)
	}
	if st.getCalls != 0 || st.putCalls != 0 {
		t.Errorf("reserved must not touch store; get=%d put=%d", st.getCalls, st.putCalls)
	}
}

// 读穿后端报错时(best-effort)回落到提供方查询,裁决照常产出,并照常写穿。
func TestScoreStoreGetErrorFallsBackToProviders(t *testing.T) {
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 77}, ok: true}
	st := &fakeStore{getErr: errors.New("db down")}
	s := NewService(time.Hour, nil, fp).WithStore(st)

	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 77 {
		t.Fatalf("verdict = %+v ok=%v, want provider fallback score 77", v, ok)
	}
	if fp.calls != 1 {
		t.Errorf("provider should be queried on store error; calls = %d", fp.calls)
	}
	if st.putCalls != 1 {
		t.Errorf("write-through should still run after a Get error; Put = %d", st.putCalls)
	}
}

func TestScoreStorePanicIsBestEffortWithoutLeakingValue(t *testing.T) {
	const secret = "sensitive-threatintel-store-panic-sentinel"
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 77}, ok: true}
	s := NewService(time.Hour, log, fp).WithStore(&panicStore{secret: secret})

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 77 {
		t.Fatalf("store panic broke provider fallback: verdict=%+v ok=%v", v, ok)
	}
	got := logs.String()
	if !strings.Contains(got, "load verdict failed") || !strings.Contains(got, "persist verdict failed") || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic store logs: %q", got)
	}
}

func TestScoreStoreErrorsDoNotLeakValue(t *testing.T) {
	const secret = "sensitive-threatintel-store-error-sentinel"
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 77}, ok: true}
	st := &fakeStore{getErr: errors.New(secret), putErr: errors.New(secret)}
	s := NewService(time.Hour, log, fp).WithStore(st)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 77 {
		t.Fatalf("store errors broke provider fallback: verdict=%+v ok=%v", v, ok)
	}
	got := logs.String()
	if !strings.Contains(got, "load verdict failed") || !strings.Contains(got, "persist verdict failed") || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic store error logs: %q", got)
	}
}

// 写穿失败是 best-effort:落库报错只记日志,Score 仍返回裁决。
func TestScoreWriteThroughPutErrorIsBestEffort(t *testing.T) {
	fp := &fakeProvider{name: "net", assess: Assessment{Score: 90}, ok: true}
	st := &fakeStore{putErr: errors.New("db down")}
	s := NewService(time.Hour, nil, fp).WithStore(st)

	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 90 {
		t.Fatalf("verdict = %+v ok=%v; a Put error must not break Score", v, ok)
	}
}

// WithStore 的 nil 安全:nil 服务原样返回 nil;传入 nil store 原样返回接收者且不置 store。
func TestWithStoreNilSafety(t *testing.T) {
	var nilSvc *Service
	if got := nilSvc.WithStore(&fakeStore{}); got != nil {
		t.Errorf("nil service WithStore should stay nil, got %v", got)
	}
	s := NewService(time.Hour, nil)
	if got := s.WithStore(nil); got != s {
		t.Errorf("WithStore(nil) should return the receiver unchanged")
	}
	if s.store != nil {
		t.Errorf("WithStore(nil) must not set a store")
	}
}
