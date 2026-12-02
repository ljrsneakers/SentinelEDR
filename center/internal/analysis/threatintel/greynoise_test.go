package threatintel

// greynoise.go 的单元测试:用 httptest 打桩,断言请求形状(key 头、/v3/community/{ip}
// 路径、Accept)、classification/noise/riot -> 分与类别的映射、riot/benign 的"已知但
// 干净"、unknown 无 noise 的"无观点"、404(未收录)的"无观点(非报错)"、其余非 2xx 的
// 报错路径、已取消 context 的错误传播,以及无 Key 返回 nil(禁用)且零 HTTP 调用。
// 全程离线、确定性。

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// countingDoer 记录被调用次数,用于断言禁用的提供方绝不触网。
type countingDoer struct{ calls int }

func (c *countingDoer) Do(*http.Request) (*http.Response, error) {
	c.calls++
	return nil, fmt.Errorf("countingDoer: should not be called")
}

func TestNewGreyNoiseDisabledWithoutKey(t *testing.T) {
	cd := &countingDoer{}
	if p := NewGreyNoise("", cd); p != nil {
		t.Fatalf("NewGreyNoise(\"\") = %v, want nil (disabled)", p)
	}
	if cd.calls != 0 {
		t.Fatalf("disabled provider made %d HTTP call(s), want 0", cd.calls)
	}
}

func TestGreyNoiseLookupWiresRequestAndMapsMalicious(t *testing.T) {
	var gotKey, gotAccept, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("key")
		gotAccept = r.Header.Get("Accept")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"45.9.148.99","noise":true,"riot":false,"classification":"malicious","name":"Mirai","last_seen":"2026-08-01"}`))
	}))
	defer srv.Close()

	p := NewGreyNoise("sk-grey", srv.Client())
	p.baseURL = srv.URL // 指向打桩服务器

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("45.9.148.99"))
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !ok {
		t.Fatal("expected an opinion")
	}
	if a.Score != greyNoiseMaliciousScore {
		t.Errorf("score = %d, want %d", a.Score, greyNoiseMaliciousScore)
	}
	if len(a.Categories) != 1 || a.Categories[0] != "malicious" {
		t.Errorf("categories = %v, want [malicious]", a.Categories)
	}
	if gotKey != "sk-grey" {
		t.Errorf("key header = %q, want sk-grey", gotKey)
	}
	if gotAccept != "application/json" {
		t.Errorf("Accept = %q", gotAccept)
	}
	if gotPath != "/v3/community/45.9.148.99" {
		t.Errorf("path = %q, want /v3/community/45.9.148.99", gotPath)
	}
}

func TestGreyNoiseRiotIsKnownBenign(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RIOT(常见良性商用服务)且分类 benign:即便携带 noise 也判为良性。
		_, _ = w.Write([]byte(`{"ip":"8.8.8.8","noise":true,"riot":true,"classification":"benign","name":"Google Public DNS"}`))
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("8.8.8.8"))
	if err != nil || !ok {
		t.Fatalf("riot IP should be a known-but-clean opinion: ok=%v err=%v", ok, err)
	}
	if a.Score != 0 {
		t.Errorf("score = %d, want 0 (benign)", a.Score)
	}
	if len(a.Categories) != 0 {
		t.Errorf("benign IP should carry no threat categories, got %v", a.Categories)
	}
}

func TestGreyNoiseNoiseUnknownIsModerate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"1.2.3.4","noise":true,"riot":false,"classification":"unknown","name":"unknown"}`))
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("1.2.3.4"))
	if err != nil || !ok {
		t.Fatalf("background scanner should be an opinion: ok=%v err=%v", ok, err)
	}
	if a.Score != greyNoiseScannerScore {
		t.Errorf("score = %d, want %d", a.Score, greyNoiseScannerScore)
	}
	if len(a.Categories) != 1 || a.Categories[0] != "scanner" {
		t.Errorf("categories = %v, want [scanner]", a.Categories)
	}
}

func TestGreyNoiseUnknownWithoutNoiseHasNoOpinion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"1.2.3.4","noise":false,"riot":false,"classification":"unknown"}`))
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("1.2.3.4"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Errorf("unknown-without-noise must be no opinion, got ok=true score=%d", a.Score)
	}
}

func TestGreyNoiseNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL
	if _, ok, err := p.Lookup(context.Background(), net.ParseIP("1.2.3.4")); ok || err == nil {
		t.Fatalf("non-2xx must surface as an error: ok=%v err=%v", ok, err)
	}
}

// TestGreyNoiseNotFoundIsNoOpinion 锁定关键契约:404(GreyNoise 对"未收录 IP"的返回,
// 而未收录是绝大多数 IP 的常态)必须是"无观点"(ok=false, err=nil),绝不能当作提供方
// 报错。否则聚合器会把 complete 置 false,导致整条裁决只按 30s 负缓存存、且跳过跨 worker
// 写穿 —— 对几乎所有真实 IP 静默瓦解共享信誉。与 OTX 对 404 的处理保持一致。
func TestGreyNoiseNotFoundIsNoOpinion(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("203.0.113.9"))
	if err != nil {
		t.Fatalf("404(未收录)必须无观点而非报错,得到 err=%v", err)
	}
	if ok {
		t.Errorf("404 必须 ok=false(无观点),得到 ok=true score=%d", a.Score)
	}
	if calls != 1 {
		t.Errorf("期望恰好 1 次 HTTP 调用,得到 %d", calls)
	}
}

func TestGreyNoiseContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"1.2.3.4","noise":true,"riot":false,"classification":"malicious"}`))
	}))
	defer srv.Close()
	p := NewGreyNoise("k", srv.Client())
	p.baseURL = srv.URL

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 提前取消:传输层应在发起请求时立即返回 context 错误(无真实 sleep)
	if _, ok, err := p.Lookup(ctx, net.ParseIP("1.2.3.4")); ok || err == nil {
		t.Fatalf("canceled context must surface as an error: ok=%v err=%v", ok, err)
	}
}

// TestGreyNoiseAssessBranches 直接对评分函数做表驱动断言,覆盖优先级边界:
// malicious 优先于 riot、riot 优先于 scanner、benign 与 unknown-no-noise 的区分。
func TestGreyNoiseAssessBranches(t *testing.T) {
	cases := []struct {
		name     string
		resp     greyNoiseResp
		wantOK   bool
		wantScr  int
		wantCats []string
	}{
		{"malicious_over_riot", greyNoiseResp{Riot: true, Classification: "malicious"}, true, greyNoiseMaliciousScore, []string{"malicious"}},
		{"riot_over_scanner", greyNoiseResp{Noise: true, Riot: true, Classification: "unknown"}, true, 0, nil},
		{"scanner", greyNoiseResp{Noise: true, Classification: "unknown"}, true, greyNoiseScannerScore, []string{"scanner"}},
		{"benign", greyNoiseResp{Classification: "benign"}, true, 0, nil},
		{"unknown_no_noise", greyNoiseResp{Classification: "unknown"}, false, 0, nil},
		{"empty_no_opinion", greyNoiseResp{}, false, 0, nil},
		{"case_insensitive_malicious", greyNoiseResp{Classification: "MALICIOUS"}, true, greyNoiseMaliciousScore, []string{"malicious"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := greyNoiseAssess(tc.resp)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if a.Score != tc.wantScr {
				t.Errorf("score = %d, want %d", a.Score, tc.wantScr)
			}
			if len(a.Categories) != len(tc.wantCats) {
				t.Fatalf("categories = %v, want %v", a.Categories, tc.wantCats)
			}
			for i := range tc.wantCats {
				if a.Categories[i] != tc.wantCats[i] {
					t.Errorf("categories[%d] = %q, want %q", i, a.Categories[i], tc.wantCats[i])
				}
			}
		})
	}
}
