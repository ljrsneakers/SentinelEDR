package threatintel

// otx.go 的单元测试:用 httptest 打桩,断言 X-OTX-API-KEY 头、pulse 计数 -> 分的
// 饱和映射、404 与 pulse 数 0 的"无观点",以及无 Key 返回 nil(禁用)。

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewOTXDisabledWithoutKey(t *testing.T) {
	if p := NewOTX("", nil); p != nil {
		t.Fatalf("NewOTX(\"\") = %v, want nil (disabled)", p)
	}
}

func TestOTXLookupWiresRequestAndMapsPulses(t *testing.T) {
	var gotKey, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-OTX-API-KEY")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pulse_info":{"count":5}}`))
	}))
	defer srv.Close()

	p := NewOTX("otx-key", srv.Client())
	p.endpoint = srv.URL // Lookup 会拼 "/<ip>/general"

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("45.9.148.99"))
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !ok {
		t.Fatal("5 pulses should yield an opinion")
	}
	if a.Score != pulseScore(5) {
		t.Errorf("score = %d, want %d", a.Score, pulseScore(5))
	}
	if len(a.Categories) != 1 || a.Categories[0] != "otx" {
		t.Errorf("categories = %v, want [otx]", a.Categories)
	}
	if gotKey != "otx-key" {
		t.Errorf("X-OTX-API-KEY = %q", gotKey)
	}
	if !strings.HasSuffix(gotPath, "/45.9.148.99/general") {
		t.Errorf("path = %q, want .../<ip>/general", gotPath)
	}
}

func TestOTXNotFoundIsNoOpinion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	p := NewOTX("k", srv.Client())
	p.endpoint = srv.URL
	if _, ok, err := p.Lookup(context.Background(), net.ParseIP("8.8.8.8")); ok || err != nil {
		t.Fatalf("404 must be a silent no-opinion: ok=%v err=%v", ok, err)
	}
}

func TestOTXZeroPulsesIsNoOpinion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pulse_info":{"count":0}}`))
	}))
	defer srv.Close()
	p := NewOTX("k", srv.Client())
	p.endpoint = srv.URL
	if _, ok, err := p.Lookup(context.Background(), net.ParseIP("8.8.8.8")); ok || err != nil {
		t.Fatalf("0 pulses must be a no-opinion: ok=%v err=%v", ok, err)
	}
}

func TestPulseScoreMonotoneAndBounded(t *testing.T) {
	prev := -1
	for _, n := range []int{0, 1, 2, 3, 6, 12, 100, 10000} {
		s := pulseScore(n)
		if s < 0 || s > 100 {
			t.Errorf("pulseScore(%d) = %d out of [0,100]", n, s)
		}
		if s < prev {
			t.Errorf("pulseScore not monotone: pulseScore(%d)=%d < prev %d", n, s, prev)
		}
		prev = s
	}
}
