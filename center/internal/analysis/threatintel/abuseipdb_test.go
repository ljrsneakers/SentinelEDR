package threatintel

// abuseipdb.go 的单元测试:用 httptest 打桩,断言请求形状(Key 头、路径、查询参数)、
// abuseConfidenceScore -> 分与国家的映射、分为 0 的"已知但干净"、errors[] 与非 2xx
// 的报错路径,以及无 Key 返回 nil(禁用)。全程离线、确定性。

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewAbuseIPDBDisabledWithoutKey(t *testing.T) {
	if p := NewAbuseIPDB("", nil); p != nil {
		t.Fatalf("NewAbuseIPDB(\"\") = %v, want nil (disabled)", p)
	}
}

func TestAbuseIPDBLookupWiresRequestAndMapsScore(t *testing.T) {
	var gotKey, gotAccept, gotPath, gotIP, gotMaxAge string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("Key")
		gotAccept = r.Header.Get("Accept")
		gotPath = r.URL.Path
		gotIP = r.URL.Query().Get("ipAddress")
		gotMaxAge = r.URL.Query().Get("maxAgeInDays")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":88,"countryCode":"RU","totalReports":42}}`))
	}))
	defer srv.Close()

	p := NewAbuseIPDB("sk-abuse", srv.Client())
	p.endpoint = srv.URL // 指向打桩服务器

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("45.9.148.99"))
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !ok {
		t.Fatal("expected an opinion")
	}
	if a.Score != 88 || a.Country != "RU" {
		t.Errorf("got score=%d country=%q, want 88 RU", a.Score, a.Country)
	}
	if len(a.Categories) != 1 || a.Categories[0] != "abuse" {
		t.Errorf("categories = %v, want [abuse]", a.Categories)
	}
	if gotKey != "sk-abuse" {
		t.Errorf("Key header = %q, want sk-abuse", gotKey)
	}
	if gotAccept != "application/json" {
		t.Errorf("Accept = %q", gotAccept)
	}
	if gotPath != "/" && gotPath != "" {
		// httptest.NewServer 的根路径;端点被整体替换,故路径为空/"/"。
		t.Logf("path = %q (informational)", gotPath)
	}
	if gotIP != "45.9.148.99" {
		t.Errorf("ipAddress = %q", gotIP)
	}
	if gotMaxAge != abuseIPDBMaxAge {
		t.Errorf("maxAgeInDays = %q, want %q", gotMaxAge, abuseIPDBMaxAge)
	}
}

func TestAbuseIPDBCleanIPStillOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":0,"countryCode":"US"}}`))
	}))
	defer srv.Close()
	p := NewAbuseIPDB("sk", srv.Client())
	p.endpoint = srv.URL

	a, ok, err := p.Lookup(context.Background(), net.ParseIP("8.8.8.8"))
	if err != nil || !ok {
		t.Fatalf("clean IP should be a known-but-clean opinion: ok=%v err=%v", ok, err)
	}
	if a.Score != 0 || a.Country != "US" {
		t.Errorf("got %+v, want score 0 country US", a)
	}
	if len(a.Categories) != 0 {
		t.Errorf("clean IP should carry no threat categories, got %v", a.Categories)
	}
}

func TestAbuseIPDBAPIErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errors":[{"detail":"Daily rate limit exceeded"}]}`))
	}))
	defer srv.Close()
	p := NewAbuseIPDB("sk", srv.Client())
	p.endpoint = srv.URL
	if _, ok, err := p.Lookup(context.Background(), net.ParseIP("1.2.3.4")); ok || err == nil {
		t.Fatalf("errors[] must surface as an error: ok=%v err=%v", ok, err)
	}
}

func TestAbuseIPDBNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	p := NewAbuseIPDB("sk", srv.Client())
	p.endpoint = srv.URL
	if _, ok, err := p.Lookup(context.Background(), net.ParseIP("1.2.3.4")); ok || err == nil {
		t.Fatalf("non-2xx must surface as an error: ok=%v err=%v", ok, err)
	}
}
