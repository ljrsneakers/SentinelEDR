package api

// ThreatIntelHandler 的 HTTP 层测试。复用 findings_test.go 里的 discardLogger 与 do(同包),
// 仅新增一个实现 storage.ThreatIntelReader 的伪 store 与专用 mux 构造器。测试全程走内存伪
// store,不触碰任何 DB 驱动 —— 这正是窄读接口解耦的价值。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// fakeIntelReader 是 storage.ThreatIntelReader 的测试替身:回放收到的 ip 以断言透传,并按需
// 返回预设记录或错误(含 storage.ErrNotFound)。
type fakeIntelReader struct {
	ti         storage.ThreatIntel
	getErr     error
	panicValue any
	calls      int

	lastIP    string
	getCalled bool
}

func (f *fakeIntelReader) GetThreatIntel(_ context.Context, ip string) (storage.ThreatIntel, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.getCalled = true
	f.lastIP = ip
	if f.getErr != nil {
		return storage.ThreatIntel{}, f.getErr
	}
	return f.ti, nil
}

// newIntelMux 为给定伪 store 构建被测 mux。
func newIntelMux(fr *fakeIntelReader) *http.ServeMux {
	h := NewThreatIntelHandler(fr, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

func TestThreatIntel_GetHit(t *testing.T) {
	expires := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	fr := &fakeIntelReader{ti: storage.ThreatIntel{
		IP:         "45.9.148.99",
		Score:      90,
		Categories: []string{"bruteforce", "scanner"},
		Sources:    map[string]int{"abuseipdb": 88, "otx": 92},
		Country:    "RU",
		ExpiresAt:  expires,
	}}
	rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/45.9.148.99")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if !fr.getCalled {
		t.Fatal("store was not called")
	}
	// 归一后的规范文本透传给 store。
	if fr.lastIP != "45.9.148.99" {
		t.Errorf("lastIP = %q, want 45.9.148.99", fr.lastIP)
	}

	var got storage.ThreatIntel
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.IP != "45.9.148.99" || got.Score != 90 || got.Country != "RU" {
		t.Errorf("ti = %+v", got)
	}
	if len(got.Categories) != 2 || got.Sources["abuseipdb"] != 88 {
		t.Errorf("categories/sources = %v / %v", got.Categories, got.Sources)
	}
	if !got.ExpiresAt.Equal(expires) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
}

func TestThreatIntelRejectsMalformedStoreSuccessBeforeWriting200(t *testing.T) {
	for name, mutate := range map[string]func(*storage.ThreatIntel){
		"wrong ip": func(v *storage.ThreatIntel) { v.IP = "45.9.148.100" },
		"score":    func(v *storage.ThreatIntel) { v.Score = 999 },
		"categories": func(v *storage.ThreatIntel) {
			v.Categories = make([]string, storage.MaxThreatIntelCategories+1)
		},
		"sources": func(v *storage.ThreatIntel) {
			v.Sources = make(map[string]int, storage.MaxThreatIntelSources+1)
			for i := 0; i <= storage.MaxThreatIntelSources; i++ {
				v.Sources[fmt.Sprintf("source%d", i)] = 50
			}
		},
		"country": func(v *storage.ThreatIntel) { v.Country = "ru" },
		"time": func(v *storage.ThreatIntel) {
			v.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		},
	} {
		t.Run(name, func(t *testing.T) {
			item := storage.ThreatIntel{IP: "45.9.148.99", Score: 50}
			mutate(&item)
			fr := &fakeIntelReader{ti: item}
			rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/45.9.148.99")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if bytes.Contains(rec.Body.Bytes(), []byte(`"ip"`)) || bytes.Contains(rec.Body.Bytes(), []byte("source0")) {
				t.Fatalf("partial success: %q", rec.Body.String())
			}
		})
	}
}

func TestThreatIntelCloneAndAtomicJSONBuffer(t *testing.T) {
	item := storage.ThreatIntel{
		IP: "45.9.148.99", Categories: []string{"scanner"}, Sources: map[string]int{"otx": 80},
	}
	cloned := storage.CloneThreatIntel(item)
	item.Categories[0] = "mutated"
	item.Sources["otx"] = 0
	if cloned.Categories[0] != "scanner" || cloned.Sources["otx"] != 80 {
		t.Fatalf("clone=%#v", cloned)
	}

	var exact threatIntelJSONBuffer
	if n, err := exact.Write(make([]byte, maxThreatIntelJSONBytes)); err != nil || n != maxThreatIntelJSONBytes {
		t.Fatalf("exact n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); err != errThreatIntelResponseTooLarge || n != 0 {
		t.Fatalf("overflow n=%d err=%v", n, err)
	}

	res := httptest.NewRecorder()
	oversized := storage.ThreatIntel{IP: "45.9.148.99", Categories: []string{string(bytes.Repeat([]byte{'x'}, maxThreatIntelJSONBytes))}}
	if err := writeBoundedThreatIntelJSON(res, oversized); err != errThreatIntelResponseTooLarge {
		t.Fatalf("write error=%v", err)
	}
	if res.Body.Len() != 0 || res.Header().Get("Content-Type") != "" {
		t.Fatalf("partial response body=%d headers=%v", res.Body.Len(), res.Header())
	}
}

func TestThreatIntel_GetIPv6Canonicalized(t *testing.T) {
	// 非规范 IPv6 文本应被归一为压缩形式再透传给 store(INET 比较按值,归一只为口径一致)。
	fr := &fakeIntelReader{ti: storage.ThreatIntel{IP: "2001:db8::1", Score: 70}}
	rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/2001:0db8:0000:0000:0000:0000:0000:0001")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if fr.lastIP != "2001:db8::1" {
		t.Errorf("lastIP = %q, want canonical 2001:db8::1", fr.lastIP)
	}
}

func TestThreatIntel_GetInvalidIP(t *testing.T) {
	for _, bad := range []string{"not-an-ip", "999.999.999.999", "1.2.3"} {
		t.Run(bad, func(t *testing.T) {
			fr := &fakeIntelReader{}
			rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/"+bad)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
			}
			// 校验失败必须在查库前短路。
			if fr.getCalled {
				t.Error("store should not be called on an invalid ip")
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if body["error"] != "invalid ip" {
				t.Errorf("error = %q, want %q", body["error"], "invalid ip")
			}
		})
	}
}

func TestThreatIntel_GetNotFound(t *testing.T) {
	fr := &fakeIntelReader{getErr: storage.ErrNotFound}
	rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/8.8.8.8")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if body["error"] != "threat intel not found" {
		t.Errorf("error = %q, want %q", body["error"], "threat intel not found")
	}
}

func TestThreatIntel_GetStoreError(t *testing.T) {
	fr := &fakeIntelReader{getErr: fmt.Errorf("db connection reset")}
	rec := do(t, newIntelMux(fr), "/api/v1/threat-intel/8.8.8.8")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	// 内部细节不外泄。
	if body["error"] != "internal error" {
		t.Errorf("error = %q, want %q", body["error"], "internal error")
	}
}

func TestThreatIntel_MethodNotAllowed(t *testing.T) {
	fr := &fakeIntelReader{}
	mux := newIntelMux(fr)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/threat-intel/8.8.8.8", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
	if fr.getCalled {
		t.Error("store should not be called for a rejected method")
	}
}

func TestNewThreatIntelHandler_NilLogger(t *testing.T) {
	// nil logger 不得 panic:构造器应替换为 slog.Default()。
	h := NewThreatIntelHandler(&fakeIntelReader{ti: storage.ThreatIntel{IP: "1.2.3.4"}}, nil)
	if h.log == nil {
		t.Fatal("expected a non-nil default logger")
	}
	mux := http.NewServeMux()
	h.Register(mux)
	rec := do(t, mux, "/api/v1/threat-intel/1.2.3.4")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}
