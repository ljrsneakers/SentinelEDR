package main

// persistentIntelStore 适配器的单元测试:验证 storage.ThreatIntel <-> threatintel.Verdict
// 的字段互转,以及 storage.ErrNotFound -> found=false(而非错误)、其它错误原样上抛的分流。
// 用一个内存伪 storage.ThreatIntelStore,无需真实库。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/storage"
)

// fakeIntelStore 是 storage.ThreatIntelStore 的测试替身:回放收到的 ip / upsert 记录,并按需
// 返回预设结果或错误。
type fakeIntelStore struct {
	getTI   storage.ThreatIntel
	getErr  error
	putErr  error
	lastIP  string
	lastPut storage.ThreatIntel
	putCall int
}

func (f *fakeIntelStore) GetThreatIntel(_ context.Context, ip string) (storage.ThreatIntel, error) {
	f.lastIP = ip
	if f.getErr != nil {
		return storage.ThreatIntel{}, f.getErr
	}
	return f.getTI, nil
}

func (f *fakeIntelStore) UpsertThreatIntel(_ context.Context, ti storage.ThreatIntel) error {
	f.putCall++
	f.lastPut = ti
	return f.putErr
}

func TestPersistentIntelStoreGetHit(t *testing.T) {
	expires := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	fs := &fakeIntelStore{getTI: storage.ThreatIntel{
		IP:         "45.9.148.99",
		Score:      90,
		Categories: []string{"scanner"},
		Sources:    map[string]int{"otx": 90},
		Country:    "RU",
		ExpiresAt:  expires,
	}}
	p := newPersistentIntelStore(fs)

	v, exp, found, err := p.Get(context.Background(), "45.9.148.99")
	if err != nil || !found {
		t.Fatalf("Get: err=%v found=%v, want nil/true", err, found)
	}
	if fs.lastIP != "45.9.148.99" {
		t.Errorf("lastIP = %q, want 45.9.148.99", fs.lastIP)
	}
	if v.IP != "45.9.148.99" || v.Score != 90 || v.Country != "RU" {
		t.Errorf("verdict = %+v", v)
	}
	if len(v.Categories) != 1 || v.Categories[0] != "scanner" || v.Sources["otx"] != 90 {
		t.Errorf("verdict categories/sources = %v / %v", v.Categories, v.Sources)
	}
	// 保留位不参与持久化:读回恒为 false。
	if v.Reserved {
		t.Error("verdict.Reserved = true, want false (reserved verdicts are never stored)")
	}
	if !exp.Equal(expires) {
		t.Errorf("expiresAt = %v, want %v", exp, expires)
	}
}

func TestPersistentIntelStoreGetNotFound(t *testing.T) {
	fs := &fakeIntelStore{getErr: storage.ErrNotFound}
	p := newPersistentIntelStore(fs)

	v, exp, found, err := p.Get(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("Get err = %v, want nil (ErrNotFound maps to found=false)", err)
	}
	if found {
		t.Error("found = true, want false on ErrNotFound")
	}
	if v.IP != "" || !exp.IsZero() {
		t.Errorf("want zero verdict/expiry on miss, got %+v / %v", v, exp)
	}
}

func TestPersistentIntelStoreGetError(t *testing.T) {
	sentinel := errors.New("db connection reset")
	fs := &fakeIntelStore{getErr: sentinel}
	p := newPersistentIntelStore(fs)

	_, _, found, err := p.Get(context.Background(), "8.8.8.8")
	if found {
		t.Error("found = true, want false on a real store error")
	}
	// 真故障必须原样上抛(而非被当成未命中),让读穿层记日志并 best-effort 处理。
	if !errors.Is(err, sentinel) {
		t.Errorf("err = %v, want the underlying store error", err)
	}
}

func TestPersistentIntelStorePut(t *testing.T) {
	expires := time.Date(2026, 8, 6, 13, 0, 0, 0, time.UTC)
	fs := &fakeIntelStore{}
	p := newPersistentIntelStore(fs)

	err := p.Put(context.Background(), threatintel.Verdict{
		IP:         "45.9.148.99",
		Score:      88,
		Categories: []string{"bruteforce"},
		Sources:    map[string]int{"abuseipdb": 88},
		Country:    "RU",
		Reserved:   false,
	}, expires)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if fs.putCall != 1 {
		t.Fatalf("upsert called %d times, want 1", fs.putCall)
	}
	got := fs.lastPut
	if got.IP != "45.9.148.99" || got.Score != 88 || got.Country != "RU" {
		t.Errorf("upserted = %+v", got)
	}
	if len(got.Categories) != 1 || got.Categories[0] != "bruteforce" || got.Sources["abuseipdb"] != 88 {
		t.Errorf("upserted categories/sources = %v / %v", got.Categories, got.Sources)
	}
	if !got.ExpiresAt.Equal(expires) {
		t.Errorf("upserted ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
}

func TestPersistentIntelStorePutError(t *testing.T) {
	sentinel := errors.New("write failed")
	fs := &fakeIntelStore{putErr: sentinel}
	p := newPersistentIntelStore(fs)

	if err := p.Put(context.Background(), threatintel.Verdict{IP: "1.2.3.4", Score: 60}, time.Time{}); !errors.Is(err, sentinel) {
		t.Errorf("Put err = %v, want the underlying store error", err)
	}
}
