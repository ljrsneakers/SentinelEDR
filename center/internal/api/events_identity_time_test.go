package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// truncatingEventAssetReader 模拟 pgx/PostgreSQL TIMESTAMPTZ：查询参数被截断到微秒后再精确
// 匹配，返回的事件时间也只有微秒精度。
type truncatingEventAssetReader struct {
	*fakeEventAssetReader
}

func (r truncatingEventAssetReader) GetEventAsset(ctx context.Context, orgID, id string, at time.Time) (storage.EventAsset, error) {
	item, err := r.fakeEventAssetReader.GetEventAsset(ctx, orgID, id, at)
	if err == nil && !item.CreatedAt.Equal(at.Truncate(time.Microsecond)) {
		return storage.EventAsset{}, storage.ErrNotFound
	}
	return item, err
}

// M4.506a / D-45：事件身份 (id,created_at) 精确相等而 PostgreSQL 只保存微秒，带非零亚微秒
// 分量的 at 不可能等于任何事件时间；修复前它被截断后命中真实事件，再在成功值复验处得 500。
func TestEventIdentityTimeRejectsSubMicrosecondAtBeforeStore(t *testing.T) {
	stored := apiSampleEvent()
	stored.CreatedAt = time.Date(2026, 8, 22, 9, 0, 0, 123456000, time.UTC)

	t.Run("detail truncation collision is 400 not 500", func(t *testing.T) {
		fake := &fakeEventAssetReader{item: stored}
		mux := http.NewServeMux()
		NewEventsHandler(truncatingEventAssetReader{fake}, discardLogger()).Register(mux)
		for _, at := range []string{"2026-08-22T09:00:00.123456789Z", "2026-08-22T17:00:00.1234561%2B08:00"} {
			rec := do(t, mux, "/api/v1/events/42?at="+at)
			if rec.Code != http.StatusBadRequest || fake.calls != 0 {
				t.Fatalf("at=%s status=%d calls=%d body=%s", at, rec.Code, fake.calls, rec.Body.String())
			}
		}
		for _, at := range []string{"2026-08-22T09:00:00.123456Z", "2026-08-22T09:00:00.123456000Z",
			"2026-08-22T17:00:00.123456%2B08:00"} {
			rec := do(t, mux, "/api/v1/events/42?at="+at)
			if rec.Code != http.StatusOK {
				t.Fatalf("microsecond at=%s status=%d body=%s", at, rec.Code, rec.Body.String())
			}
		}
		if fake.calls != 3 {
			t.Fatalf("microsecond-aligned reads calls=%d, want 3", fake.calls)
		}
	})

	t.Run("every evidence route shares the identity boundary", func(t *testing.T) {
		for _, suffix := range []string{"", "/ssh", "/process", "/network", "/fim", "/honeypot", "/webshell",
			"/weblog", "/persistence", "/ssh-residency", "/cms-core", "/cms-db-audit", "/wordpress-integrity",
			"/eyoucms-integrity", "/security-baseline", "/site-isolation", "/privilege-surface",
			"/inventory-snapshot"} {
			fake := &fakeEventAssetReader{item: stored}
			rec := do(t, newEventsMux(fake), "/api/v1/events/42"+suffix+"?at=2026-08-22T09:00:00.000000001Z")
			if rec.Code != http.StatusBadRequest || fake.calls != 0 ||
				rec.Body.String() != "{\"error\":\"invalid at (want RFC3339)\"}\n" {
				t.Fatalf("route=%q status=%d calls=%d body=%s", suffix, rec.Code, fake.calls, rec.Body.String())
			}
		}
	})
}
