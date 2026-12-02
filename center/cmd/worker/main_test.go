package main

// worker 装配层的白盒回归测试,聚焦评审发现 #1:一条坏 CIDR 不得让整份仍可用的离线
// 黑名单被丢弃、从而把 检测→情报→处置 闭环整体静默熄火。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/analysis/vuln"
	"github.com/sentineledr/center/internal/storage"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// loadBlocklist 对"部分坏行"必须返回可用的 *Blocklist 连同诊断 error(而非 nil),
// 好让调用方既能用上该提供方、又能记录被跳过的坏行。
func TestLoadBlocklistSalvagesPartialCIDR(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drop.txt")
	if err := os.WriteFile(path, []byte("999.999.0.0/16 80 junk\n1.2.3.0/24 90 c2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bl, err := loadBlocklist(path)
	if bl == nil {
		t.Fatal("partial blocklist must still return a usable *Blocklist, got nil")
	}
	if err == nil {
		t.Error("partial blocklist should surface a diagnostic error naming the bad CIDR")
	}
}

// 致命失败(打不开/解析不了)必须返回 (nil, err),以便与"部分坏行仍可用"区分开。
func TestLoadBlocklistFatalReturnsNil(t *testing.T) {
	if bl, err := loadBlocklist(filepath.Join(t.TempDir(), "nope.txt")); bl != nil || err == nil {
		t.Errorf("missing file must be fatal: bl=%v err=%v, want (nil, non-nil)", bl, err)
	}
}

// 评审发现 #1 的端到端回归:有部分坏 CIDR 的黑名单作为唯一提供方时,富化必须照常
// 启用(svc != nil 且 Providers()==1),而不是被静默关掉。
func TestBuildThreatIntelUsesBlocklistDespitePartialCIDR(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drop.txt")
	if err := os.WriteFile(path, []byte("bad-cidr 50\n1.2.3.0/24 90 c2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THREATINTEL_ENABLED", "1")
	t.Setenv("THREATINTEL_BLOCKLIST", path)
	t.Setenv("ABUSEIPDB_API_KEY", "")
	t.Setenv("OTX_API_KEY", "")

	svc, _ := buildThreatIntel(discardLogger())
	if svc == nil {
		t.Fatal("blocklist with one bad CIDR must NOT disable enrichment; svc = nil")
	}
	if got := svc.Providers(); got != 1 {
		t.Errorf("providers = %d, want 1 (the usable blocklist)", got)
	}
}

// 无任何提供方(未配黑名单/无网络 key)时,富化整体禁用:svc = nil。
func TestBuildThreatIntelDisabledWithoutProviders(t *testing.T) {
	t.Setenv("THREATINTEL_ENABLED", "1")
	t.Setenv("THREATINTEL_BLOCKLIST", "")
	t.Setenv("ABUSEIPDB_API_KEY", "")
	t.Setenv("OTX_API_KEY", "")

	if svc, _ := buildThreatIntel(discardLogger()); svc != nil {
		t.Errorf("no scoring provider configured => svc must be nil, got %v", svc)
	}
}

type fakeScheduledReportGenerator struct {
	mu     sync.Mutex
	calls  int
	err    error
	panicV any
	result storage.StoredReport
	notify chan struct{}
}

func (f *fakeScheduledReportGenerator) Generate(context.Context, report.GenerateRequest) (storage.StoredReport, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.notify != nil {
		f.notify <- struct{}{}
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.result, f.err
}

func (f *fakeScheduledReportGenerator) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func waitReportCalls(t *testing.T, notify <-chan struct{}, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-notify:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for scheduled report call #%d", i+1)
		}
	}
}

func TestReportSchedulerFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "sensitive-scheduled-report-sentinel"
	for _, tc := range []struct {
		name   string
		err    error
		panicV any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeScheduledReportGenerator{
				err: tc.err, panicV: tc.panicV, notify: make(chan struct{}, 128),
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				runReportScheduler(ctx, fake, alwaysScheduledReportLease{}, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, logger)
				close(done)
			}()

			waitReportCalls(t, fake.notify, 3)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("report scheduler did not stop within 2s of cancel")
			}
			if got := fake.callCount(); got < 3 {
				t.Fatalf("calls=%d, want >=3", got)
			}
			got := logs.String()
			if !strings.Contains(got, "scheduled report failed") || strings.Contains(got, secret) {
				t.Fatalf("scheduled report failure log not synthetic: %s", got)
			}
		})
	}
}

func TestReportSchedulerSuccessDoesNotLogStoreMetadata(t *testing.T) {
	const secret = "sensitive-scheduled-report-metadata"
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	fake := &fakeScheduledReportGenerator{
		result: storage.StoredReport{ReportMeta: storage.ReportMeta{ID: secret, Format: secret}},
		notify: make(chan struct{}, 8),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runReportScheduler(ctx, fake, alwaysScheduledReportLease{}, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, logger)
		close(done)
	}()
	waitReportCalls(t, fake.notify, 1)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("report scheduler did not stop within 2s of cancel")
	}
	got := logs.String()
	if !strings.Contains(got, "scheduled report generated") || strings.Contains(got, secret) {
		t.Fatalf("scheduled report success log contains store metadata: %s", got)
	}
}

type fakeVulnerabilityFeedReloader struct {
	mu     sync.Mutex
	calls  int
	stats  vuln.Stats
	err    error
	panicV any
	notify chan struct{}
}

func (f *fakeVulnerabilityFeedReloader) Reload() (vuln.Stats, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.notify != nil {
		f.notify <- struct{}{}
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.stats, f.err
}

func (f *fakeVulnerabilityFeedReloader) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestVulnerabilityFeedRefreshFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "sensitive-vulnerability-feed-sentinel"
	for _, tc := range []struct {
		name   string
		stats  vuln.Stats
		err    error
		panicV any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
		{name: "negative files", stats: vuln.Stats{Files: -1}},
		{name: "negative records", stats: vuln.Stats{Records: -1}},
		{name: "negative affected", stats: vuln.Stats{Affected: -1}},
		{name: "negative ecosystems", stats: vuln.Stats{Ecosystems: -1}},
		{name: "negative complete ecosystems", stats: vuln.Stats{CompleteEcosystems: -1}},
		{name: "ecosystems exceed affected", stats: vuln.Stats{Ecosystems: 1}},
		{name: "complete exceeds ecosystems", stats: vuln.Stats{Affected: 1, CompleteEcosystems: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeVulnerabilityFeedReloader{
				stats: tc.stats, err: tc.err, panicV: tc.panicV, notify: make(chan struct{}, 128),
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				runVulnerabilityFeedRefresh(ctx, fake, 5*time.Millisecond, logger)
				close(done)
			}()

			waitReportCalls(t, fake.notify, 3)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("vulnerability feed refresh did not stop within 2s of cancel")
			}
			if got := fake.callCount(); got < 3 {
				t.Fatalf("calls=%d, want >=3", got)
			}
			got := logs.String()
			if !strings.Contains(got, "本地漏洞情报刷新失败，继续使用上一版本") || strings.Contains(got, secret) {
				t.Fatalf("vulnerability feed refresh failure log not synthetic: %s", got)
			}
		})
	}
}
