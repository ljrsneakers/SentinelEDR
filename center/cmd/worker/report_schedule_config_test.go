package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/storage"
)

func TestParseScheduledReportConfigBoundaries(t *testing.T) {
	valid := []struct {
		name     string
		schedule string
		window   string
		wantOn   bool
		wantEach time.Duration
		wantWin  time.Duration
	}{
		{name: "unset remains disabled", schedule: "", window: "secret-invalid-window"},
		{name: "whitespace remains disabled", schedule: "  \t", window: "1ns"},
		{name: "minimums", schedule: minReportSchedule.String(), window: minReportWindow.String(), wantOn: true, wantEach: minReportSchedule, wantWin: minReportWindow},
		{name: "maximums", schedule: maxReportSchedule.String(), window: maxReportWindow.String(), wantOn: true, wantEach: maxReportSchedule, wantWin: maxReportWindow},
		{name: "default window", schedule: "24h", window: "", wantOn: true, wantEach: 24 * time.Hour, wantWin: defaultReportWindow},
		{name: "surrounding whitespace", schedule: " 24h ", window: " 48h ", wantOn: true, wantEach: 24 * time.Hour, wantWin: 48 * time.Hour},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseScheduledReportConfig(tc.schedule, tc.window)
			if err != nil {
				t.Fatalf("parseScheduledReportConfig() error = %v", err)
			}
			if got.enabled != tc.wantOn || got.every != tc.wantEach || got.window != tc.wantWin {
				t.Fatalf("config = %+v, want enabled=%v every=%s window=%s", got, tc.wantOn, tc.wantEach, tc.wantWin)
			}
		})
	}
}

func TestParseScheduledReportConfigRejectsExplicitBadValues(t *testing.T) {
	bad := []struct {
		name     string
		schedule string
		window   string
	}{
		{name: "schedule below minimum", schedule: (minReportSchedule - time.Nanosecond).String()},
		{name: "schedule above maximum", schedule: (maxReportSchedule + time.Nanosecond).String()},
		{name: "schedule zero", schedule: "0s"},
		{name: "schedule negative", schedule: "-1h"},
		{name: "schedule malformed", schedule: "secret-invalid-schedule"},
		{name: "schedule oversized", schedule: strings.Repeat("9", maxReportDurationSettingSize+1)},
		{name: "window below minimum", schedule: "24h", window: (minReportWindow - time.Nanosecond).String()},
		{name: "window above maximum", schedule: "24h", window: (maxReportWindow + time.Nanosecond).String()},
		{name: "window zero", schedule: "24h", window: "0s"},
		{name: "window negative", schedule: "24h", window: "-1h"},
		{name: "window malformed", schedule: "24h", window: "secret-invalid-window"},
		{name: "window oversized", schedule: "24h", window: strings.Repeat("9", maxReportDurationSettingSize+1)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseScheduledReportConfig(tc.schedule, tc.window)
			if !errors.Is(err, errInvalidReportScheduleConfig) {
				t.Fatalf("error = %v, want fixed invalid-config sentinel", err)
			}
			if got != (scheduledReportConfig{}) {
				t.Fatalf("rejected config retained values: %+v", got)
			}
		})
	}
}

func TestStartReportSchedulerInvalidConfigDoesNotEchoRawValue(t *testing.T) {
	const secret = "secret-report-schedule-sentinel"
	t.Setenv("REPORT_SCHEDULE", secret)
	t.Setenv("REPORT_WINDOW", "24h")
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	// nil Store 可以证明坏配置在持久化断言之前即返回；若顺序回归，
	// 日志会变成 bring-up 类别。
	startReportScheduler(context.Background(), nil, nil, logger)
	got := logs.String()
	if !strings.Contains(got, "invalid scheduled report configuration") {
		t.Fatalf("missing fixed configuration category: %s", got)
	}
	if strings.Contains(got, secret) || strings.Contains(got, "no persistence") {
		t.Fatalf("configuration log leaked raw value or reached Store: %s", got)
	}
}

type blockingScheduledReportGenerator struct {
	mu        sync.Mutex
	calls     int
	active    int
	maxActive int
	started   chan struct{}
	release   chan struct{}
}

type alwaysScheduledReportLease struct{}

func (alwaysScheduledReportLease) TryAcquireReportSchedule(context.Context, time.Duration) (bool, error) {
	return true, nil
}

func (f *blockingScheduledReportGenerator) Generate(ctx context.Context, _ report.GenerateRequest) (storage.StoredReport, error) {
	f.mu.Lock()
	f.calls++
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	f.mu.Unlock()
	f.started <- struct{}{}
	select {
	case <-f.release:
	case <-ctx.Done():
	}
	f.mu.Lock()
	f.active--
	f.mu.Unlock()
	return storage.StoredReport{}, nil
}

func (f *blockingScheduledReportGenerator) snapshot() (calls, maxActive int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.maxActive
}

func TestRunReportSchedulerNeverOverlapsTicks(t *testing.T) {
	fake := &blockingScheduledReportGenerator{
		started: make(chan struct{}, 4),
		release: make(chan struct{}, 4),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runReportScheduler(ctx, fake, alwaysScheduledReportLease{}, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, discardLogger())
		close(done)
	}()
	select {
	case <-fake.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first scheduled report did not start")
	}
	// 当前 Generate 阻塞时 ticker 可继续到期，但同步循环不得再调用第二个。
	time.Sleep(30 * time.Millisecond)
	if calls, maxActive := fake.snapshot(); calls != 1 || maxActive != 1 {
		t.Fatalf("blocked tick calls=%d maxActive=%d, want 1/1", calls, maxActive)
	}
	fake.release <- struct{}{}
	select {
	case <-fake.started:
	case <-time.After(2 * time.Second):
		t.Fatal("next scheduled report did not run after release")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop after cancellation")
	}
	if _, maxActive := fake.snapshot(); maxActive != 1 {
		t.Fatalf("maxActive=%d, want 1", maxActive)
	}
}

type singleWinnerScheduledReportLease struct {
	mu       sync.Mutex
	acquired bool
	err      error
	panicV   any
}

func (l *singleWinnerScheduledReportLease) TryAcquireReportSchedule(context.Context, time.Duration) (bool, error) {
	if l.panicV != nil {
		panic(l.panicV)
	}
	if l.err != nil {
		return false, l.err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.acquired {
		return false, nil
	}
	l.acquired = true
	return true, nil
}

func TestTwoReportSchedulersShareOneCadenceSlot(t *testing.T) {
	lease := &singleWinnerScheduledReportLease{}
	fake := &fakeScheduledReportGenerator{notify: make(chan struct{}, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			runReportScheduler(ctx, fake, lease, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, discardLogger())
		}()
	}
	waitReportCalls(t, fake.notify, 1)
	time.Sleep(40 * time.Millisecond)
	if got := fake.callCount(); got != 1 {
		t.Fatalf("two schedulers generated %d reports in one cadence, want 1", got)
	}
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("schedulers did not stop after cancellation")
	}
}

func TestReportSchedulerLeaseFailureIsSyntheticAndSkipsGenerate(t *testing.T) {
	const secret = "secret-report-schedule-lease-sentinel"
	for _, tc := range []struct {
		name  string
		lease *singleWinnerScheduledReportLease
	}{
		{name: "error", lease: &singleWinnerScheduledReportLease{err: errors.New(secret)}},
		{name: "panic", lease: &singleWinnerScheduledReportLease{panicV: secret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeScheduledReportGenerator{notify: make(chan struct{}, 4)}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				runReportScheduler(ctx, fake, tc.lease, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, logger)
				close(done)
			}()
			time.Sleep(30 * time.Millisecond)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("scheduler did not stop after lease failure")
			}
			if got := fake.callCount(); got != 0 {
				t.Fatalf("Generate calls = %d, want 0", got)
			}
			got := logs.String()
			if !strings.Contains(got, "cadence lease failed") || strings.Contains(got, secret) {
				t.Fatalf("lease failure log is not synthetic: %s", got)
			}
		})
	}
}

func TestReportSchedulerGenerationFailureDoesNotReleaseCadence(t *testing.T) {
	lease := &singleWinnerScheduledReportLease{}
	fake := &fakeScheduledReportGenerator{
		err: errors.New("secret-generation-failure"), notify: make(chan struct{}, 4),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runReportScheduler(ctx, fake, lease, 5*time.Millisecond, time.Hour, report.FormatHTML, report.LangZH, discardLogger())
		close(done)
	}()
	waitReportCalls(t, fake.notify, 1)
	time.Sleep(40 * time.Millisecond)
	if got := fake.callCount(); got != 1 {
		t.Fatalf("failed generation retried within cadence: calls=%d, want 1", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop after cancellation")
	}
}
