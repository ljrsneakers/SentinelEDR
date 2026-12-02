package liveness

// Loop 的行为测试:用伪 Sweeper 驱动,验证"立即扫一次 + 周期重扫"、阈值透传、
// 单次失败不中断循环、以及 ctx 取消能及时停机。不触库,纯逻辑。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// fakeSweeper 记录每次调用并可注入固定结果/错误;每次调用向 notify 非阻塞投递一个
// 信号,供测试确定性地等待"第 N 次扫描发生",避免依赖 sleep 的时序脆弱断言。
type fakeSweeper struct {
	mu        sync.Mutex
	calls     int
	lastStale time.Duration
	result    storage.SweepResult
	err       error
	panicV    any
	notify    chan struct{}
}

func (f *fakeSweeper) SweepOffline(_ context.Context, staleAfter time.Duration) (storage.SweepResult, error) {
	f.mu.Lock()
	f.calls++
	f.lastStale = staleAfter
	res, err := f.result, f.err
	f.mu.Unlock()

	if f.notify != nil {
		select {
		case f.notify <- struct{}{}:
		default: // 缓冲已满则丢弃信号:不阻塞循环,计数仍如实累加。
		}
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	return res, err
}

func (f *fakeSweeper) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeSweeper) stale() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastStale
}

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// waitN 读取 notify 恰好 n 次,每次带超时,确保测试不会因未触发而永久挂起。
func waitN(t *testing.T, notify <-chan struct{}, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-notify:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for sweep #%d", i+1)
		}
	}
}

func TestLoopSweepsImmediatelyThenTicks(t *testing.T) {
	fake := &fakeSweeper{
		result: storage.SweepResult{AgentsMarked: 1},
		notify: make(chan struct{}, 128),
	}
	loop := NewLoop(fake, 5*time.Millisecond, 42*time.Second, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go loop.Run(ctx)

	// 第 1 次为立即扫描,随后每 5ms 一次;读满 3 次即证明"立即 + 周期"。
	waitN(t, fake.notify, 3)
	cancel()

	if got := fake.stale(); got != 42*time.Second {
		t.Fatalf("staleAfter passed to sweeper = %v, want 42s", got)
	}
	if got := fake.callCount(); got < 3 {
		t.Fatalf("callCount = %d, want >= 3", got)
	}
}

func TestLoopSurvivesSweepErrors(t *testing.T) {
	// 每次扫描都报错:循环必须继续下一拍,而非停摆。
	fake := &fakeSweeper{
		err:    errors.New("transient db blip"),
		notify: make(chan struct{}, 128),
	}
	loop := NewLoop(fake, 5*time.Millisecond, 90*time.Second, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go loop.Run(ctx)

	waitN(t, fake.notify, 3) // 连续 3 次报错后仍在调用 => 错误不致命。
	cancel()

	if got := fake.callCount(); got < 3 {
		t.Fatalf("callCount = %d, want >= 3 despite errors", got)
	}
}

func TestLoopSweepFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "sensitive-offline-sweep-sentinel"
	for _, tc := range []struct {
		name   string
		err    error
		panicV any
		result storage.SweepResult
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
		{name: "negative result", result: storage.SweepResult{AgentsMarked: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeSweeper{err: tc.err, panicV: tc.panicV, result: tc.result, notify: make(chan struct{}, 128)}
			loop := NewLoop(fake, 5*time.Millisecond, 90*time.Second, logger)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { loop.Run(ctx); close(done) }()
			waitN(t, fake.notify, 3)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("loop did not stop within 2s of cancel")
			}
			if fake.callCount() < 3 {
				t.Fatalf("calls=%d, want >=3", fake.callCount())
			}
			got := logs.String()
			if !strings.Contains(got, "offline sweep failed") || strings.Contains(got, secret) {
				t.Fatalf("offline sweep failure log not synthetic: %s", got)
			}
		})
	}
}

func TestLoopStopsOnCancel(t *testing.T) {
	// 间隔设为 1h,使 ticker 在测试期内不触发:仅有 1 次立即扫描;取消后应尽快返回。
	fake := &fakeSweeper{notify: make(chan struct{}, 4)}
	loop := NewLoop(fake, time.Hour, 90*time.Second, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()

	waitN(t, fake.notify, 1) // 立即扫描已发生。
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop within 2s of cancel")
	}
	if got := fake.callCount(); got != 1 {
		t.Fatalf("callCount = %d, want 1 (only the immediate sweep)", got)
	}
}

func TestNewLoopDefaultsAndOverrides(t *testing.T) {
	// 非正的 interval/staleAfter 回落默认;nil 日志回落 slog.Default。
	l := NewLoop(&fakeSweeper{}, 0, 0, nil)
	if l.interval != DefaultInterval {
		t.Fatalf("interval = %v, want %v", l.interval, DefaultInterval)
	}
	if l.staleAfter != DefaultStaleAfter {
		t.Fatalf("staleAfter = %v, want %v", l.staleAfter, DefaultStaleAfter)
	}
	if l.log == nil {
		t.Fatal("nil log must fall back to slog.Default(), got nil")
	}

	neg := NewLoop(&fakeSweeper{}, -1, -1, discardLog())
	if neg.interval != DefaultInterval || neg.staleAfter != DefaultStaleAfter {
		t.Fatalf("negative inputs not defaulted: interval=%v staleAfter=%v", neg.interval, neg.staleAfter)
	}

	// 显式正值必须被原样采用。
	ok := NewLoop(&fakeSweeper{}, 7*time.Second, 11*time.Second, discardLog())
	if ok.interval != 7*time.Second || ok.staleAfter != 11*time.Second {
		t.Fatalf("positive inputs not honored: interval=%v staleAfter=%v", ok.interval, ok.staleAfter)
	}
}
