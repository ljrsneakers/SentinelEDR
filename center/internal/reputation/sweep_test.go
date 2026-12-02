package reputation

// Loop 的行为测试:用伪 ReputationSweeper 驱动,验证"立即扫一次 + 周期重扫"、单次失败
// 不中断循环、以及 ctx 取消能及时停机;另覆盖构造默认值与 nil store 降级。不触库,纯逻辑。
// 与 liveness/sweep_test.go 同一套确定性 harness:用极短间隔 + notify 信道 + 带超时的
// waitN 同步"第 N 次清扫发生",测试体内无任何真实 sleep。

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
)

// fakeSweeper 记录每次调用并可注入固定结果/错误;每次调用向 notify 非阻塞投递一个信号,
// 供测试确定性地等待"第 N 次清扫发生",避免依赖 sleep 的时序脆弱断言。
type fakeSweeper struct {
	mu     sync.Mutex
	calls  int
	result int64
	err    error
	panicV any
	notify chan struct{}
}

func (f *fakeSweeper) SweepExpiredReputation(_ context.Context) (int64, error) {
	f.mu.Lock()
	f.calls++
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
		result: 1,
		notify: make(chan struct{}, 128),
	}
	loop := New(fake, 5*time.Millisecond, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go loop.Run(ctx)

	// 第 1 次为立即清扫,随后每 5ms 一次;读满 3 次即证明"立即 + 周期"。
	waitN(t, fake.notify, 3)
	cancel()

	if got := fake.callCount(); got < 3 {
		t.Fatalf("callCount = %d, want >= 3", got)
	}
}

func TestLoopSurvivesSweepErrors(t *testing.T) {
	// 每次清扫都报错:循环必须继续下一拍,而非停摆。
	fake := &fakeSweeper{
		err:    errors.New("transient db blip"),
		notify: make(chan struct{}, 128),
	}
	loop := New(fake, 5*time.Millisecond, discardLog())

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
	const secret = "sensitive-reputation-sweep-sentinel"
	for _, tc := range []struct {
		name   string
		err    error
		panicV any
		result int64
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
		{name: "negative result", result: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeSweeper{err: tc.err, panicV: tc.panicV, result: tc.result, notify: make(chan struct{}, 128)}
			loop := New(fake, 5*time.Millisecond, logger)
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
			if !strings.Contains(got, "reputation sweep failed") || strings.Contains(got, secret) {
				t.Fatalf("reputation sweep failure log not synthetic: %s", got)
			}
		})
	}
}

func TestLoopStopsOnCancel(t *testing.T) {
	// 间隔设为 1h,使 ticker 在测试期内不触发:仅有 1 次立即清扫;取消后应尽快返回。
	fake := &fakeSweeper{notify: make(chan struct{}, 4)}
	loop := New(fake, time.Hour, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()

	waitN(t, fake.notify, 1) // 立即清扫已发生。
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

func TestNewDefaultsAndOverrides(t *testing.T) {
	// 非正的 interval 回落默认;nil 日志回落 slog.Default。
	l := New(&fakeSweeper{}, 0, nil)
	if l.interval != DefaultInterval {
		t.Fatalf("interval = %v, want %v", l.interval, DefaultInterval)
	}
	if l.log == nil {
		t.Fatal("nil log must fall back to slog.Default(), got nil")
	}

	neg := New(&fakeSweeper{}, -1, discardLog())
	if neg.interval != DefaultInterval {
		t.Fatalf("negative interval not defaulted: %v", neg.interval)
	}

	// 显式正值必须被原样采用。
	ok := New(&fakeSweeper{}, 7*time.Second, discardLog())
	if ok.interval != 7*time.Second {
		t.Fatalf("positive interval not honored: %v", ok.interval)
	}
}

func TestLoopNilStoreIsNoOp(t *testing.T) {
	// store 为 nil(未配置 DATABASE_URL 的降级路径):Run 不得 panic;取消后尽快返回。
	loop := New(nil, time.Hour, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("nil-store loop did not stop within 2s of cancel")
	}
}
