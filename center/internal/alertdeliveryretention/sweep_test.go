package alertdeliveryretention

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

type fakeSweeper struct {
	mu     sync.Mutex
	calls  int
	result int64
	err    error
	panicV any
	notify chan struct{}
}

func (f *fakeSweeper) SweepAlertDeliveryHistory(context.Context) (int64, error) {
	f.mu.Lock()
	f.calls++
	result, err := f.result, f.err
	f.mu.Unlock()
	if f.notify != nil {
		select {
		case f.notify <- struct{}{}:
		default:
		}
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	return result, err
}

func (f *fakeSweeper) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func waitCalls(t *testing.T, notify <-chan struct{}, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		select {
		case <-notify:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for sweep %d", i+1)
		}
	}
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestLoopSweepsImmediatelyAndRepeats(t *testing.T) {
	fake := &fakeSweeper{result: 1, notify: make(chan struct{}, 32)}
	loop := New(fake, 5*time.Millisecond, quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()
	waitCalls(t, fake.notify, 3)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
	if fake.callCount() < 3 {
		t.Fatalf("calls=%d, want >=3", fake.callCount())
	}
}

func TestLoopFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "alert-delivery-retention-secret-sentinel"
	for _, tc := range []struct {
		name   string
		result int64
		err    error
		panicV any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
		{name: "negative", result: -1},
		{name: "over batch", result: storage.AlertDeliveryRetentionBatch + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			fake := &fakeSweeper{result: tc.result, err: tc.err, panicV: tc.panicV,
				notify: make(chan struct{}, 32)}
			loop := New(fake, 5*time.Millisecond, slog.New(slog.NewTextHandler(&logs, nil)))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { loop.Run(ctx); close(done) }()
			waitCalls(t, fake.notify, 3)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("loop did not stop")
			}
			got := logs.String()
			if !strings.Contains(got, "alert delivery retention sweep failed") || strings.Contains(got, secret) {
				t.Fatalf("failure log not synthetic: %s", got)
			}
		})
	}
}

func TestLoopDefaultsAndNilStore(t *testing.T) {
	loop := New(nil, 0, nil)
	if loop.interval != DefaultInterval || loop.log == nil {
		t.Fatalf("defaults = (%v,%v)", loop.interval, loop.log)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { loop.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("nil-store loop did not stop")
	}
}
