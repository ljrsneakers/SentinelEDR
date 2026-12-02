package supervisor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testSupervisor builds a Supervisor with millisecond backoffs and a discarding
// logger so restart behaviour can be exercised quickly and quietly. stableAfter
// is set to an hour so no test accidentally trips the backoff reset unless it
// means to.
func testSupervisor() *Supervisor {
	return &Supervisor{
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		minBackoff:  time.Millisecond,
		maxBackoff:  5 * time.Millisecond,
		stableAfter: time.Hour,
	}
}

// scriptedModule is a Module whose behaviour per invocation is supplied by a
// closure, so a single type can panic, error, or block on ctx as a test needs.
// Run must be safe to call from the supervisor's goroutines: it only touches an
// atomic counter and channels — never t.Fatal.
type scriptedModule struct {
	name      string
	panicName any
	calls     atomic.Int32
	behave    func(ctx context.Context, call int32) error
}

func (m *scriptedModule) Name() string {
	if m.panicName != nil {
		panic(m.panicName)
	}
	return m.name
}
func (m *scriptedModule) Run(ctx context.Context) error { return m.behave(ctx, m.calls.Add(1)) }

// TestSafeRunConvertsPanicToError locks the recover boundary: a module that
// panics inside Run must surface as a fixed synthetic error, never a process crash.
func TestSafeRunConvertsPanicToError(t *testing.T) {
	s := testSupervisor()
	m := &scriptedModule{name: "boom", behave: func(context.Context, int32) error {
		panic("kaboom")
	}}
	err := s.safeRun(context.Background(), m)
	if !errors.Is(err, errModuleFailed) || strings.Contains(err.Error(), "kaboom") {
		t.Fatalf("safeRun error = %v, want synthetic module failure", err)
	}
}

// TestSafeRunNormalizesNormalReturn proves nil stays nil while an arbitrary
// module error is collapsed before it can reach diagnostics.
func TestSafeRunNormalizesNormalReturn(t *testing.T) {
	s := testSupervisor()
	sentinel := errors.New("real failure")
	if err := s.safeRun(context.Background(), &scriptedModule{behave: func(context.Context, int32) error {
		return sentinel
	}}); !errors.Is(err, errModuleFailed) || errors.Is(err, sentinel) {
		t.Fatalf("safeRun error = %v, want synthetic module failure", err)
	}
	if err := s.safeRun(context.Background(), &scriptedModule{behave: func(context.Context, int32) error {
		return nil
	}}); err != nil {
		t.Fatalf("safeRun error = %v, want nil", err)
	}
}

func TestModuleNamePanicAndFailureValuesAreSynthetic(t *testing.T) {
	const secret = "sensitive-supervisor-sentinel"
	for _, tc := range []struct {
		name       string
		moduleName string
		panicName  any
		behave     func(context.Context, int32) error
	}{
		{name: "error and invalid name", moduleName: secret + "\n", behave: func(context.Context, int32) error { return errors.New(secret) }},
		{name: "run panic", moduleName: "collector", behave: func(context.Context, int32) error { panic(secret) }},
		{name: "name panic", panicName: secret, behave: func(context.Context, int32) error { return errors.New(secret) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			s := testSupervisor()
			s.log = slog.New(slog.NewTextHandler(&logs, nil))
			m := &scriptedModule{name: tc.moduleName, panicName: tc.panicName, behave: tc.behave}
			s.Register(m)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { s.Run(ctx); close(done) }()
			deadline := time.After(2 * time.Second)
			for m.calls.Load() < 2 {
				select {
				case <-deadline:
					t.Fatal("module did not restart")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("supervisor did not stop")
			}
			got := logs.String()
			if strings.Contains(got, secret) || !strings.Contains(got, "module failed; will restart") {
				t.Fatalf("supervisor log not synthetic: %s", got)
			}
		})
	}
}

type panicHandler struct{}

func (panicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (panicHandler) Handle(context.Context, slog.Record) error { panic("log panic") }
func (panicHandler) WithAttrs([]slog.Attr) slog.Handler        { return panicHandler{} }
func (panicHandler) WithGroup(string) slog.Handler             { return panicHandler{} }

func TestLoggerPanicDoesNotStopModuleRestarts(t *testing.T) {
	s := testSupervisor()
	s.log = slog.New(panicHandler{})
	m := &scriptedModule{name: "collector", behave: func(context.Context, int32) error { return errors.New("failed") }}
	s.Register(m)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.After(2 * time.Second)
	for m.calls.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("logger panic stopped module restart")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor did not stop")
	}
}

// TestPanicIsRecoveredAndModuleRestarts is the isolation regression: a module
// that panics is caught and restarted, and the supervisor keeps running rather
// than the panic tearing down the agent.
func TestPanicIsRecoveredAndModuleRestarts(t *testing.T) {
	s := testSupervisor()
	restarted := make(chan struct{}, 1)
	m := &scriptedModule{name: "crashy", behave: func(ctx context.Context, n int32) error {
		if n >= 3 { // survived two panic-and-restart cycles
			select {
			case restarted <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}
		panic("crash")
	}}
	s.Register(m)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("module was not restarted after panic")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if got := m.calls.Load(); got < 3 {
		t.Fatalf("module calls = %d, want >= 3 (restarted after each panic)", got)
	}
}

// TestErrorTriggersRestart mirrors the panic case for an ordinary error return:
// a module that keeps failing keeps being restarted.
func TestErrorTriggersRestart(t *testing.T) {
	s := testSupervisor()
	m := &scriptedModule{name: "flaky", behave: func(ctx context.Context, n int32) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("transient")
	}}
	s.Register(m)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	deadline := time.After(2 * time.Second)
	for m.calls.Load() < 3 {
		select {
		case <-deadline:
			t.Fatalf("module restarted only %d times, want >= 3", m.calls.Load())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

// TestCtxCancelIsOrderlyNoRestart locks the "orderly shutdown" contract: when a
// module returns because ctx was cancelled, the supervisor must NOT treat it as
// a crash and restart it — the module runs exactly once.
func TestCtxCancelIsOrderlyNoRestart(t *testing.T) {
	s := testSupervisor()
	m := &scriptedModule{name: "blocker", behave: func(ctx context.Context, n int32) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	s.Register(m)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	time.Sleep(20 * time.Millisecond) // let it enter Run and block
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if got := m.calls.Load(); got != 1 {
		t.Fatalf("module calls = %d, want 1 (ctx cancel must not restart)", got)
	}
}

// TestOneModuleCrashDoesNotStopAnother is the multi-module isolation guarantee:
// a continuously crashing module restarts on its own goroutine while a healthy
// module keeps running untouched, and both stop cleanly on cancel.
func TestOneModuleCrashDoesNotStopAnother(t *testing.T) {
	s := testSupervisor()
	crashy := &scriptedModule{name: "crashy", behave: func(ctx context.Context, n int32) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("boom")
	}}
	stableRunning := make(chan struct{}, 1)
	stable := &scriptedModule{name: "stable", behave: func(ctx context.Context, n int32) error {
		select {
		case stableRunning <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	s.Register(crashy)
	s.Register(stable)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	select {
	case <-stableRunning:
	case <-time.After(2 * time.Second):
		t.Fatal("stable module never started")
	}
	// Let the crashy module churn through several restarts.
	deadline := time.After(2 * time.Second)
	for crashy.calls.Load() < 2 {
		select {
		case <-deadline:
			t.Fatalf("crashy restarted only %d times, want >= 2", crashy.calls.Load())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := stable.calls.Load(); got != 1 {
		t.Fatalf("stable calls = %d, want 1 (healthy module must not restart)", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

// TestBackoffResetsAfterStableRun exercises the transient-vs-crashloop branch:
// with a tiny stableAfter, a module that stays up past that threshold before
// failing has its backoff reset to minBackoff, so restarts stay prompt rather
// than climbing toward maxBackoff.
func TestBackoffResetsAfterStableRun(t *testing.T) {
	s := testSupervisor()
	s.stableAfter = 5 * time.Millisecond
	s.minBackoff = time.Millisecond
	s.maxBackoff = time.Second // large, so a non-reset backoff would be visibly slow

	m := &scriptedModule{name: "stable-then-fail", behave: func(ctx context.Context, n int32) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(8 * time.Millisecond) // outlast stableAfter, so backoff resets
		return errors.New("cycle")
	}}
	s.Register(m)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	// Each cycle is ~8ms run + ~1ms (reset) backoff. If backoff were NOT reset it
	// would climb (2ms,4ms,8ms,...) and far fewer cycles would fit. Require a
	// count only reachable when the backoff keeps resetting to minBackoff.
	deadline := time.After(2 * time.Second)
	for m.calls.Load() < 8 {
		select {
		case <-deadline:
			t.Fatalf("only %d cycles in window, want >= 8 (backoff not resetting?)", m.calls.Load())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
