// Package supervisor runs modules concurrently with panic recovery and
// exponential-backoff restarts, so a single collector crash never takes down
// the agent.
package supervisor

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Module is a long-running unit of work managed by the supervisor.
type Module interface {
	Name() string
	Run(ctx context.Context) error
}

// Func adapts a plain function into a Module.
type Func struct {
	name string
	fn   func(context.Context) error
}

func NewFunc(name string, fn func(context.Context) error) *Func { return &Func{name: name, fn: fn} }
func (f *Func) Name() string                                    { return f.name }
func (f *Func) Run(ctx context.Context) error                   { return f.fn(ctx) }

type Supervisor struct {
	log        *slog.Logger
	modules    []Module
	minBackoff time.Duration
	maxBackoff time.Duration
	// stableAfter: if a module ran at least this long before failing, its
	// backoff is reset (transient vs. crash-loop distinction).
	stableAfter time.Duration
}

func New(log *slog.Logger) *Supervisor {
	if log == nil {
		log = slog.Default()
	}
	return &Supervisor{
		log:         log,
		minBackoff:  time.Second,
		maxBackoff:  30 * time.Second,
		stableAfter: time.Minute,
	}
}

func (s *Supervisor) Register(m Module) { s.modules = append(s.modules, m) }

// Run starts every registered module and blocks until ctx is cancelled and all
// modules have returned.
func (s *Supervisor) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, m := range s.modules {
		name := safeModuleName(m)
		wg.Add(1)
		go func(m Module, name string) {
			defer wg.Done()
			s.runModule(ctx, m, name)
		}(m, name)
	}
	wg.Wait()
}

func (s *Supervisor) runModule(ctx context.Context, m Module, name string) {
	backoff := s.minBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := s.safeRun(ctx, m)
		if ctx.Err() != nil {
			return // orderly shutdown
		}
		if err != nil {
			s.safeLog(slog.LevelError, "module failed; will restart", name)
		} else {
			s.safeLog(slog.LevelWarn, "module returned unexpectedly; will restart", name)
		}
		if time.Since(start) >= s.stableAfter {
			backoff = s.minBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > s.maxBackoff {
			backoff = s.maxBackoff
		}
	}
}

func (s *Supervisor) safeRun(ctx context.Context, m Module) (err error) {
	defer func() {
		if recover() != nil {
			err = errModuleFailed
		}
	}()
	if m.Run(ctx) != nil {
		return errModuleFailed
	}
	return nil
}

var errModuleFailed = errors.New("supervisor module failed")

// Module identity is diagnostic metadata, not authority. Read it once before
// starting the module goroutine, recover panics, and admit only a small ASCII
// identifier so a bad implementation cannot inject secrets or control bytes.
func safeModuleName(m Module) (name string) {
	name = "unknown"
	defer func() {
		if recover() != nil {
			name = "unknown"
		}
	}()
	candidate := m.Name()
	if len(candidate) == 0 || len(candidate) > 64 {
		return name
	}
	for _, c := range []byte(candidate) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return name
		}
	}
	return candidate
}

func (s *Supervisor) safeLog(level slog.Level, message, name string) {
	defer func() { _ = recover() }()
	s.log.Log(context.Background(), level, message, "module", name)
}
