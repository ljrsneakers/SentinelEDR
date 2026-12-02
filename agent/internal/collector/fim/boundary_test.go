package fim

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

type failingBaselineStore struct {
	mu          sync.Mutex
	entries     map[string]Entry
	loadErr     error
	loadPanic   any
	saveErr     error
	savePanic   any
	deleteErr   error
	deletePanic any
	closeErr    error
	closePanic  any
	closeCalls  int
}

func (s *failingBaselineStore) Load() (map[string]Entry, error) {
	if s.loadPanic != nil {
		panic(s.loadPanic)
	}
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Entry, len(s.entries))
	for k, v := range s.entries {
		out[k] = v
	}
	return out, nil
}

func (s *failingBaselineStore) Save(path string, entry Entry) error {
	if s.savePanic != nil {
		panic(s.savePanic)
	}
	if s.saveErr != nil {
		return s.saveErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]Entry)
	}
	s.entries[path] = entry
	return nil
}

func (s *failingBaselineStore) Delete(path string) error {
	if s.deletePanic != nil {
		panic(s.deletePanic)
	}
	if s.deleteErr != nil {
		return s.deleteErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, path)
	return nil
}

func (s *failingBaselineStore) Close() error {
	s.mu.Lock()
	s.closeCalls++
	s.mu.Unlock()
	if s.closePanic != nil {
		panic(s.closePanic)
	}
	return s.closeErr
}

func TestRunPersistentLoadFailureDoesNotRebaseline(t *testing.T) {
	const secret = "sensitive-baseline-store-error"
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "shell.php"), "attacker state")
	for _, tc := range []struct {
		name  string
		err   error
		panic any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panic: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &failingBaselineStore{loadErr: tc.err, loadPanic: tc.panic}
			var logs bytes.Buffer
			collector := New(Config{Paths: []string{dir}, BaselinePath: filepath.Join(dir, secret+".db")}, slog.New(slog.NewTextHandler(&logs, nil)))
			collector.openStore = func(string) (baselineStore, error) { return store, nil }
			var events []model.Event
			err := collector.Run(context.Background(), func(event model.Event) error { events = append(events, event); return nil })
			if !errors.Is(err, errBaselineUnavailable) || len(events) != 0 {
				t.Fatalf("Run() error=%v events=%d, want closed failure without rebaseline", err, len(events))
			}
			if strings.Contains(logs.String(), secret) || store.closeCalls != 1 {
				t.Fatalf("logs=%q closeCalls=%d", logs.String(), store.closeCalls)
			}
		})
	}
}

func TestRunPersistentOpenAndCloseFailuresAreContained(t *testing.T) {
	const secret = "sensitive-open-close-error"
	dir := t.TempDir()
	t.Run("open panic", func(t *testing.T) {
		var logs bytes.Buffer
		collector := New(Config{Paths: []string{dir}, BaselinePath: filepath.Join(dir, "baseline.db")}, slog.New(slog.NewTextHandler(&logs, nil)))
		collector.openStore = func(string) (baselineStore, error) { panic(secret) }
		if err := collector.Run(context.Background(), func(model.Event) error { return nil }); !errors.Is(err, errBaselineUnavailable) {
			t.Fatalf("Run() error=%v", err)
		}
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("logs leaked panic: %q", logs.String())
		}
	})

	for _, tc := range []struct {
		name  string
		err   error
		panic any
	}{
		{name: "close error", err: errors.New(secret)},
		{name: "close panic", panic: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &failingBaselineStore{entries: map[string]Entry{}, closeErr: tc.err, closePanic: tc.panic}
			var logs bytes.Buffer
			collector := New(Config{Paths: []string{dir}, BaselinePath: filepath.Join(dir, "baseline.db")}, slog.New(slog.NewTextHandler(&logs, nil)))
			collector.openStore = func(string) (baselineStore, error) { return store, nil }
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_ = collector.Run(ctx, func(model.Event) error { return nil })
			if strings.Contains(logs.String(), secret) || store.closeCalls != 1 {
				t.Fatalf("logs=%q closeCalls=%d", logs.String(), store.closeCalls)
			}
		})
	}
}

func TestScanEmitPanicDoesNotCommitChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.php")
	collector := newTestCollector(t, dir, []string{".php"})
	if err := collector.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "new content")
	if err := collector.scan(context.Background(), func(model.Event) error { panic("sensitive emit panic") }, false); !errors.Is(err, errEventDeliveryFailed) {
		t.Fatalf("scan() error=%v, want fixed delivery failure", err)
	}
	collector.mu.Lock()
	_, committed := collector.baseline[path]
	collector.mu.Unlock()
	if committed {
		t.Fatal("event panic committed the unseen file into the baseline")
	}
	var events []model.Event
	if err := collector.scan(context.Background(), func(event model.Event) error { events = append(events, event); return nil }, false); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].TraceKey != path {
		t.Fatalf("retry events=%+v, want the uncommitted change", events)
	}
}

func TestScanStoreFailureCommitsOnlyAfterDurableMutation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		panic any
	}{
		{name: "error", err: errors.New("sensitive save error")},
		{name: "panic", panic: "sensitive save panic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "new.txt")
			store := &failingBaselineStore{entries: map[string]Entry{}, saveErr: tc.err, savePanic: tc.panic}
			collector := New(Config{Paths: []string{dir}}, testLogger())
			collector.store = store
			collector.baseline = map[string]Entry{}
			writeFile(t, path, "new content")
			var delivered int
			if err := collector.scan(context.Background(), func(model.Event) error { delivered++; return nil }, false); !errors.Is(err, errBaselineUnavailable) {
				t.Fatalf("scan() error=%v, want fixed baseline failure", err)
			}
			collector.mu.Lock()
			_, committed := collector.baseline[path]
			collector.mu.Unlock()
			if delivered != 1 || committed {
				t.Fatalf("delivered=%d committed=%v, want delivered but retryable baseline", delivered, committed)
			}
			store.saveErr = nil
			store.savePanic = nil
			delivered = 0
			if err := collector.scan(context.Background(), func(model.Event) error { delivered++; return nil }, false); err != nil {
				t.Fatal(err)
			}
			if delivered != 1 {
				t.Fatalf("retry delivered=%d, want at-least-once duplicate", delivered)
			}
		})
	}
}

func TestScanDeleteFailureDoesNotCommitRemoval(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		panic any
	}{
		{name: "error", err: errors.New("sensitive delete error")},
		{name: "panic", panic: "sensitive delete panic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "gone.txt")
			entry := Entry{Path: path}
			store := &failingBaselineStore{
				entries: map[string]Entry{path: entry}, deleteErr: tc.err, deletePanic: tc.panic,
			}
			collector := New(Config{Paths: []string{dir}}, testLogger())
			collector.store = store
			collector.baseline = map[string]Entry{path: entry}
			var delivered int
			if err := collector.scan(context.Background(), func(model.Event) error { delivered++; return nil }, false); !errors.Is(err, errBaselineUnavailable) {
				t.Fatalf("scan() error=%v", err)
			}
			collector.mu.Lock()
			_, retained := collector.baseline[path]
			collector.mu.Unlock()
			if delivered != 1 || !retained {
				t.Fatalf("delivered=%d retained=%v, want retryable deletion", delivered, retained)
			}
		})
	}
}

func TestRunContinuesAfterRescanDeliveryFailure(t *testing.T) {
	dir := t.TempDir()
	collector := New(Config{Paths: []string{dir}, ScanInterval: 5 * time.Millisecond}, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	calls := 0
	done := make(chan error, 1)
	go func() {
		done <- collector.Run(ctx, func(model.Event) error {
			mu.Lock()
			calls++
			current := calls
			mu.Unlock()
			if current == 2 {
				panic("one delivery fails")
			}
			return nil
		})
	}()
	time.Sleep(15 * time.Millisecond)
	writeFile(t, filepath.Join(dir, "change.txt"), "one")
	time.Sleep(40 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestRunRealtimeNoticeTriggersAuthoritativeScan(t *testing.T) {
	dir := t.TempDir()
	notices := make(chan realtimeNotice, 1)
	failures := make(chan struct{}, 1)
	opened := make(chan struct{}, 1)
	closed := 0
	collector := New(Config{Paths: []string{dir}, ScanInterval: time.Hour, Realtime: true}, testLogger())
	collector.realtimeDebounce = 10 * time.Millisecond
	collector.realtimeMinScan = 0
	collector.openRealtime = func(roots []string, limit int) (realtimeSession, error) {
		if len(roots) != 1 || roots[0] != dir || limit != defaultRealtimeMaxWatches {
			t.Fatalf("realtime open roots=%v limit=%d", roots, limit)
		}
		select {
		case opened <- struct{}{}:
		default:
		}
		return realtimeSession{
			notices: notices, failures: failures,
			close: func() error { closed++; return nil },
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan model.Event, 4)
	done := make(chan error, 1)
	go func() { done <- collector.Run(ctx, func(event model.Event) error { events <- event; return nil }) }()
	select {
	case <-opened:
	case <-time.After(2 * time.Second):
		t.Fatal("realtime monitor was not opened")
	}
	select {
	case <-events: // cold baseline summary
	case <-time.After(2 * time.Second):
		t.Fatal("cold baseline event missing")
	}
	changed := filepath.Join(dir, "changed.php")
	writeFile(t, changed, "<?php echo 1;")
	notices <- realtimeNotice{}
	select {
	case event := <-events:
		if event.Entities["file"] != changed || event.Data["op"] != opAdded {
			t.Fatalf("realtime event = %+v", event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("realtime change was not emitted")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
	if closed != 1 {
		t.Fatalf("realtime close calls = %d", closed)
	}
}

func TestRealtimeDependencyBoundary(t *testing.T) {
	secret := "realtime-secret-sentinel"
	if _, failed := callOpenRealtime(func([]string, int) (realtimeSession, error) {
		panic(secret)
	}, []string{"/tmp"}, 1); !failed {
		t.Fatal("panic opener was accepted")
	}
	if !callCloseRealtime(func() error { panic(secret) }) {
		t.Fatal("panic close was accepted")
	}
	collector := New(Config{Paths: []string{t.TempDir()}, Realtime: true, MaxWatches: hardRealtimeMaxWatches + 1}, testLogger())
	if !collector.realtimeBad {
		t.Fatal("oversized direct realtime budget was not rejected")
	}
}

func TestValidBaselineRejectsUntrustedSuccessValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	good := Entry{Path: path, Hash: strings.Repeat("a", 64)}
	if !validBaseline(map[string]Entry{path: good}, 1) {
		t.Fatal("valid baseline rejected")
	}
	for _, entries := range []map[string]Entry{
		{"relative": {Path: "relative"}},
		{path: {Path: "different"}},
		{path: {Path: path, Size: -1}},
		{path: {Path: path, Hash: strings.Repeat("A", 64)}},
		{path: {Path: path, Hash: "short"}},
	} {
		if validBaseline(entries, 1) {
			t.Fatalf("invalid baseline accepted: %+v", entries)
		}
	}
	if validBaseline(map[string]Entry{path: good}, 0) {
		t.Fatal("non-positive baseline limit accepted")
	}
}

func TestScanBoundsPreservePreviousBaseline(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.txt")
	writeFile(t, oldPath, "old")
	collector := New(Config{Paths: []string{dir}, MaxFiles: 1, MaxEntries: 2}, testLogger())
	if err := collector.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "second.txt"), "second")
	if err := collector.scan(context.Background(), func(model.Event) error { return nil }, false); !errors.Is(err, errScanIncomplete) {
		t.Fatalf("scan() error=%v, want incomplete bound", err)
	}
	collector.mu.Lock()
	_, retained := collector.baseline[oldPath]
	count := len(collector.baseline)
	collector.mu.Unlock()
	if !retained || count != 1 {
		t.Fatalf("baseline retained=%v count=%d, want previous complete snapshot", retained, count)
	}
}
