package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/core/transport"
	"github.com/sentineledr/agent/internal/model"
	"github.com/sentineledr/agent/internal/response/hostaction"
)

type fakeRetentionSweeper struct {
	calls  atomic.Int32
	result hostaction.RetentionSweepResult
	panicV any
}

func (f *fakeRetentionSweeper) Sweep() hostaction.RetentionSweepResult {
	f.calls.Add(1)
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.result
}

type fakeHostResponseTransport struct {
	host  *transport.HostResponseCommand
	cmds  []transport.Command
	err   error
	panic any
}

func (f *fakeHostResponseTransport) Heartbeat(context.Context, []transport.CommandAck) ([]transport.Command, error) {
	return nil, nil
}
func (f *fakeHostResponseTransport) HeartbeatControls(context.Context, []transport.CommandAck,
	[]transport.UpgradeAck, []transport.ConfigAck) ([]transport.Command, *transport.UpgradeCommand,
	*transport.ConfigCommand, error) {
	return nil, nil, nil, nil
}
func (f *fakeHostResponseTransport) HeartbeatHostResponseControls(context.Context, []transport.CommandAck,
	[]transport.UpgradeAck, []transport.ConfigAck, []transport.HostResponseAck) ([]transport.Command,
	*transport.UpgradeCommand, *transport.ConfigCommand, *transport.HostResponseCommand, error) {
	if f.panic != nil {
		panic(f.panic)
	}
	return f.cmds, nil, nil, f.host, f.err
}
func (f *fakeHostResponseTransport) HeartbeatAllControls(context.Context, []transport.CommandAck,
	[]transport.UpgradeAck, []transport.ConfigAck, []transport.MaintenanceUpgradeAck,
	[]transport.HostResponseAck) ([]transport.Command, *transport.UpgradeCommand,
	*transport.ConfigCommand, *transport.HostResponseCommand, *transport.MaintenanceUpgradeCommand, error) {
	if f.panic != nil {
		panic(f.panic)
	}
	return f.cmds, nil, nil, f.host, nil, f.err
}
func (*fakeHostResponseTransport) FetchRelease(context.Context, string, int64, func(io.Reader) error) error {
	return nil
}
func (*fakeHostResponseTransport) FetchMaintenanceRelease(context.Context, string, int64, func(io.Reader) error) error {
	return nil
}
func (*fakeHostResponseTransport) FetchConfig(context.Context, string, int64, func(io.Reader) error) error {
	return nil
}

type fakeHeartbeater struct {
	mu      sync.Mutex
	calls   int
	err     error
	panicV  any
	cmds    []transport.Command
	notify  chan struct{}
	pending [][]transport.CommandAck
}

type panicMainLogHandler struct{}

func (panicMainLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (panicMainLogHandler) Handle(context.Context, slog.Record) error {
	panic("sensitive-main-log-panic")
}
func (h panicMainLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panicMainLogHandler) WithGroup(string) slog.Handler      { return h }

func (f *fakeHeartbeater) Heartbeat(_ context.Context, acks []transport.CommandAck) ([]transport.Command, error) {
	f.mu.Lock()
	f.calls++
	f.pending = append(f.pending, append([]transport.CommandAck(nil), acks...))
	f.mu.Unlock()
	if f.notify != nil {
		f.notify <- struct{}{}
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.cmds, f.err
}

func (f *fakeHeartbeater) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func waitHeartbeats(t *testing.T, notify <-chan struct{}, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-notify:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for heartbeat #%d", i+1)
		}
	}
}

func TestHeartbeatFailuresAreSyntheticAndRetried(t *testing.T) {
	const secret = "sensitive-heartbeat-sentinel"
	const duplicateID = "00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct {
		name   string
		err    error
		panicV any
		cmds   []transport.Command
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
		{name: "oversized success", cmds: make([]transport.Command, maxCommandsPerHeartbeat+1)},
		{name: "malformed command id", cmds: []transport.Command{{ID: secret}}},
		{name: "duplicate command ids", cmds: []transport.Command{{ID: duplicateID}, {ID: duplicateID}}},
		{name: "lower upper command id aliases", cmds: []transport.Command{{ID: "abcdefab-cdef-4abc-8def-abcdefabcdef"}, {ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"}}},
		{name: "upper lower command id aliases", cmds: []transport.Command{{ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"}, {ID: "abcdefab-cdef-4abc-8def-abcdefabcdef"}}},
		{name: "mixed command id aliases", cmds: []transport.Command{{ID: "AbCdEfAb-CdEf-4AbC-8dEf-AbCdEfAbCdEf"}, {ID: "aBcDeFaB-cDeF-4aBc-8DeF-aBcDeFaBcDeF"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeHeartbeater{err: tc.err, panicV: tc.panicV, cmds: tc.cmds, notify: make(chan struct{}, 128)}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				heartbeatLoop(ctx, fake, nil, 5*time.Millisecond, logger)
				close(done)
			}()

			waitHeartbeats(t, fake.notify, 3)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("heartbeat loop did not stop within 2s of cancel")
			}
			if got := fake.callCount(); got < 3 {
				t.Fatalf("calls=%d, want >=3", got)
			}
			got := logs.String()
			if !strings.Contains(got, "heartbeat failed; will retry next tick") || strings.Contains(got, secret) {
				t.Fatalf("heartbeat failure log not synthetic: %s", got)
			}
		})
	}
}

func TestCallHeartbeatPreservesDistinctCommandIDSpelling(t *testing.T) {
	want := []transport.Command{
		{ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDE0"},
		{ID: "abcdefab-cdef-4abc-8def-abcdefabcde1"},
	}
	got, failed := callHeartbeat(context.Background(), &fakeHeartbeater{cmds: want}, nil)
	if failed || len(got) != len(want) {
		t.Fatalf("callHeartbeat() failed=%v commands=%d, want success with %d", failed, len(got), len(want))
	}
	for i := range want {
		if got[i].ID != want[i].ID {
			t.Fatalf("command %d ID=%q, want compatible spelling %q", i, got[i].ID, want[i].ID)
		}
	}
}

func TestCallHeartbeatHostResponseControlsFailsClosed(t *testing.T) {
	valid := &transport.HostResponseCommand{
		RequestID:     "00000000-0000-4000-8000-000000000001",
		SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action:        "quarantine_file", RootID: "fim-0123456789abcdef0123456789abcdef",
		RelativePath: "public/shell.php", ExpectedDevice: 1, ExpectedInode: 2,
		ExpectedNlink: 1, ExpectedSize: 3,
		ExpectedSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	for _, tc := range []struct {
		name string
		fake *fakeHostResponseTransport
	}{
		{name: "transport error", fake: &fakeHostResponseTransport{err: errors.New("sensitive")}},
		{name: "transport panic", fake: &fakeHostResponseTransport{panic: "sensitive"}},
		{name: "malformed host identity", fake: &fakeHostResponseTransport{host: &transport.HostResponseCommand{RequestID: "bad"}}},
		{name: "host co-delivery", fake: &fakeHostResponseTransport{host: valid, cmds: []transport.Command{{ID: "00000000-0000-4000-8000-000000000003"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, _, failed := callHeartbeatHostResponseControls(context.Background(), tc.fake, nil, nil, nil, nil, nil)
			if !failed {
				t.Fatal("untrusted host response success was accepted")
			}
		})
	}
	_, _, _, got, _, failed := callHeartbeatHostResponseControls(context.Background(),
		&fakeHostResponseTransport{host: valid}, nil, nil, nil, nil, nil)
	if failed || got == nil || *got != *valid {
		t.Fatalf("valid host response failed=%v command=%#v", failed, got)
	}
}

func TestHeartbeatLoggerPanicDoesNotStopRetries(t *testing.T) {
	fake := &fakeHeartbeater{
		err:    errors.New("sensitive-heartbeat-error"),
		notify: make(chan struct{}, 128),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		heartbeatLoop(ctx, fake, nil, 5*time.Millisecond, slog.New(panicMainLogHandler{}))
		close(done)
	}()

	waitHeartbeats(t, fake.notify, 3)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat loop did not stop after logger panic and cancellation")
	}
	if got := fake.callCount(); got < 3 {
		t.Fatalf("heartbeat calls=%d, want at least 3 after logger panic", got)
	}
}

func TestConfigWatcherFailuresRetryAndCancelCleanly(t *testing.T) {
	const secret = "sensitive-config-watcher-loop-sentinel"
	for _, panicWatcher := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "panic"}[panicWatcher], func(t *testing.T) {
			var calls atomic.Int32
			watch := func(context.Context) error {
				calls.Add(1)
				if panicWatcher {
					panic(secret)
				}
				return errors.New(secret)
			}
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				runConfigWatcherLoop(ctx, slog.New(slog.NewTextHandler(&logs, nil)), watch, time.Millisecond)
				close(done)
			}()
			deadline := time.After(2 * time.Second)
			for calls.Load() < 3 {
				select {
				case <-deadline:
					t.Fatal("watcher did not retry")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("watcher loop did not stop")
			}
			if got := logs.String(); strings.Contains(got, secret) || !strings.Contains(got, "configuration watcher stopped; will retry") {
				t.Fatalf("watcher loop log not synthetic: %s", got)
			}
		})
	}
}

func TestWatchdogFailuresAreSyntheticAndLoopContinues(t *testing.T) {
	const secret = "sensitive-watchdog-sentinel"
	for _, panicNotifier := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "panic"}[panicNotifier], func(t *testing.T) {
			var calls atomic.Int32
			notify := func() error {
				calls.Add(1)
				if panicNotifier {
					panic(secret)
				}
				return errors.New(secret)
			}
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				watchdogLoop(ctx, slog.New(slog.NewTextHandler(&logs, nil)), notify, time.Millisecond)
				close(done)
			}()
			deadline := time.After(2 * time.Second)
			for calls.Load() < 3 {
				select {
				case <-deadline:
					t.Fatal("watchdog loop stopped after notifier failure")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("watchdog loop did not stop")
			}
			got := logs.String()
			if strings.Contains(got, secret) || !strings.Contains(got, "sd_notify WATCHDOG failed") {
				t.Fatalf("watchdog log not synthetic: %s", got)
			}
		})
	}
}

func TestCallNotifierNilAndSuccess(t *testing.T) {
	if !callNotifier(nil) {
		t.Fatal("nil notifier should fail")
	}
	if callNotifier(func() error { return nil }) {
		t.Fatal("successful notifier reported failure")
	}
}

type fakePipelineCorrelator struct {
	mu     sync.Mutex
	calls  int
	panicV any
	emit   *model.Event
}

func (f *fakePipelineCorrelator) Observe(_ model.Event, emit collector.Emit) {
	f.mu.Lock()
	f.calls++
	panicValue := f.panicV
	derived := f.emit
	f.mu.Unlock()
	if panicValue != nil {
		panic(panicValue)
	}
	if derived != nil {
		emit(*derived)
	}
}

func (f *fakePipelineCorrelator) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakePipelineResponder struct {
	started  chan struct{}
	finished chan struct{}
	release  chan struct{}
	panicV   any
	audit    model.Event
}

type gatedPipelineResponder struct {
	started chan struct{}
	release chan struct{}
}

func (f *gatedPipelineResponder) Handle(_ context.Context, _ model.Event, _ func(model.Event)) {
	f.started <- struct{}{}
	<-f.release
}

func (f *fakePipelineResponder) Handle(_ context.Context, _ model.Event, emit func(model.Event)) {
	if f.finished != nil {
		defer close(f.finished)
	}
	if f.started != nil {
		close(f.started)
	}
	if f.release != nil {
		<-f.release
	}
	if f.panicV != nil {
		panic(f.panicV)
	}
	emit(f.audit)
}

func TestPipelineCorrelationPanicDoesNotStopConsumer(t *testing.T) {
	const secret = "sensitive-pipeline-correlation-sentinel"
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	corr := &fakePipelineCorrelator{panicV: secret}
	ctx, cancel := context.WithCancel(context.Background())
	pipe, drain := newPipeline(ctx, logger, nil, corr, nil)
	emit := pipe.emitter(sourceSSH)
	emit(model.Event{Type: model.EventSSH})
	emit(model.Event{Type: model.EventProcess})

	deadline := time.After(2 * time.Second)
	for corr.callCount() < 2 {
		select {
		case <-deadline:
			t.Fatal("pipeline consumer stopped after correlator panic")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	drain()
	if got := logs.String(); strings.Contains(got, secret) || strings.Count(got, "event correlator failed") != 2 {
		t.Fatalf("correlator failures not synthetic: %s", got)
	}
}

func TestPipelineDrainWaitsForLateResponseAudit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	resp := &fakePipelineResponder{
		started: started,
		release: release,
		audit: model.Event{
			Type: model.EventResponse, Title: "late response audit",
		},
	}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	pipe, drain := newPipeline(ctx, slog.New(slog.NewTextHandler(&logs, nil)), resp, nil, nil)
	emit := pipe.emitter(sourceSSH)
	emit(model.Event{Type: model.EventSSH, Title: "source", Data: map[string]any{"recommend": "block_ip"}})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("responder did not start")
	}
	cancel()
	drained := make(chan struct{})
	go func() {
		drain()
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("drain returned before in-flight responder finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish after responder released")
	}
	if got := logs.String(); !strings.Contains(got, "late response audit") {
		t.Fatalf("late response audit was not drained: %s", got)
	}
}

func TestPipelineResponderPanicIsSyntheticAndDoesNotStopConsumer(t *testing.T) {
	const secret = "sensitive-pipeline-responder-sentinel"
	resp := &fakePipelineResponder{panicV: secret}
	corr := &fakePipelineCorrelator{}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	pipe, drain := newPipeline(ctx, slog.New(slog.NewTextHandler(&logs, nil)), resp, corr, nil)
	emit := pipe.emitter(sourceSSH)
	emit(model.Event{Type: model.EventSSH, Data: map[string]any{"recommend": "block_ip"}})
	emit(model.Event{Type: model.EventProcess, Data: map[string]any{"recommend": "block_ip"}})

	deadline := time.After(2 * time.Second)
	for corr.callCount() < 2 {
		select {
		case <-deadline:
			t.Fatal("pipeline consumer stopped after responder panic")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	drain()
	got := logs.String()
	if strings.Contains(got, secret) || strings.Count(got, "event responder failed") != 2 {
		t.Fatalf("responder failures not synthetic: %s", got)
	}
}

func TestPipelineRejectsInvalidDerivedEventTypes(t *testing.T) {
	invalid := model.Event{Type: model.EventSSH, Title: "invalid derived"}
	corr := &fakePipelineCorrelator{emit: &invalid}
	finished := make(chan struct{})
	resp := &fakePipelineResponder{audit: invalid, finished: finished}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	pipe, drain := newPipeline(ctx, slog.New(slog.NewTextHandler(&logs, nil)), resp, corr, nil)
	emit := pipe.emitter(sourceSSH)
	emit(model.Event{Type: model.EventProcess, Title: "source", Data: map[string]any{"recommend": "block_ip"}})

	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("responder did not finish")
	}
	cancel()
	drain()
	got := logs.String()
	if !strings.Contains(got, "event correlator returned invalid event") || !strings.Contains(got, "event responder returned invalid event") {
		t.Fatalf("invalid derived events were not rejected: %s", got)
	}
}

func TestPipelineBoundsConcurrentResponsesAndSkipsIrrelevantEvents(t *testing.T) {
	resp := &gatedPipelineResponder{started: make(chan struct{}, maxConcurrentResponses+1), release: make(chan struct{})}
	corr := &fakePipelineCorrelator{}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	pipe, drain := newPipeline(ctx, slog.New(slog.NewTextHandler(&logs, nil)), resp, corr, nil)
	emit := pipe.emitter(sourceSSH)

	// An ordinary telemetry event must never consume a response goroutine.
	emit(model.Event{Type: model.EventSSH})
	for i := 0; i < maxConcurrentResponses+1; i++ {
		emit(model.Event{Type: model.EventSSH, Data: map[string]any{"recommend": "block_ip"}})
	}
	deadline := time.After(2 * time.Second)
	for corr.callCount() < maxConcurrentResponses+2 {
		select {
		case <-deadline:
			t.Fatal("pipeline did not consume all response candidates")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	// Correlation runs on the consumer, while a permitted response reports its
	// start from a new goroutine. Wait for those already-admitted goroutines so
	// scheduler timing cannot make this assertion observe a transient low count.
	for len(resp.started) < maxConcurrentResponses {
		select {
		case <-deadline:
			t.Fatalf("started response actions = %d, want bounded %d", len(resp.started), maxConcurrentResponses)
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := len(resp.started); got != maxConcurrentResponses {
		t.Fatalf("started response actions = %d, want bounded %d", got, maxConcurrentResponses)
	}
	close(resp.release)
	cancel()
	drain()
	if got := logs.String(); strings.Count(got, "event responder saturated") != 1 {
		t.Fatalf("saturation log count != 1: %s", got)
	}
}

func TestRetentionMaintenanceLoopIsBoundedAndPanicContained(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	sweeper := &fakeRetentionSweeper{result: hostaction.RetentionSweepResult{
		Scanned: 2, Purged: 1, Failed: 1,
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		retentionMaintenanceLoop(ctx, sweeper, time.Millisecond, log)
	}()
	deadline := time.After(2 * time.Second)
	for sweeper.calls.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("retention maintenance did not run")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("retention maintenance did not stop")
	}
	got := logs.String()
	if !strings.Contains(got, "quarantine retention sweep failed; will retry") ||
		!strings.Contains(got, "quarantine retention sweep removed eligible objects") {
		t.Fatalf("retention maintenance logs = %s", got)
	}

	panicSweeper := &fakeRetentionSweeper{panicV: "secret-retention-panic"}
	if result := callRetentionSweep(panicSweeper); result != (hostaction.RetentionSweepResult{Failed: 1}) {
		t.Fatalf("panic result = %#v", result)
	}
	invalid := &fakeRetentionSweeper{result: hostaction.RetentionSweepResult{Scanned: 1, Purged: 2}}
	if result := callRetentionSweep(invalid); result != (hostaction.RetentionSweepResult{Failed: 1}) {
		t.Fatalf("invalid result = %#v", result)
	}
}
