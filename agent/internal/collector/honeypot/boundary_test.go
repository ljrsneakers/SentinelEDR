package honeypot

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

type hpFailStore struct {
	entries    map[string]Decoy
	loadErr    error
	loadPanic  any
	saveErr    error
	savePanic  any
	closeErr   error
	closePanic any
}

func (s *hpFailStore) Load() (map[string]Decoy, error) {
	if s.loadPanic != nil {
		panic(s.loadPanic)
	}
	return s.entries, s.loadErr
}
func (s *hpFailStore) SaveAll(map[string]Decoy) error {
	if s.savePanic != nil {
		panic(s.savePanic)
	}
	return s.saveErr
}
func (s *hpFailStore) Close() error {
	if s.closePanic != nil {
		panic(s.closePanic)
	}
	return s.closeErr
}

func TestPersistentLoadFailureDoesNotRebaselineOrLeak(t *testing.T) {
	const secret = "sensitive baseline failure"
	for _, store := range []*hpFailStore{{loadErr: errors.New(secret)}, {loadPanic: secret}} {
		dir := t.TempDir()
		writeFile := filepath.Join(dir, ".env")
		if err := os.WriteFile(writeFile, []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		c := New(Config{Dirs: []string{dir}, BaselinePath: filepath.Join(t.TempDir(), "baseline.json")}, slog.New(slog.NewTextHandler(&logs, nil)))
		c.openStore = func(string) (hpBaselineStore, error) { return store, nil }
		var events []model.Event
		err := c.Run(context.Background(), func(e model.Event) error { events = append(events, e); return nil })
		if !errors.Is(err, errHPBaselineUnavailable) {
			t.Fatalf("Run error = %v", err)
		}
		if len(events) != 0 || len(c.baseline) != 0 {
			t.Fatalf("failure established facts: events=%d baseline=%d", len(events), len(c.baseline))
		}
		if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), writeFile) {
			t.Fatalf("logs leaked sensitive data: %q", logs.String())
		}
	}
}

func TestPersistentLoadFailureDoesNotDeploy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "honeypot")
	c := New(Config{
		Dirs: []string{dir}, Deploy: true,
		BaselinePath: filepath.Join(t.TempDir(), "baseline.json"),
	}, nil)
	c.openStore = func(string) (hpBaselineStore, error) {
		return &hpFailStore{loadErr: errors.New("damaged")}, nil
	}
	if err := c.Run(context.Background(), func(model.Event) error { return nil }); !errors.Is(err, errHPBaselineUnavailable) {
		t.Fatalf("Run error = %v", err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("Deploy mutated before baseline validation: %v", err)
	}
}

func TestStoreBoundaryWrappersContainPanics(t *testing.T) {
	const secret = "sensitive dependency panic"
	if store, failed := hpCallOpenStore(func(string) (hpBaselineStore, error) { panic(secret) }, secret); !failed || store != nil {
		t.Fatalf("open panic = (%v, %v), want nil/failed", store, failed)
	}
	if !hpCallSaveAll(&hpFailStore{savePanic: secret}, map[string]Decoy{}) {
		t.Fatal("SaveAll panic was not contained")
	}
	if !hpCallClose(&hpFailStore{closePanic: secret}) {
		t.Fatal("Close panic was not contained")
	}
	var logs bytes.Buffer
	logger := slog.New(&panicLogHandler{next: slog.NewTextHandler(&logs, nil)})
	hpLog(logger, slog.LevelWarn, "honeypot: fixed category")
}

type panicLogHandler struct{ next slog.Handler }

func (h *panicLogHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (h *panicLogHandler) Handle(context.Context, slog.Record) error { panic("logger panic") }
func (h *panicLogHandler) WithAttrs([]slog.Attr) slog.Handler        { return h }
func (h *panicLogHandler) WithGroup(string) slog.Handler             { return h }

func TestEmitFailureDoesNotCommitAndRetries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("initial"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Dirs: []string{dir}}, nil)
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed and longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.scan(context.Background(), func(model.Event) error { panic("sink failure") }, false); !errors.Is(err, errHPEventDeliveryFailed) {
		t.Fatalf("scan error = %v", err)
	}
	if c.baseline[path].Size == int64(len("changed and longer")) {
		t.Fatal("failed event was committed")
	}
	var got []model.Event
	if err := c.scan(context.Background(), func(e model.Event) error { got = append(got, e); return nil }, false); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Data["access_kind"] != accessWrite {
		t.Fatalf("retry events = %#v", got)
	}
}

func TestSaveFailureDoesNotCommitAndRetries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("initial"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Dirs: []string{dir}}, nil)
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	c.store = &hpFailStore{saveErr: errors.New("sensitive save failure")}
	if err := os.WriteFile(path, []byte("changed and longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, false); !errors.Is(err, errHPBaselineUnavailable) {
		t.Fatalf("scan error = %v", err)
	}
	if c.baseline[path].Size == int64(len("changed and longer")) {
		t.Fatal("failed persistence was committed")
	}
	c.store = newHPMemStore()
	var got []model.Event
	if err := c.scan(context.Background(), func(e model.Event) error { got = append(got, e); return nil }, false); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Data["access_kind"] != accessWrite {
		t.Fatalf("retry events = %#v", got)
	}
}

func TestTraversalBudgetPreservesBaseline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("initial"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Dirs: []string{dir}}, nil)
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatal(err)
	}
	c.maxEntries = 1
	if err := os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A budget-truncated WARM scan must NOT diff a partial snapshot into fabricated
	// deletion tripwires (the baseline stays intact), but it must also not go
	// silently dark: it surfaces exactly one Medium operational capacity/flood event
	// so a decoy-directory flood that blinds the tripwire reaches the console.
	var events []model.Event
	if err := c.scan(context.Background(), func(e model.Event) error { events = append(events, e); return nil }, false); !errors.Is(err, errHPScanIncomplete) {
		t.Fatalf("scan error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("budget scan events = %#v, want one hp_capacity_exceeded", events)
	}
	if ev := events[0]; ev.Severity != model.SevMedium || ev.Data["rule"] != "hp_capacity_exceeded" || ev.Data["category"] != "operational" {
		t.Fatalf("unexpected capacity event: %#v", ev)
	}
	if len(c.baseline) != 1 || c.baseline[path].Path != path {
		t.Fatalf("baseline changed: %#v", c.baseline)
	}
}

// TestColdBudgetStaysSilent locks in the !cold guard: a COLD start that hits the
// traversal budget must stay silent and let errHPScanIncomplete propagate up to the
// Supervisor (whose repeated startup errors already surface the condition). Emitting
// an operational event on cold start could storm on fast pre-baseline retries, so
// the capacity event is warm-scan-only. Removing the guard fails this test.
func TestColdBudgetStaysSilent(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("initial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{Dirs: []string{dir}}, nil)
	c.maxEntries = 1
	if err := c.scan(context.Background(), func(model.Event) error { t.Fatal("cold budget scan emitted event"); return nil }, true); !errors.Is(err, errHPScanIncomplete) {
		t.Fatalf("scan error = %v", err)
	}
	if len(c.baseline) != 0 {
		t.Fatalf("cold budget scan established baseline: %#v", c.baseline)
	}
}

func TestColdScanRejectsMissingOrSymlinkRoot(t *testing.T) {
	for _, makeRoot := range []func(*testing.T) string{
		func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
		func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), "honeypot")
			if err := os.Symlink(t.TempDir(), link); err != nil {
				t.Fatal(err)
			}
			return link
		},
	} {
		dir := makeRoot(t)
		c := New(Config{Dirs: []string{dir}}, nil)
		if err := c.scan(context.Background(), func(model.Event) error { t.Fatal("invalid root emitted event"); return nil }, true); !errors.Is(err, errHPScanIncomplete) {
			t.Fatalf("scan error = %v", err)
		}
		if len(c.baseline) != 0 {
			t.Fatalf("invalid root established baseline: %#v", c.baseline)
		}
	}
}

func TestValidBaselineRejectsOutOfScopeAndBadValues(t *testing.T) {
	dir := t.TempDir()
	c := New(Config{Dirs: []string{dir}}, nil)
	inside := filepath.Join(dir, ".env")
	for name, entries := range map[string]map[string]Decoy{
		"outside":  {filepath.Join(t.TempDir(), ".env"): {Path: filepath.Join(t.TempDir(), ".env"), Kind: KindCredentials}},
		"mismatch": {inside: {Path: filepath.Join(dir, "other"), Kind: KindCredentials}},
		"negative": {inside: {Path: inside, Kind: KindCredentials, Size: -1}},
		"bad kind": {inside: {Path: inside, Kind: "unknown"}},
	} {
		t.Run(name, func(t *testing.T) {
			if c.validBaseline(entries) {
				t.Fatal("invalid baseline accepted")
			}
		})
	}
}
