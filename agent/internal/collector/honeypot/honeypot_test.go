package honeypot

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// TestCollector_ColdStartThenTripwires drives the owner orchestration end to end
// through the un-exported scan method: cold start establishes and persists a
// baseline (one Info summary, no per-decoy noise), a subsequent tamper surfaces a
// single write tripwire, and a dropped file surfaces a single intruder tripwire.
// This is the glue the isolated checkWatch/store/deploy unit tests do not cover:
// discoverDecoys -> checkWatch -> emitFindings -> event.
func TestCollector_ColdStartThenTripwires(t *testing.T) {
	dir := t.TempDir()
	decoy := filepath.Join(dir, ".env")
	if err := os.WriteFile(decoy, []byte("DB_PASSWORD=placeholder\n"), 0o600); err != nil {
		t.Fatalf("seed decoy: %v", err)
	}
	basePath := filepath.Join(t.TempDir(), "state", "baseline.json")

	c := New(Config{Dirs: []string{dir}, BaselinePath: basePath}, nil)
	store, err := openHoneypotStore(basePath)
	if err != nil {
		t.Fatalf("open baseline store: %v", err)
	}
	c.store = store

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	// --- Phase 1: cold start -> single Info baseline event, baseline persisted.
	if err := c.scan(context.Background(), emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("cold start: want 1 event, got %d (%+v)", len(events), events)
	}
	if events[0].Type != model.EventHoneypot || events[0].Severity != model.SevInfo {
		t.Fatalf("cold start: want honeypot/info summary, got %s/%s", events[0].Type, events[0].Severity)
	}
	if _, err := os.Stat(basePath); err != nil {
		t.Fatalf("baseline not persisted: %v", err)
	}

	// --- Phase 2: tamper (grow the decoy) -> exactly one write tripwire.
	events = nil
	if err := os.WriteFile(decoy, []byte("DB_PASSWORD=placeholder-with-extra-bytes\n"), 0o600); err != nil {
		t.Fatalf("tamper decoy: %v", err)
	}
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (tamper): %v", err)
	}
	writes := countAccess(t, events, accessWrite, attackWrite)
	if writes != 1 {
		t.Fatalf("tamper: want 1 write tripwire, got %d (%+v)", writes, events)
	}

	// --- Phase 3: drop an unexpected file -> exactly one intruder tripwire.
	events = nil
	intruder := filepath.Join(dir, "shell.php")
	if err := os.WriteFile(intruder, []byte("x\n"), 0o600); err != nil {
		t.Fatalf("drop intruder: %v", err)
	}
	if err := c.scan(context.Background(), emit, false); err != nil {
		t.Fatalf("warm scan (intruder): %v", err)
	}
	news := countAccess(t, events, accessNew, attackNew)
	if news != 1 {
		t.Fatalf("intruder: want 1 new tripwire, got %d (%+v)", news, events)
	}
}

// countAccess asserts every event is a honeypot event and returns how many carry
// the given access_kind, checking each such event's attack_type matches want.
func countAccess(t *testing.T, events []model.Event, accessKind, wantAttack string) int {
	t.Helper()
	n := 0
	for _, e := range events {
		if e.Type != model.EventHoneypot {
			t.Fatalf("unexpected event type %q, want honeypot", e.Type)
		}
		if e.Data["access_kind"] == accessKind {
			n++
			if got := e.Data["attack_type"]; got != wantAttack {
				t.Fatalf("access %q: attack_type = %v, want %s", accessKind, got, wantAttack)
			}
		}
	}
	return n
}
