//go:build linux

package fim

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/detect/webshell"
	"github.com/sentineledr/agent/internal/model"
)

// TestScanHostileNamesEmitBoundedEvidence drives a real warm scan over names an
// attacker with write access to a web root can create: a control byte in the
// name, an incompressible path longer than the Center trace-key index accepts,
// and a path whose invalid bytes would triple in the agent's JSON encoding.
func TestScanHostileNamesEmitBoundedEvidence(t *testing.T) {
	root := t.TempDir()
	c := New(Config{Paths: []string{root}, Extensions: []string{".php"}, Webshell: webshell.New()}, nil)
	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }
	ctx := context.Background()
	if err := c.scan(ctx, emit, true); err != nil {
		t.Fatal(err)
	}

	long := filepath.Join(root, "long")
	for i := 0; i < 14; i++ {
		long = filepath.Join(long, strings.Repeat(string(rune('a'+i)), 3)+strings.Repeat("Qx7fK2pLm9Zr4tV8", 12))
	}
	invalid := filepath.Join(root, "invalid")
	for i := 0; i < 11; i++ {
		invalid = filepath.Join(invalid, strings.Repeat("\xff", 250))
	}
	raws := []string{
		filepath.Join(root, "ctrl", "sh\nell.php"),
		filepath.Join(long, "z.php"),
		filepath.Join(invalid, "z.php"),
	}
	for _, raw := range raws {
		if err := os.MkdirAll(filepath.Dir(raw), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(raw, []byte(`<?php @eval($_POST['cmd']);?>`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	events = nil
	if err := c.scan(ctx, emit, false); err != nil {
		t.Fatal(err)
	}

	for _, raw := range raws {
		want := fimDisplayPath(raw)
		var fim, shell *model.Event
		for i := range events {
			if events[i].TraceKey != want {
				continue
			}
			switch events[i].Type {
			case model.EventFIM:
				fim = &events[i]
			case model.EventWebshell:
				shell = &events[i]
			}
		}
		if fim == nil || shell == nil {
			t.Fatalf("missing fim/webshell pair for %q in %d events", want, len(events))
		}
		for _, e := range []*model.Event{fim, shell} {
			requireEvidencePath(t, string(e.Type), wireText(t, e.Entities["file"]))
			if e.Entities["file"] != want || len(e.TraceKey) > fimMaxDisplayPathBytes {
				t.Fatalf("%s event file %q trace %q, want %q", e.Type, e.Entities["file"], e.TraceKey, want)
			}
		}
		if fim.Title != "New sensitive file created" {
			t.Fatalf("raw-path sensitivity lost: %q", fim.Title)
		}
		// The working-set baseline keeps the raw path as its identity.
		if _, ok := c.baseline[raw]; !ok {
			t.Fatalf("baseline lost raw path %q", raw)
		}
	}
}
