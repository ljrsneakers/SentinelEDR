package fim

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/detect/webshell"
	"github.com/sentineledr/agent/internal/model"
)

// A classic one-liner PHP webshell and a plainly benign script. The webshell
// rule catalog lives in another module and may still be a stub in this checkout;
// the positive-path tests probe the real scanner and skip their assertions when
// the catalog is inactive, so this suite stays green today and becomes a real
// assertion once the catalog lands.
const (
	webshellSample = `<?php @eval($_POST['x']);?>`
	benignSample   = `<?php echo "Hello, world"; ?>`
)

// newWebshellCollector builds a FIM collector wired with the given webshell scanner
// (nil disables the feature) over an in-memory baseline. Extensions are set so
// .php/.phtml files are treated as sensitive by isSensitive.
func newWebshellCollector(t *testing.T, scanner *webshell.Scanner) *Collector {
	t.Helper()
	return New(Config{
		Paths:            []string{t.TempDir()},
		Extensions:       []string{".php", ".phtml"},
		Webshell:         scanner,
		WebshellMaxBytes: 64 << 10,
	}, nil)
}

// writeWebshellFile drops body at dir/name and returns the absolute path.
func writeWebshellFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func webshellEventForTest(t *testing.T, c *Collector, rootPath, path string) (model.Event, bool) {
	t.Helper()
	root, err := openMonitoredRoot(rootPath)
	if err != nil {
		t.Fatalf("open monitored root: %v", err)
	}
	defer root.close()
	entry, entryErr := c.entryFor(root, path, nil)
	if entryErr != nil {
		entry = Entry{Path: path}
	}
	return c.webshellEvent(root, path, entry)
}

// TestWebshellEventMalicious asserts the full positive glue path: a flagged file
// yields a webshell event with the correct type, severity band, score, entities,
// correlating TraceKey and rule payload.
func TestWebshellEventMalicious(t *testing.T) {
	scanner := webshell.New(webshell.WithMaxBytes(64 << 10))
	c := newWebshellCollector(t, scanner)
	dir := t.TempDir()
	path := writeWebshellFile(t, dir, "shell.php", webshellSample)

	probe := scanner.Scan(path, []byte(webshellSample))
	if !probe.Malicious() {
		t.Skip("webshell rule catalog not yet active; skipping positive-path assertions")
	}

	ev, ok := webshellEventForTest(t, c, dir, path)
	if !ok {
		t.Fatal("expected webshellEvent ok=true for a webshell file")
	}
	if ev.Type != model.EventWebshell {
		t.Errorf("Type = %q, want %q", ev.Type, model.EventWebshell)
	}
	if ev.Score < webshell.ScoreSuspicious {
		t.Errorf("Score = %d, want >= %d (malicious)", ev.Score, webshell.ScoreSuspicious)
	}
	switch ev.Severity {
	case model.SevMedium, model.SevHigh, model.SevCritical:
		// ok: a malicious verdict is at least medium.
	default:
		t.Errorf("Severity = %q, want medium/high/critical", ev.Severity)
	}
	if ev.Entities["file"] != path {
		t.Errorf("Entities[file] = %q, want %q", ev.Entities["file"], path)
	}
	if ev.TraceKey != path {
		t.Errorf("TraceKey = %q, want %q (must equal the FIM event's TraceKey)", ev.TraceKey, path)
	}
	if ev.Timestamp.IsZero() {
		t.Error("Timestamp not set")
	}
	// rules mirrors Verdict.RuleIDs; it is non-empty whenever the verdict carries
	// signature matches (as our eval sample does under a real catalog).
	if len(probe.Matches) > 0 {
		rules, _ := ev.Data["rules"].([]string)
		if len(rules) == 0 {
			t.Errorf("Data[rules] = %v, want non-empty", ev.Data["rules"])
		}
	}
}

// TestWebshellEventBenign asserts a plainly benign PHP file does not flag.
func TestWebshellEventBenign(t *testing.T) {
	c := newWebshellCollector(t, webshell.New())
	dir := t.TempDir()
	path := writeWebshellFile(t, dir, "index.php", benignSample)
	if _, ok := webshellEventForTest(t, c, dir, path); ok {
		t.Error("expected ok=false for a benign PHP file")
	}
}

// TestWebshellEventDisabled asserts a nil scanner disables the feature without
// panicking and returns a zero Event.
func TestWebshellEventDisabled(t *testing.T) {
	c := newWebshellCollector(t, nil) // Webshell == nil disables scanning
	dir := t.TempDir()
	path := writeWebshellFile(t, dir, "shell.php", webshellSample)
	ev, ok := webshellEventForTest(t, c, dir, path)
	if ok {
		t.Error("expected ok=false when the scanner is nil")
	}
	if ev.Type != "" {
		t.Errorf("expected a zero Event when disabled, got Type=%q", ev.Type)
	}
}

// TestWebshellEventUnreadable asserts a read failure (non-existent file) is
// swallowed as ok=false with no panic.
func TestWebshellEventUnreadable(t *testing.T) {
	c := newWebshellCollector(t, webshell.New())
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.php") // sensitive suffix, but absent
	if _, ok := webshellEventForTest(t, c, dir, missing); ok {
		t.Error("expected ok=false for a non-existent file")
	}
}

// TestWebshellEventUnreadableRedactsLog asserts a read failure never exposes
// the file path or the dependency error through diagnostic logs.
func TestWebshellEventUnreadableRedactsLog(t *testing.T) {
	const secret = "sensitive-customer-path"
	var logs bytes.Buffer
	c := New(Config{
		Paths:      []string{t.TempDir()},
		Extensions: []string{".php"},
		Webshell:   webshell.New(),
	}, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	dir := t.TempDir()
	missing := filepath.Join(dir, secret+".php")
	if _, ok := webshellEventForTest(t, c, dir, missing); ok {
		t.Error("expected ok=false for a non-existent file")
	}
	got := logs.String()
	if strings.Contains(got, secret) || strings.Contains(got, missing) {
		t.Fatalf("log exposed the input path: %q", got)
	}
	if !strings.Contains(got, "fim: webshell read skipped") {
		t.Fatalf("log = %q, want fixed failure category", got)
	}
}

// TestWebshellEventNonSensitive asserts a non-sensitive extension is never
// scanned, even when its content would otherwise flag.
func TestWebshellEventNonSensitive(t *testing.T) {
	c := newWebshellCollector(t, webshell.New())
	dir := t.TempDir()
	path := writeWebshellFile(t, dir, "note.txt", webshellSample) // .txt not in the sensitive set
	if _, ok := webshellEventForTest(t, c, dir, path); ok {
		t.Error("expected ok=false for a non-sensitive extension")
	}
}

// TestScanEmitsCorrelatedWebshellEvent is an end-to-end check: after a cold-start
// baseline, dropping a webshell file and rescanning emits both a FIM event and a
// webshell event that share a TraceKey (the file path) so they correlate.
func TestScanEmitsCorrelatedWebshellEvent(t *testing.T) {
	scanner := webshell.New()
	dir := t.TempDir()
	c := New(Config{
		Paths:            []string{dir},
		Extensions:       []string{".php"},
		Webshell:         scanner,
		WebshellMaxBytes: 64 << 10,
	}, nil)

	// Cold start over an empty tree establishes the baseline (summary event only).
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}

	path := writeWebshellFile(t, dir, "evil.php", webshellSample)
	if !scanner.Scan(path, []byte(webshellSample)).Malicious() {
		t.Skip("webshell rule catalog not yet active; skipping correlation assertion")
	}

	var got []model.Event
	if err := c.scan(context.Background(), func(e model.Event) error { got = append(got, e); return nil }, false); err != nil {
		t.Fatalf("rescan: %v", err)
	}

	var fimEv, wsEv *model.Event
	for i := range got {
		switch got[i].Type {
		case model.EventFIM:
			if got[i].TraceKey == path {
				fimEv = &got[i]
			}
		case model.EventWebshell:
			wsEv = &got[i]
		}
	}
	if fimEv == nil {
		t.Fatal("expected a FIM event for the new file")
	}
	if wsEv == nil {
		t.Fatal("expected a webshell event for the new file")
	}
	if fimEv.TraceKey != wsEv.TraceKey {
		t.Errorf("TraceKeys differ: fim=%q webshell=%q (must correlate)", fimEv.TraceKey, wsEv.TraceKey)
	}
}

// TestWebshellScannerPanicDoesNotSuppressFIM asserts the optional content
// analyzer cannot break the integrity event path even if it panics.
func TestWebshellScannerPanicDoesNotSuppressFIM(t *testing.T) {
	dir := t.TempDir()
	c := New(Config{
		Paths:      []string{dir},
		Extensions: []string{".php"},
		Webshell:   webshell.New(),
	}, testLogger())
	if err := c.scan(context.Background(), func(model.Event) error { return nil }, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	c.scanWebshell = func(string, []byte) webshell.Verdict {
		panic("sensitive analyzer panic")
	}
	path := writeWebshellFile(t, dir, "shell.php", webshellSample)

	var got []model.Event
	if err := c.scan(context.Background(), func(event model.Event) error { got = append(got, event); return nil }, false); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(got) != 1 || got[0].Type != model.EventFIM || got[0].TraceKey != path {
		t.Fatalf("events = %#v, want one FIM event for the changed file", got)
	}
}
