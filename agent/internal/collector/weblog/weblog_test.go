package weblog

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// TestCollectorEmitsOnlyOnAttacks writes a mix of normal and malicious lines to
// a live-tailed access.log and asserts that only the attacks produce events.
func TestCollectorEmitsOnlyOnAttacks(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatalf("seed log: %v", err)
	}

	c := New(Config{
		AccessLogs: []string{logPath},
		SiteByLog:  map[string]string{logPath: "site-1"},
	}, slog.Default())

	var (
		mu     sync.Mutex
		events []model.Event
	)
	emit := func(e model.Event) error {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, emit) }()

	// Give the tailer time to open the file and seek to its (empty) end so the
	// appended lines below are all treated as new.
	time.Sleep(700 * time.Millisecond)

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	lines := []string{
		`192.0.2.10 - - [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 5120 "https://example.com/" "Mozilla/5.0"`,
		`198.51.100.23 - - [10/Oct/2000:13:55:37 -0700] "GET /list?id=1 union select 1,2 HTTP/1.1" 200 88 "-" "Mozilla/5.0"`,
		`192.0.2.11 - - [10/Oct/2000:13:55:38 -0700] "GET /about HTTP/1.1" 200 300 "-" "Mozilla/5.0"`,
		`203.0.113.9 - - [10/Oct/2000:13:55:39 -0700] "GET /cgi-bin/x?cmd=;id HTTP/1.1" 200 12 "-" "Mozilla/5.0"`,
	}
	for _, ln := range lines {
		if _, err := f.WriteString(ln + "\n"); err != nil {
			t.Fatalf("append line: %v", err)
		}
	}
	_ = f.Close()

	// Wait until both attack events land, or bail out after a deadline.
	deadline := time.Now().Add(4 * time.Second)
	for {
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("expected exactly 2 attack events, got %d: %+v", len(events), events)
	}
	seenIPs := map[string]bool{}
	for _, e := range events {
		if e.Type != model.EventWebLog {
			t.Errorf("event type = %q, want %q", e.Type, model.EventWebLog)
		}
		if e.SiteID != "site-1" {
			t.Errorf("SiteID = %q, want site-1", e.SiteID)
		}
		if e.TraceKey == "" {
			t.Errorf("event missing TraceKey (source IP)")
		}
		if _, ok := e.Data["attack_type"]; !ok {
			t.Errorf("event missing attack_type in Data")
		}
		seenIPs[e.TraceKey] = true
	}
	if !seenIPs["198.51.100.23"] || !seenIPs["203.0.113.9"] {
		t.Errorf("expected events from both attacker IPs, saw %v", seenIPs)
	}
}

// TestSensitivePathProbeEmittedAsScan locks the actual behaviour around
// sensitive-path probes and, by extension, guards against re-introducing a
// shadowed auth-failure branch. A request to a sensitive path is emitted as a
// scan (attack_type=scan, matched leading with scan) regardless of HTTP status —
// so the 200, 401, and 403 cases are indistinguishable here, which is exactly why
// a separate "401/403 -> auth_probe" trigger could never fire: Classify already
// claimed the request before status was ever consulted.
func TestSensitivePathProbeEmittedAsScan(t *testing.T) {
	c := New(Config{}, slog.Default())
	for _, status := range []int{200, 401, 403} {
		var got []model.Event
		line := fmt.Sprintf(
			`45.9.148.99 - - [10/Oct/2000:13:55:36 -0700] "GET /wp-admin/ HTTP/1.1" %d 12 "-" "Mozilla/5.0"`,
			status)
		c.handleLine(line, "site-x", func(e model.Event) error { got = append(got, e); return nil })
		if len(got) != 1 {
			t.Fatalf("status %d: want 1 event, got %d", status, len(got))
		}
		if got[0].Data["attack_type"] != atkScan {
			t.Fatalf("status %d: attack_type = %v, want %q", status, got[0].Data["attack_type"], atkScan)
		}
		m, _ := got[0].Data["matched"].([]string)
		if len(m) == 0 || m[0] != atkScan {
			t.Fatalf("status %d: matched = %v, want leading %q (never auth_probe)", status, got[0].Data["matched"], atkScan)
		}
	}
}

// TestNonSensitiveAuthFailureNotEmitted documents the boundary: weblog is not a
// login-brute detector. A 401 on a benign, non-sensitive endpoint is ordinary
// auth traffic and must produce no event (that detection belongs to the SSH/auth
// collector and center rate rules, not the web-access-log collector).
func TestNonSensitiveAuthFailureNotEmitted(t *testing.T) {
	c := New(Config{}, slog.Default())
	var got []model.Event
	line := `45.9.148.99 - - [10/Oct/2000:13:55:36 -0700] "POST /account/login HTTP/1.1" 401 12 "-" "Mozilla/5.0"`
	c.handleLine(line, "site-x", func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 0 {
		t.Fatalf("401 on a non-sensitive path must not emit, got %d: %+v", len(got), got)
	}
}

// TestOversizedRequestFieldsTruncated locks the findings-list poison fix. An
// attacker can pad the request URL and User-Agent — both echoed verbatim into a
// finding's entities and message — up to the 256 KiB tailer line limit. Left
// un-truncated those fields exceed the center's per-field finding read caps
// (entity value 8 KiB, description 64 KiB), turning a single request into a
// finding the center cannot render and fail-closing the tenant's whole findings
// list. handleLine must trim url/user_agent to maxFieldLen while preserving the
// attack signature and still emitting the detection.
func TestOversizedRequestFieldsTruncated(t *testing.T) {
	c := New(Config{}, slog.Default())

	// A valid combined-format line whose request-target carries a SQLi signature
	// followed by ~20 KiB of padding, and whose User-Agent is padded to ~20 KiB.
	pad := strings.Repeat("A", 20000)
	ua := "Mozilla/5.0 " + strings.Repeat("B", 20000)
	line := fmt.Sprintf(
		`45.9.148.99 - - [10/Oct/2000:13:55:36 -0700] "GET /list?id=1 union select 1,2 %s HTTP/1.1" 200 88 "-" "%s"`,
		pad, ua)

	var got []model.Event
	c.handleLine(line, "site-x", func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 1 {
		t.Fatalf("want exactly 1 attack event, got %d", len(got))
	}
	e := got[0]

	url := e.Entities["url"]
	gotUA := e.Entities["user_agent"]

	// Rune cap (maxFieldLen) with at most one trailing ellipsis rune.
	if n := len([]rune(url)); n > maxFieldLen+1 {
		t.Errorf("url entity = %d runes, want <= %d", n, maxFieldLen+1)
	}
	if n := len([]rune(gotUA)); n > maxFieldLen+1 {
		t.Errorf("user_agent entity = %d runes, want <= %d", n, maxFieldLen+1)
	}

	// Byte length must clear the center's entity-value read cap (8192) and the
	// message must clear the description cap (65536). These caps live in the
	// center storage layer (MaxFindingEntityValueBytes / MaxFindingDescriptionBytes)
	// and are mirrored here by construction so an oversized field can never poison
	// the findings list.
	const centerEntityValueCap = 8 << 10
	const centerDescriptionCap = 64 << 10
	if len(url) > centerEntityValueCap {
		t.Errorf("url entity = %d bytes, exceeds center cap %d", len(url), centerEntityValueCap)
	}
	if len(gotUA) > centerEntityValueCap {
		t.Errorf("user_agent entity = %d bytes, exceeds center cap %d", len(gotUA), centerEntityValueCap)
	}
	if len(e.Message) > centerDescriptionCap {
		t.Errorf("message = %d bytes, exceeds center cap %d", len(e.Message), centerDescriptionCap)
	}

	// The detection and its signature must survive truncation.
	if at, _ := e.Data["attack_type"].(string); at == "" {
		t.Errorf("attack_type missing after truncation: %+v", e.Data)
	}
	if !strings.Contains(url, "union select") {
		t.Errorf("truncated url dropped the attack signature: %q", url)
	}
}

func TestRunNoLogsWaitsForCancel(t *testing.T) {
	c := New(Config{}, slog.Default())
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, func(model.Event) error { return nil }) }()

	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("Run() = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestName(t *testing.T) {
	if got := New(Config{}, nil).Name(); got != "weblog" {
		t.Fatalf("Name() = %q, want weblog", got)
	}
}
