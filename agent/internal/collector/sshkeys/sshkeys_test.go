package sshkeys

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

func TestNew_Defaults(t *testing.T) {
	c := New(Config{}, nil)
	if c.Name() != "sshkeys" {
		t.Errorf("Name() = %q, want sshkeys", c.Name())
	}
	if c.cfg.ScanInterval != defaultScanInterval {
		t.Errorf("ScanInterval = %v, want %v", c.cfg.ScanInterval, defaultScanInterval)
	}
	if c.cfg.Root != defaultRoot {
		t.Errorf("Root = %q, want %q", c.cfg.Root, defaultRoot)
	}
	if c.log == nil {
		t.Error("log must fall back to slog.Default(), got nil")
	}
}

func TestNew_HonoursOverrides(t *testing.T) {
	c := New(Config{ScanInterval: 42 * time.Second, Root: "/fake"}, nil)
	if c.cfg.ScanInterval != 42*time.Second {
		t.Errorf("ScanInterval = %v, want 42s", c.cfg.ScanInterval)
	}
	if c.cfg.Root != "/fake" {
		t.Errorf("Root = %q, want /fake", c.cfg.Root)
	}
}

func TestScan_GracefulEmpty(t *testing.T) {
	root := t.TempDir() // nothing under it
	c := New(Config{Root: root}, nil)
	var n int
	c.scan(func(model.Event) error { n++; return nil })
	if n != 0 {
		t.Fatalf("empty root should emit nothing, got %d events", n)
	}
}

func TestEmitFindings_DedupAcrossScans(t *testing.T) {
	c := New(Config{Root: "/does-not-matter"}, nil)
	f := Finding{ID: "ssh_authkeys_system_account", Category: "sshkey", Target: "/x/authorized_keys", Severity: model.SevHigh}

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	c.emitFindings([]Finding{f}, emit)
	c.emitFindings([]Finding{f}, emit) // same standing mechanism
	if len(events) != 1 {
		t.Fatalf("standing mechanism should alert once, got %d", len(events))
	}
}

func TestEmitFindings_PruneReAlert(t *testing.T) {
	c := New(Config{Root: "/does-not-matter"}, nil)
	f := Finding{ID: "pam_exec_module", Category: "pam", Target: "/etc/pam.d/sshd#pam_exec", Severity: model.SevHigh}

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	c.emitFindings([]Finding{f}, emit) // 1: first alert
	c.emitFindings(nil, emit)          // mechanism gone -> key pruned
	c.emitFindings([]Finding{f}, emit) // 2: re-planted -> re-alert
	if len(events) != 2 {
		t.Fatalf("re-planted mechanism should re-alert, got %d events", len(events))
	}
}

func TestEmitFindings_PanicDoesNotCommitButStillPrunes(t *testing.T) {
	var logs bytes.Buffer
	c := New(Config{Root: "/does-not-matter"}, slog.New(slog.NewTextHandler(&logs, nil)))
	old := Finding{ID: "old", Category: "pam", Target: "/old", Severity: model.SevHigh}
	fresh := Finding{ID: "fresh", Category: "pam", Target: "/fresh", Severity: model.SevHigh}
	c.seen[dedupKey(old)] = true

	if c.emitFindings([]Finding{fresh}, func(model.Event) error { panic("SSHKEYS_DELIVERY_SECRET") }) {
		t.Fatal("panic delivery reported complete")
	}
	if c.seen[dedupKey(fresh)] {
		t.Fatal("failed finding was committed")
	}
	if c.seen[dedupKey(old)] {
		t.Fatal("complete observation pass kept an absent finding after a failed delivery")
	}
	if strings.Contains(logs.String(), "SSHKEYS_DELIVERY_SECRET") {
		t.Fatalf("panic value leaked through logs: %q", logs.String())
	}

	var events []model.Event
	if !c.emitFindings([]Finding{fresh}, func(e model.Event) error { events = append(events, e); return nil }) {
		t.Fatal("healthy retry reported incomplete")
	}
	if len(events) != 1 || !c.seen[dedupKey(fresh)] || c.seen[dedupKey(old)] {
		t.Fatalf("healthy retry did not commit: events=%d seen=%v", len(events), c.seen)
	}
}

func TestEmitFindings_NilEmitterDoesNotCommit(t *testing.T) {
	c := New(Config{Root: "/does-not-matter"}, nil)
	f := Finding{ID: "fresh", Category: "pam", Target: "/fresh", Severity: model.SevHigh}
	if c.emitFindings([]Finding{f}, nil) {
		t.Fatal("nil emitter reported complete")
	}
	if len(c.seen) != 0 {
		t.Fatalf("nil emitter committed state: %v", c.seen)
	}
}

func TestEvent_Shaping(t *testing.T) {
	c := New(Config{}, nil)
	f := Finding{
		ID:       "ssh_authkeys_system_account",
		Category: "sshkey",
		Title:    "authorized_keys on no-login system account",
		Severity: model.SevHigh,
		Target:   "/var/backups/.ssh/authorized_keys",
		Detail:   "svc carries a key",
		Evidence: "ssh-ed25519 SHA256:abc (svc@host)",
		Entities: map[string]string{"file": "/var/backups/.ssh/authorized_keys", "user": "backup"},
		Data:     map[string]any{"technique": "T1098.004"},
	}
	e := c.event(f)

	if e.Type != model.EventIntegrity {
		t.Errorf("Type = %q, want integrity", e.Type)
	}
	if e.Severity != model.SevHigh {
		t.Errorf("Severity = %q, want high", e.Severity)
	}
	if e.Score != scoreHigh {
		t.Errorf("Score = %d, want %d (severity-band default)", e.Score, scoreHigh)
	}
	if e.Data["attack_type"] != "ssh_authorized_keys" && e.Data["attack_type"] != defaultAttackType {
		// AttackType was left empty on the finding -> must fall back to default.
		if e.Data["attack_type"] != defaultAttackType {
			t.Errorf("attack_type = %v, want fallback %q", e.Data["attack_type"], defaultAttackType)
		}
	}
	if e.Data["technique"] != "T1098.004" {
		t.Errorf("technique = %v, want T1098.004 (merged from finding Data)", e.Data["technique"])
	}
	if e.Entities["user"] != "backup" {
		t.Errorf("entities user = %q, want backup", e.Entities["user"])
	}
	if e.TraceKey != "sshkeys:"+f.Target {
		t.Errorf("TraceKey = %q, want sshkeys:%s", e.TraceKey, f.Target)
	}
}

func TestEvent_AttackTypePreserved(t *testing.T) {
	c := New(Config{}, nil)
	e := c.event(Finding{ID: "x", Category: "pam", Target: "t", Severity: model.SevMedium, AttackType: "pam_module_backdoor"})
	if e.Data["attack_type"] != "pam_module_backdoor" {
		t.Errorf("attack_type = %v, want pam_module_backdoor", e.Data["attack_type"])
	}
}

func TestRun_CancelReturnsCtxErr(t *testing.T) {
	root := t.TempDir()
	c := New(Config{Root: root, ScanInterval: time.Hour}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: Run scans once then returns promptly

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, func(model.Event) error { return nil }) }()

	select {
	case err := <-done:
		if err == nil {
			t.Error("Run should return ctx error on cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
}
