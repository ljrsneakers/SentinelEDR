package siteguard

// siteguard_test.go covers the owner orchestration end to end through the
// un-exported scan method: discoverSites -> auditIsolation -> emitFindings ->
// event, plus the cross-scan de-dup / alive-prune / regression-re-alert cycle
// that the isolated vhostparse/discover/audit unit tests do not exercise.
//
// All test functions are prefixed TestCollector_ and every helper is prefixed
// "own" so this file never collides at package scope with the sibling test
// files (vhp*/dis*/aud*) or the owner file's sg* helpers.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// ownWriteNginx writes a minimal but realistic single-server nginx vhost naming
// domain and root into dir/name.
func ownWriteNginx(t *testing.T, dir, name, domain, root string) {
	t.Helper()
	content := "server {\n" +
		"    listen 80;\n" +
		"    server_name " + domain + ";\n" +
		"    root " + filepath.ToSlash(root) + ";\n" +
		"    index index.php index.html;\n" +
		"}\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write vhost %s: %v", name, err)
	}
}

// ownCountRule counts emitted events whose Data["rule"] equals rule.
func ownCountRule(events []model.Event, rule string) int {
	n := 0
	for _, e := range events {
		if r, _ := e.Data["rule"].(string); r == rule {
			n++
		}
	}
	return n
}

// ownFindRule returns the first event whose Data["rule"] equals rule, or nil.
func ownFindRule(events []model.Event, rule string) *model.Event {
	for i := range events {
		if r, _ := events[i].Data["rule"].(string); r == rule {
			return &events[i]
		}
	}
	return nil
}

func TestCollector_NewCapsDirectMaxSites(t *testing.T) {
	c := New(Config{MaxSites: maxSupportedSites + 1}, nil)
	if c.cfg.MaxSites != maxSupportedSites {
		t.Fatalf("MaxSites=%d, want capped %d", c.cfg.MaxSites, maxSupportedSites)
	}
}

// TestCollector_SharedDocRootDedupAndRegression drives the collector through a
// shared-doc-root weakness that is deliberately built from NON-EXISTENT doc
// roots: os.Stat then fails for every doc root, so the ownership / permission /
// symlink checks (which need a real directory, and would otherwise fire noisy
// root-owned findings inside the root-run Docker gate) all no-op, leaving a
// clean, deterministic pair of path-only signals — the Info inventory summary
// and one shared_docroot finding. That determinism lets the test assert the
// full de-dup / alive-prune / regression cycle by exact counts.
func TestCollector_SharedDocRootDedupAndRegression(t *testing.T) {
	nginxDir := t.TempDir()
	apacheDir := t.TempDir()
	emptyRoots := t.TempDir() // no subdirs => no fallback-root sites

	// A doc root path that is never created on disk: two distinct domains point
	// at it, so it is a cross-tenant shared root, but os.Stat(shared) fails.
	shared := filepath.Join(t.TempDir(), "shared")
	ownWriteNginx(t, nginxDir, "one.conf", "one.com", shared)
	ownWriteNginx(t, nginxDir, "two.conf", "two.com", shared)

	c := New(Config{
		NginxVhostDirs:  []string{nginxDir},
		ApacheVhostDirs: []string{apacheDir},
		Roots:           []string{emptyRoots},
		MaxSites:        128,
	}, nil)

	var events []model.Event
	emit := func(e model.Event) error { events = append(events, e); return nil }

	// --- Phase 1: cold start -> one Info inventory + one shared_docroot event.
	c.scan(emit)
	if got := ownCountRule(events, "site_inventory"); got != 1 {
		t.Fatalf("cold start: want 1 site_inventory event, got %d (%+v)", got, events)
	}
	if got := ownCountRule(events, "shared_docroot"); got != 1 {
		t.Fatalf("cold start: want 1 shared_docroot event, got %d (%+v)", got, events)
	}
	if inv := ownFindRule(events, "site_inventory"); inv == nil || inv.Severity != model.SevInfo {
		t.Fatalf("inventory event should be Info severity, got %+v", inv)
	}
	if sd := ownFindRule(events, "shared_docroot"); sd == nil {
		t.Fatalf("missing shared_docroot event")
	} else {
		if sd.Type != model.EventVuln {
			t.Errorf("shared_docroot type = %s, want %s", sd.Type, model.EventVuln)
		}
		if sd.Severity != model.SevHigh {
			t.Errorf("shared_docroot severity = %s, want High", sd.Severity)
		}
		if at, _ := sd.Data["attack_type"].(string); at != attackSharedRoot {
			t.Errorf("shared_docroot attack_type = %q, want %q", at, attackSharedRoot)
		}
	}

	// --- Phase 2: re-scan, unchanged -> nothing new (de-dup holds).
	events = nil
	c.scan(emit)
	if len(events) != 0 {
		t.Fatalf("unchanged re-scan: want 0 new events, got %d (%+v)", len(events), events)
	}

	// --- Phase 3: remove two.com -> the root now has a single tenant, the
	// weakness clears, and its de-dup key is alive-pruned. The inventory key is
	// stable across scans, so it also stays silent. Net: 0 new events.
	events = nil
	if err := os.Remove(filepath.Join(nginxDir, "two.conf")); err != nil {
		t.Fatalf("remove two.conf: %v", err)
	}
	c.scan(emit)
	if got := ownCountRule(events, "shared_docroot"); got != 0 {
		t.Fatalf("cleared weakness: want 0 shared_docroot, got %d (%+v)", got, events)
	}
	if len(events) != 0 {
		t.Fatalf("cleared weakness: want 0 new events total, got %d (%+v)", len(events), events)
	}

	// --- Phase 4: restore two.com -> the weakness regresses. Because its key was
	// pruned in phase 3, the shared_docroot event is emitted again (regression
	// re-alert), proving the prune half of the cycle actually forgot it.
	events = nil
	ownWriteNginx(t, nginxDir, "two.conf", "two.com", shared)
	c.scan(emit)
	if got := ownCountRule(events, "shared_docroot"); got != 1 {
		t.Fatalf("regression: want 1 shared_docroot re-alert, got %d (%+v)", got, events)
	}
}

// TestCollector_CrossSiteSymlinkThroughScan proves the disk-backed path works
// end to end: two real doc roots discovered via the fallback-root scan, with a
// symlink from one tenant into the other, surface exactly one cross_site_symlink
// event through the full discover -> audit -> emit pipeline. Ownership / world-
// writable findings may also fire under the root-run gate, so the assertion is
// scoped to the cross_site_symlink rule only.
func TestCollector_CrossSiteSymlinkThroughScan(t *testing.T) {
	roots := t.TempDir()
	aRoot := filepath.Join(roots, "a.com")
	bRoot := filepath.Join(roots, "b.com")
	for _, d := range []string{aRoot, bRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// A file in B, and a symlink in A pointing straight into B's tree.
	targetInB := filepath.Join(bRoot, "config.php")
	if err := os.WriteFile(targetInB, []byte("<?php\n"), 0o644); err != nil {
		t.Fatalf("write target in B: %v", err)
	}
	if err := os.Symlink(targetInB, filepath.Join(aRoot, "peek")); err != nil {
		t.Skipf("symlink unsupported / unprivileged on this OS: %v", err)
	}

	// Empty vhost dirs => both sites come from the fallback-root scan of `roots`.
	c := New(Config{
		NginxVhostDirs:  []string{t.TempDir()},
		ApacheVhostDirs: []string{t.TempDir()},
		Roots:           []string{roots},
		MaxSites:        128,
	}, nil)

	var events []model.Event
	c.scan(func(e model.Event) error { events = append(events, e); return nil })

	if got := ownCountRule(events, "cross_site_symlink"); got != 1 {
		t.Fatalf("want 1 cross_site_symlink event, got %d (%+v)", got, events)
	}
	link := ownFindRule(events, "cross_site_symlink")
	if link.Type != model.EventVuln || link.Severity != model.SevHigh {
		t.Errorf("cross_site_symlink event = %s/%s, want %s/High", link.Type, link.Severity, model.EventVuln)
	}
	if at, _ := link.Data["attack_type"].(string); at != attackCrossLink {
		t.Errorf("cross_site_symlink attack_type = %q, want %q", at, attackCrossLink)
	}
}
