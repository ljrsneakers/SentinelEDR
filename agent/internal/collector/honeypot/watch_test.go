package honeypot

// White-box tests for checkWatch. checkWatch operates purely on map[string]Decoy
// snapshots, so every fixture is built in-memory — no real files are needed.
//
// Every helper/const introduced here is prefixed with "wat" and every test with
// "TestWatch_", matching the naming discipline of watch.go.

import (
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// watBaseDecoy returns a stable baseline Decoy fixture for path. Tests mutate a
// copy of it to simulate a single kind of change.
func watBaseDecoy(path string) Decoy {
	return Decoy{
		Path:      path,
		Kind:      KindCredentials,
		Managed:   true,
		Size:      100,
		Mode:      0o644,
		Inode:     1000,
		MTimeUnix: 1_600_000_000,
		CTimeUnix: 1_600_000_000,
		ATimeUnix: 1_600_000_000,
	}
}

func TestWatch_Modified(t *testing.T) {
	p := "/opt/honeypot/.env"
	o := watBaseDecoy(p)
	c := watBaseDecoy(p)
	c.Size = 340
	c.MTimeUnix = o.MTimeUnix + 50
	c.CTimeUnix = o.CTimeUnix + 50

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{p: c}, false)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.ID != "hp_decoy_modified" {
		t.Fatalf("expected ID hp_decoy_modified, got %q", f.ID)
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("expected severity critical, got %q", f.Severity)
	}
	if f.AccessKind != accessWrite {
		t.Fatalf("expected access kind %q, got %q", accessWrite, f.AccessKind)
	}
	if f.Category != accessWrite {
		t.Fatalf("expected category %q, got %q", accessWrite, f.Category)
	}
}

func TestWatch_ReadWhenEnabled(t *testing.T) {
	p := "/opt/honeypot/secret.txt"
	o := watBaseDecoy(p)
	c := watBaseDecoy(p)
	c.ATimeUnix = o.ATimeUnix + 10

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{p: c}, true)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.ID != "hp_decoy_read" {
		t.Fatalf("expected ID hp_decoy_read, got %q", f.ID)
	}
	if f.Severity != model.SevHigh {
		t.Fatalf("expected severity high, got %q", f.Severity)
	}
	if f.AccessKind != accessRead {
		t.Fatalf("expected access kind %q, got %q", accessRead, f.AccessKind)
	}
}

func TestWatch_ReadIgnoredWhenDisabled(t *testing.T) {
	p := "/opt/honeypot/secret.txt"
	o := watBaseDecoy(p)
	c := watBaseDecoy(p)
	c.ATimeUnix = o.ATimeUnix + 10

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{p: c}, false)
	if len(got) != 0 {
		t.Fatalf("expected 0 findings when watchReads disabled, got %d: %+v", len(got), got)
	}
}

func TestWatch_ReadNotFiredWhenAlsoModified(t *testing.T) {
	p := "/opt/honeypot/.env"
	o := watBaseDecoy(p)
	c := watBaseDecoy(p)
	c.ATimeUnix = o.ATimeUnix + 10 // atime advanced ...
	c.Size = o.Size + 5            // ... but a write field also changed.

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{p: c}, true)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].ID != "hp_decoy_modified" {
		t.Fatalf("expected hp_decoy_modified (write must shadow read), got %q", got[0].ID)
	}
	if got[0].AccessKind != accessWrite {
		t.Fatalf("expected access kind %q, got %q", accessWrite, got[0].AccessKind)
	}
}

func TestWatch_Deleted(t *testing.T) {
	p := "/opt/honeypot/db.sql"
	o := watBaseDecoy(p)

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{}, false)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.ID != "hp_decoy_deleted" {
		t.Fatalf("expected ID hp_decoy_deleted, got %q", f.ID)
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("expected severity critical, got %q", f.Severity)
	}
	if f.AccessKind != accessDelete {
		t.Fatalf("expected access kind %q, got %q", accessDelete, f.AccessKind)
	}
}

func TestWatch_NewIntruder(t *testing.T) {
	p := "/opt/honeypot/shell.php"
	c := watBaseDecoy(p)

	got := checkWatch(map[string]Decoy{}, map[string]Decoy{p: c}, false)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.ID != "hp_dir_intruder" {
		t.Fatalf("expected ID hp_dir_intruder, got %q", f.ID)
	}
	if f.Severity != model.SevHigh {
		t.Fatalf("expected severity high, got %q", f.Severity)
	}
	if f.AccessKind != accessNew {
		t.Fatalf("expected access kind %q, got %q", accessNew, f.AccessKind)
	}
}

func TestWatch_NoChangeNoFindings(t *testing.T) {
	p := "/opt/honeypot/.env"
	o := watBaseDecoy(p)
	c := watBaseDecoy(p)

	got := checkWatch(map[string]Decoy{p: o}, map[string]Decoy{p: c}, true)
	if len(got) != 0 {
		t.Fatalf("expected 0 findings for identical snapshots, got %d: %+v", len(got), got)
	}
}

func TestWatch_DeterministicOrder(t *testing.T) {
	pMod := "/opt/honeypot/b_modified.env"
	pDel := "/opt/honeypot/a_deleted.sql"
	pNew := "/opt/honeypot/c_new.php"
	pRead := "/opt/honeypot/d_read.txt"

	oMod := watBaseDecoy(pMod)
	cMod := watBaseDecoy(pMod)
	cMod.Size += 10

	oDel := watBaseDecoy(pDel)

	cNew := watBaseDecoy(pNew)

	oRead := watBaseDecoy(pRead)
	cRead := watBaseDecoy(pRead)
	cRead.ATimeUnix += 7

	old := map[string]Decoy{pMod: oMod, pDel: oDel, pRead: oRead}
	cur := map[string]Decoy{pMod: cMod, pNew: cNew, pRead: cRead}

	first := checkWatch(old, cur, true)
	second := checkWatch(old, cur, true)

	if len(first) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(first), first)
	}
	if len(first) != len(second) {
		t.Fatalf("length mismatch between identical runs: %d vs %d", len(first), len(second))
	}
	for i := range first {
		if first[i].Target != second[i].Target ||
			first[i].Category != second[i].Category ||
			first[i].ID != second[i].ID {
			t.Fatalf("nondeterministic order at index %d: %+v vs %+v", i, first[i], second[i])
		}
	}
	// The order must be a total sort by Target.
	for i := 1; i < len(first); i++ {
		if first[i-1].Target > first[i].Target {
			t.Fatalf("findings not sorted by target: %q precedes %q", first[i-1].Target, first[i].Target)
		}
	}
}
