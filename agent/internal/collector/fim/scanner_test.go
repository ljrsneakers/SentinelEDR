package fim

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// recorder is a concurrency-safe emit sink for assertions.
type recorder struct {
	mu     sync.Mutex
	events []model.Event
}

func TestResponseFileIdentity(t *testing.T) {
	rootPath := t.TempDir()
	filePath := filepath.Join(rootPath, "public", "shell.php")
	entry := Entry{
		Path: filePath, Size: 4096, Device: 2049, Inode: 77, Nlink: 1,
		Hash: strings.Repeat("a", 64),
	}
	identity, ok := responseFileIdentity(opAdded, &monitoredRoot{path: rootPath}, entry)
	if !ok {
		t.Fatal("responseFileIdentity() rejected valid entry")
	}
	if identity["root_id"] != ResponseRootID(rootPath) || identity["relative_path"] != "public/shell.php" ||
		identity["device"] != "2049" || identity["inode"] != "77" || identity["nlink"] != "1" ||
		identity["size"] != "4096" || identity["sha256"] != entry.Hash {
		t.Fatalf("identity = %#v", identity)
	}
	for _, value := range identity {
		if text, ok := value.(string); ok && strings.Contains(text, rootPath) {
			t.Fatalf("identity leaked absolute root: %#v", identity)
		}
	}
}

func TestResponseFileIdentityFailsClosed(t *testing.T) {
	rootPath := t.TempDir()
	valid := Entry{
		Path: filepath.Join(rootPath, "shell.php"), Size: 1, Device: 1, Inode: 2, Nlink: 1,
		Hash: strings.Repeat("b", 64),
	}
	tests := []struct {
		name string
		op   string
		edit func(*Entry)
	}{
		{name: "deleted", op: opDeleted, edit: func(*Entry) {}},
		{name: "missing hash", op: opAdded, edit: func(e *Entry) { e.Hash = "" }},
		{name: "hard link", op: opAdded, edit: func(e *Entry) { e.Nlink = 2 }},
		{name: "missing device", op: opModified, edit: func(e *Entry) { e.Device = 0 }},
		{name: "oversize", op: opModified, edit: func(e *Entry) { e.Size = maxResponseFileBytes + 1 }},
		{name: "outside root", op: opAdded, edit: func(e *Entry) { e.Path = filepath.Join(filepath.Dir(rootPath), "outside") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			entry := valid
			tc.edit(&entry)
			if identity, ok := responseFileIdentity(tc.op, &monitoredRoot{path: rootPath}, entry); ok || identity != nil {
				t.Fatalf("identity = %#v, ok = %v", identity, ok)
			}
		})
	}
}

func (r *recorder) emit(e model.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}

func (r *recorder) snapshot() []model.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.Event, len(r.events))
	copy(out, r.events)
	return out
}

// byTraceKey indexes events by their file path for convenient lookups.
func byTraceKey(evs []model.Event) map[string]model.Event {
	m := make(map[string]model.Event, len(evs))
	for _, e := range evs {
		m[e.TraceKey] = e
	}
	return m
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func newTestCollector(t *testing.T, dir string, exts []string) *Collector {
	t.Helper()
	// No BaselinePath -> in-memory store, so tests never touch a real DB.
	return New(Config{Paths: []string{dir}, Extensions: exts}, testLogger())
}

// TestColdStartSummaryOnly verifies that a first scan over existing files emits a
// single info summary rather than one event per pre-existing file.
func TestColdStartSummaryOnly(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "one")
	writeFile(t, filepath.Join(dir, "b.php"), "<?php echo 1;")
	writeFile(t, filepath.Join(dir, "c.log"), "log line")

	c := newTestCollector(t, dir, []string{".php"})
	r := &recorder{}

	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}

	evs := r.snapshot()
	if len(evs) != 1 {
		t.Fatalf("cold start should emit exactly one event, got %d", len(evs))
	}
	e := evs[0]
	if e.Type != model.EventFIM || e.Severity != model.SevInfo {
		t.Fatalf("summary type/severity = %s/%s, want fim/info", e.Type, e.Severity)
	}
	if e.Title != "FIM baseline established" {
		t.Fatalf("summary title = %q", e.Title)
	}
	if got, _ := e.Data["file_count"].(int); got != 3 {
		t.Fatalf("file_count = %v, want 3", e.Data["file_count"])
	}
}

// TestNoChangeNoEvents verifies an unchanged rescan produces no false positives.
func TestNoChangeNoEvents(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "stable")

	c := newTestCollector(t, dir, []string{".php"})
	r := &recorder{}

	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()
	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if evs := r.snapshot(); len(evs) != 0 {
		t.Fatalf("unchanged rescan emitted %d events, want 0", len(evs))
	}
}

// TestAddedEvents checks the severity/score/op/sensitivity of newly created files.
func TestAddedEvents(t *testing.T) {
	dir := t.TempDir()
	c := newTestCollector(t, dir, []string{".php", ".phtml", ".htaccess"})
	r := &recorder{}

	// Cold start over an empty tree: one summary, no per-file events.
	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	type want struct {
		sev       model.Severity
		score     int
		sensitive bool
	}
	cases := map[string]want{
		"a.txt":      {model.SevLow, 20, false},
		"shell.php":  {model.SevHigh, 80, true},
		"evil.phtml": {model.SevHigh, 80, true},
		".htaccess":  {model.SevHigh, 80, true},
	}
	for name := range cases {
		writeFile(t, filepath.Join(dir, name), "content-"+name)
	}

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}

	evs := r.snapshot()
	if len(evs) != len(cases) {
		t.Fatalf("added scan emitted %d events, want %d", len(evs), len(cases))
	}
	idx := byTraceKey(evs)
	for name, w := range cases {
		path := filepath.Join(dir, name)
		e, ok := idx[path]
		if !ok {
			t.Fatalf("no event for %s", name)
		}
		if e.Type != model.EventFIM {
			t.Errorf("%s: type = %s, want fim", name, e.Type)
		}
		if e.Severity != w.sev {
			t.Errorf("%s: severity = %s, want %s", name, e.Severity, w.sev)
		}
		if e.Score != w.score {
			t.Errorf("%s: score = %d, want %d", name, e.Score, w.score)
		}
		if op, _ := e.Data["op"].(string); op != opAdded {
			t.Errorf("%s: op = %v, want added", name, e.Data["op"])
		}
		if _, flagged := e.Data["sensitive"]; flagged != w.sensitive {
			t.Errorf("%s: sensitive flagged = %v, want %v", name, flagged, w.sensitive)
		}
		// Entities carry the file and decimal uid/gid.
		if e.Entities["file"] != path {
			t.Errorf("%s: entities file = %q", name, e.Entities["file"])
		}
		if _, err := strconv.ParseUint(e.Entities["uid"], 10, 32); err != nil {
			t.Errorf("%s: uid entity %q not decimal: %v", name, e.Entities["uid"], err)
		}
	}
}

// TestModifiedEvents checks content changes emit modified events with old_hash and
// the correct severity for sensitive vs ordinary files.
func TestModifiedEvents(t *testing.T) {
	dir := t.TempDir()
	notePath := filepath.Join(dir, "note.txt")
	phpPath := filepath.Join(dir, "shell.php")
	writeFile(t, notePath, "original note")
	writeFile(t, phpPath, "<?php echo 'v1';")

	c := newTestCollector(t, dir, []string{".php"})
	r := &recorder{}

	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	writeFile(t, notePath, "modified note contents")
	writeFile(t, phpPath, "<?php system($_GET['c']); // v2")

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}

	idx := byTraceKey(r.snapshot())
	if len(idx) != 2 {
		t.Fatalf("expected 2 modified events, got %d", len(idx))
	}

	note := idx[notePath]
	if note.Severity != model.SevLow || note.Score != 15 {
		t.Errorf("note severity/score = %s/%d, want low/15", note.Severity, note.Score)
	}
	if op, _ := note.Data["op"].(string); op != opModified {
		t.Errorf("note op = %v, want modified", note.Data["op"])
	}
	oldHash, _ := note.Data["old_hash"].(string)
	newHash, _ := note.Data["hash"].(string)
	if oldHash == "" || newHash == "" || oldHash == newHash {
		t.Errorf("note hashes old=%q new=%q; expected both set and different", oldHash, newHash)
	}

	php := idx[phpPath]
	if php.Severity != model.SevHigh || php.Score != 70 {
		t.Errorf("php severity/score = %s/%d, want high/70", php.Severity, php.Score)
	}
	if flagged, _ := php.Data["sensitive"].(bool); !flagged {
		t.Errorf("php event missing sensitive flag")
	}
}

// TestDeletedEvents checks removals emit a low-severity deleted event.
func TestDeletedEvents(t *testing.T) {
	dir := t.TempDir()
	gonePath := filepath.Join(dir, "gone.txt")
	writeFile(t, gonePath, "temporary")

	c := newTestCollector(t, dir, nil)
	r := &recorder{}

	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	if err := os.Remove(gonePath); err != nil {
		t.Fatalf("remove: %v", err)
	}

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}

	evs := r.snapshot()
	if len(evs) != 1 {
		t.Fatalf("expected 1 deleted event, got %d", len(evs))
	}
	e := evs[0]
	if e.Severity != model.SevLow || e.Score != 10 {
		t.Errorf("deleted severity/score = %s/%d, want low/10", e.Severity, e.Score)
	}
	if op, _ := e.Data["op"].(string); op != opDeleted {
		t.Errorf("deleted op = %v, want deleted", e.Data["op"])
	}
	if e.TraceKey != gonePath {
		t.Errorf("deleted trace key = %q, want %q", e.TraceKey, gonePath)
	}
}

// TestMaxFileSizeSkipsHash verifies oversize files skip hashing (metadata only)
// and are still diffed by size/mtime, surfacing skipped_hash in the event data.
func TestMaxFileSizeSkipsHash(t *testing.T) {
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "big.bin")
	smallPath := filepath.Join(dir, "small.txt")
	writeFile(t, bigPath, "0123456789ABCDEF") // 16 bytes > limit
	writeFile(t, smallPath, "hi")             // 2 bytes <= limit

	c := New(Config{Paths: []string{dir}, MaxFileSize: 8}, testLogger())
	r := &recorder{}

	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}

	c.mu.Lock()
	bigEntry := c.baseline[bigPath]
	smallEntry := c.baseline[smallPath]
	c.mu.Unlock()

	if bigEntry.Hash != "" {
		t.Errorf("oversize file should have empty hash, got %q", bigEntry.Hash)
	}
	if smallEntry.Hash == "" {
		t.Errorf("small file should be hashed, got empty hash")
	}

	// Grow the oversize file (still > limit): change is detectable only via
	// size/mtime because the hash stays skipped.
	r.reset()
	writeFile(t, bigPath, "0123456789ABCDEF0123456789ABCDEF")

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}

	idx := byTraceKey(r.snapshot())
	e, ok := idx[bigPath]
	if !ok {
		t.Fatalf("expected a modified event for the oversize file")
	}
	if op, _ := e.Data["op"].(string); op != opModified {
		t.Errorf("oversize op = %v, want modified", e.Data["op"])
	}
	if skipped, _ := e.Data["skipped_hash"].(bool); !skipped {
		t.Errorf("oversize event missing skipped_hash=true")
	}
	if h, _ := e.Data["hash"].(string); h != "" {
		t.Errorf("oversize event hash = %q, want empty", h)
	}
}

// TestAttrChangeEmitsSetuidEvent proves a silent chmod that adds the setuid bit to
// a byte-identical file is no longer absorbed as benign metadata drift: it now
// surfaces a dedicated High attributes event. The file is deliberately NOT a
// sensitive/webshell candidate, so a High verdict also proves that a gained
// setuid bit outranks the path-sensitivity tiering (MITRE T1548.001).
func TestAttrChangeEmitsSetuidEvent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "helper.bin") // non-sensitive name and extension
	writeFile(t, path, "identical payload")

	c := newTestCollector(t, dir, []string{".php"}) // .bin is not treated as sensitive
	r := &recorder{}
	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	// chmod only: content, size and mtime are untouched, so the content hash is
	// identical and the sole difference is the newly gained setuid bit.
	if err := os.Chmod(path, 0o644|os.ModeSetuid); err != nil {
		t.Fatalf("chmod setuid: %v", err)
	}

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}
	evs := r.snapshot()
	if len(evs) != 1 {
		t.Fatalf("setuid chmod emitted %d events, want 1: %#v", len(evs), evs)
	}
	e := evs[0]
	if op, _ := e.Data["op"].(string); op != opAttr {
		t.Fatalf("op = %v, want %q", e.Data["op"], opAttr)
	}
	if e.Severity != model.SevHigh || e.Score != 75 {
		t.Errorf("severity/score = %s/%d, want high/75", e.Severity, e.Score)
	}
	if gained, _ := e.Data["gained_setid"].(bool); !gained {
		t.Errorf("event missing gained_setid=true: %#v", e.Data)
	}
	if _, flagged := e.Data["sensitive"]; flagged {
		t.Errorf("non-sensitive file must not carry the sensitive flag")
	}
	if _, ok := e.Data["old_mode"]; !ok {
		t.Errorf("event missing old_mode transition data")
	}
	// A pure permission change must not grant a response identity: content is
	// unchanged, so there is nothing new to authorize an action against.
	if _, ok := e.Data["response_identity_v1"]; ok {
		t.Errorf("attributes event must not carry a response identity")
	}
}

// TestAttrOwnerChangeUnitViaDiffEvent exercises the ownership-change path directly
// (a real chown needs privilege a unit test should not assume). It confirms
// permsOrOwnerChanged fires on a UID/GID change with an identical hash, and that
// diffEvent tags owner_changed and carries the prior owner without escalating a
// non-setuid, non-sensitive change above Low.
func TestAttrOwnerChangeUnitViaDiffEvent(t *testing.T) {
	dir := t.TempDir()
	c := newTestCollector(t, dir, []string{".php"})
	path := filepath.Join(dir, "data.bin") // non-sensitive
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	prev := Entry{Path: path, Size: 10, Mode: 0o644, UID: 33, GID: 33, Inode: 7, MTimeUnix: 1_700_000_000, Hash: hash}
	cur := prev
	cur.UID, cur.GID = 0, 0 // chowned to root; content is byte-identical

	if !permsOrOwnerChanged(prev, cur) {
		t.Fatal("permsOrOwnerChanged did not detect a UID/GID change")
	}
	if modifiedEntry(prev, cur) {
		t.Fatal("identical hash must not be treated as a content modification")
	}

	e := c.diffEvent(opAttr, cur, prev, nil)
	if op, _ := e.Data["op"].(string); op != opAttr {
		t.Fatalf("op = %v, want %q", e.Data["op"], opAttr)
	}
	if changed, _ := e.Data["owner_changed"].(bool); !changed {
		t.Errorf("event missing owner_changed=true: %#v", e.Data)
	}
	if e.Data["old_uid"] != uint32(33) || e.Data["old_gid"] != uint32(33) {
		t.Errorf("old owner = uid %v gid %v, want 33/33", e.Data["old_uid"], e.Data["old_gid"])
	}
	if _, ok := e.Data["gained_setid"]; ok {
		t.Errorf("owner-only change must not set gained_setid")
	}
	if e.Severity != model.SevLow || e.Score != 15 {
		t.Errorf("severity/score = %s/%d, want low/15 for a non-sensitive owner change", e.Severity, e.Score)
	}
	// Entities reflect the CURRENT owner (root), not the prior one.
	if e.Entities["uid"] != "0" || e.Entities["gid"] != "0" {
		t.Errorf("entities uid/gid = %s/%s, want 0/0", e.Entities["uid"], e.Entities["gid"])
	}
}

// TestModifyAndGainSetuidViaDiffEvent locks the fix for a modify-and-escalate step
// that the sequential switch in scan collapses onto opModified: when a file's
// CONTENT and its setuid bit change in the same scan interval, modifiedEntry matches
// before permsOrOwnerChanged, so the event op is opModified. Before the fix that one
// event dropped the escalation entirely — no gained_setid/old_mode data and, on a
// non-sensitive path, SevLow/15 instead of the SevHigh/75 a standalone setuid chmod
// earns. The escalation must ride along on the modification event.
func TestModifyAndGainSetuidViaDiffEvent(t *testing.T) {
	dir := t.TempDir()
	c := newTestCollector(t, dir, []string{".php"})
	path := filepath.Join(dir, "helper.bin") // non-sensitive name and extension
	const (
		oldHash = "1111111111111111111111111111111111111111111111111111111111111111"
		newHash = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	// prev: an ordinary 0644 file owned by uid 33. cur: content rewritten (new hash)
	// AND chmod 4755 root — a payload dropped into an existing file, then made
	// setuid-root, both observed in one scan interval.
	prev := Entry{Path: path, Size: 20, Mode: 0o644, UID: 33, GID: 33, Inode: 7, MTimeUnix: 1_700_000_000, Hash: oldHash}
	cur := Entry{Path: path, Size: 24, Mode: 0o755 | uint32(os.ModeSetuid), UID: 0, GID: 0, Inode: 7, MTimeUnix: 1_700_000_100, Hash: newHash}

	// Both dimensions genuinely changed, and the switch orders modifiedEntry first.
	if !modifiedEntry(prev, cur) {
		t.Fatal("content change not detected")
	}
	if !permsOrOwnerChanged(prev, cur) {
		t.Fatal("perms/owner change not detected")
	}

	e := c.diffEvent(opModified, cur, prev, nil)
	if op, _ := e.Data["op"].(string); op != opModified {
		t.Fatalf("op = %v, want %q", e.Data["op"], opModified)
	}
	// A gained setuid bit outranks the sensitivity tiering, so even this
	// non-sensitive .bin escalates to High/75 (it would be Low/15 as a plain modify).
	if e.Severity != model.SevHigh || e.Score != 75 {
		t.Errorf("severity/score = %s/%d, want high/75 for a modify-and-setuid", e.Severity, e.Score)
	}
	if _, flagged := e.Data["sensitive"]; flagged {
		t.Errorf("non-sensitive file must not carry the sensitive flag")
	}
	// The escalation signal must be present, not dropped by the content change.
	if gained, _ := e.Data["gained_setid"].(bool); !gained {
		t.Errorf("event missing gained_setid=true: %#v", e.Data)
	}
	if changed, _ := e.Data["owner_changed"].(bool); !changed {
		t.Errorf("event missing owner_changed=true: %#v", e.Data)
	}
	if e.Data["old_mode"] != uint32(0o644) {
		t.Errorf("old_mode = %v, want 0644", e.Data["old_mode"])
	}
	if e.Data["old_uid"] != uint32(33) || e.Data["old_gid"] != uint32(33) {
		t.Errorf("old owner = uid %v gid %v, want 33/33", e.Data["old_uid"], e.Data["old_gid"])
	}
	// The modification's own transition data is still carried alongside.
	if oh, _ := e.Data["old_hash"].(string); oh != oldHash {
		t.Errorf("old_hash = %q, want %q", oh, oldHash)
	}
}

// TestModifyAndWorldWritableViaDiffEvent locks the tiering boundary: a modification
// that co-occurs with an o+w relaxation (but no setuid gain) tags world_writable and
// carries the old mode, yet — exactly like the opAttr branch — does NOT escalate
// above the sensitivity tier, so a non-sensitive file stays Low/15. Only a gained
// setuid bit outranks the tiering.
func TestModifyAndWorldWritableViaDiffEvent(t *testing.T) {
	dir := t.TempDir()
	c := newTestCollector(t, dir, []string{".php"})
	path := filepath.Join(dir, "helper.bin") // non-sensitive
	const (
		oldHash = "3333333333333333333333333333333333333333333333333333333333333333"
		newHash = "4444444444444444444444444444444444444444444444444444444444444444"
	)
	prev := Entry{Path: path, Size: 10, Mode: 0o644, UID: 0, GID: 0, Inode: 7, MTimeUnix: 1_700_000_000, Hash: oldHash}
	cur := Entry{Path: path, Size: 12, Mode: 0o646, UID: 0, GID: 0, Inode: 7, MTimeUnix: 1_700_000_100, Hash: newHash} // o+w added, no setuid

	e := c.diffEvent(opModified, cur, prev, nil)
	if ww, _ := e.Data["world_writable"].(bool); !ww {
		t.Errorf("event missing world_writable=true: %#v", e.Data)
	}
	if _, ok := e.Data["gained_setid"]; ok {
		t.Errorf("no setuid was gained; gained_setid must be absent")
	}
	if e.Severity != model.SevLow || e.Score != 15 {
		t.Errorf("severity/score = %s/%d, want low/15 (world-writable does not outrank tiering)", e.Severity, e.Score)
	}
	if e.Data["old_mode"] != uint32(0o644) {
		t.Errorf("old_mode = %v, want 0644", e.Data["old_mode"])
	}
}

// TestModifyAndGainSetuidEndToEnd proves the enrichment survives the real scan path,
// not just a direct diffEvent call: a non-sensitive file whose content and setuid bit
// both change between two scans is routed by the switch to a single opModified event
// that now carries the setuid escalation (High/75 + gained_setid + old_mode).
func TestModifyAndGainSetuidEndToEnd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "helper.bin") // non-sensitive
	writeFile(t, path, "original benign payload")

	c := newTestCollector(t, dir, []string{".php"})
	r := &recorder{}
	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	// Rewrite the content AND set the setuid bit in the same interval.
	writeFile(t, path, "rewritten payload with an injected stage-two loader")
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatalf("chmod setuid: %v", err)
	}

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}
	evs := r.snapshot()
	if len(evs) != 1 {
		t.Fatalf("modify+setuid emitted %d events, want 1: %#v", len(evs), evs)
	}
	e := evs[0]
	if op, _ := e.Data["op"].(string); op != opModified {
		t.Fatalf("op = %v, want %q (content changed, so modifiedEntry wins the switch)", e.Data["op"], opModified)
	}
	if e.Severity != model.SevHigh || e.Score != 75 {
		t.Errorf("severity/score = %s/%d, want high/75", e.Severity, e.Score)
	}
	if gained, _ := e.Data["gained_setid"].(bool); !gained {
		t.Errorf("event missing gained_setid=true: %#v", e.Data)
	}
	if _, ok := e.Data["old_mode"]; !ok {
		t.Errorf("event missing old_mode transition data")
	}
	// The modification's own hash transition is still present.
	if oh, _ := e.Data["old_hash"].(string); oh == "" {
		t.Errorf("event missing old_hash")
	}
}

// TestBenignMtimeDriftStaysSilent locks in the noise-reduction intent the new
// attributes branch must preserve: a change to mtime alone (identical content,
// mode and owner — e.g. an atomic write-and-rename that only bumps timestamps)
// refreshes the baseline silently and emits nothing.
func TestBenignMtimeDriftStaysSilent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stable.conf")
	writeFile(t, path, "unchanging content")

	c := newTestCollector(t, dir, []string{".php"})
	r := &recorder{}
	if err := c.scan(context.Background(), r.emit, true); err != nil {
		t.Fatalf("cold scan: %v", err)
	}
	r.reset()

	// Move mtime back a day; content, mode and owner are untouched.
	past := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	if err := c.scan(context.Background(), r.emit, false); err != nil {
		t.Fatalf("diff scan: %v", err)
	}
	if evs := r.snapshot(); len(evs) != 0 {
		t.Fatalf("benign mtime drift emitted %d events, want 0: %#v", len(evs), evs)
	}
}
