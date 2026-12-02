package process

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// procMakeStat builds a synthetic /proc/<pid>/stat line with known field values.
// It lays out the post-comm tokens so that state=tokens[0], ppid=tokens[1] and
// starttime=tokens[19], rss=tokens[21], matching procParseStat's indexing.
func procMakeStat(pid int, comm, state string, ppid int, rss int64) string {
	tokens := make([]string, 22)
	for i := range tokens {
		tokens[i] = "0"
	}
	tokens[0] = state
	tokens[1] = strconv.Itoa(ppid)
	tokens[19] = "123456"
	tokens[21] = strconv.FormatInt(rss, 10)
	return fmt.Sprintf("%d (%s) %s", pid, comm, strings.Join(tokens, " "))
}

func TestProcParseStatIdentity(t *testing.T) {
	_, _, _, _, _, startTicks, ok := procParseStatIdentity([]byte(procMakeStat(1234, "bash", "S", 1, 512)))
	if !ok || startTicks != 123456 {
		t.Fatalf("startTicks = %d, ok = %v; want 123456, true", startTicks, ok)
	}
}

func TestProcReadBootID(t *testing.T) {
	root := t.TempDir()
	bootDir := filepath.Join(root, "sys", "kernel", "random")
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bootDir, "boot_id"), []byte(testBootID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := procReadBootID(root); got != testBootID {
		t.Fatalf("procReadBootID() = %q, want %q", got, testBootID)
	}
	if err := os.WriteFile(filepath.Join(bootDir, "boot_id"), []byte("BAD\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := procReadBootID(root); got != "" {
		t.Fatalf("bad procReadBootID() = %q, want empty", got)
	}
}

func TestProcParseStatNormal(t *testing.T) {
	pid, comm, state, ppid, rss, ok := procParseStat([]byte(procMakeStat(1234, "bash", "S", 1, 512)))
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if pid != 1234 {
		t.Errorf("pid = %d, want 1234", pid)
	}
	if comm != "bash" {
		t.Errorf("comm = %q, want %q", comm, "bash")
	}
	if state != "S" {
		t.Errorf("state = %q, want %q", state, "S")
	}
	if ppid != 1 {
		t.Errorf("ppid = %d, want 1", ppid)
	}
	if rss != 512 {
		t.Errorf("rssPages = %d, want 512", rss)
	}
}

func TestProcParseStatCommWithSpacesAndParens(t *testing.T) {
	// comm contains both spaces and parens; must be captured between the
	// FIRST '(' and the LAST ')'.
	line := procMakeStat(1234, "bad )( name", "R", 1000, 777)
	pid, comm, state, ppid, rss, ok := procParseStat([]byte(line))
	if !ok {
		t.Fatalf("expected ok=true for line %q", line)
	}
	if pid != 1234 {
		t.Errorf("pid = %d, want 1234", pid)
	}
	if comm != "bad )( name" {
		t.Errorf("comm = %q, want %q", comm, "bad )( name")
	}
	if state != "R" {
		t.Errorf("state = %q, want %q", state, "R")
	}
	if ppid != 1000 {
		t.Errorf("ppid = %d, want 1000", ppid)
	}
	if rss != 777 {
		t.Errorf("rssPages = %d, want 777", rss)
	}
}

func TestProcParseStatZombie(t *testing.T) {
	_, comm, state, ppid, _, ok := procParseStat([]byte(procMakeStat(99, "defunct", "Z", 2, 0)))
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if state != "Z" {
		t.Errorf("state = %q, want %q", state, "Z")
	}
	if comm != "defunct" {
		t.Errorf("comm = %q, want %q", comm, "defunct")
	}
	if ppid != 2 {
		t.Errorf("ppid = %d, want 2", ppid)
	}
}

func TestProcParseStatMalformed(t *testing.T) {
	cases := [][]byte{
		[]byte("garbage no parens here"), // no '(' at all
		[]byte("1234 (bash) S 1"),        // parens but too few fields
		[]byte(""),                       // empty
		[]byte("notanumber (bash) S 1 " + strings.Repeat("0 ", 30)), // bad pid
	}
	for i, data := range cases {
		if _, _, _, _, _, ok := procParseStat(data); ok {
			t.Errorf("case %d: expected ok=false for %q", i, string(data))
		}
	}
}

func TestProcParseStatusUID(t *testing.T) {
	data := []byte("Name:\tbash\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
	uid, ok := procParseStatusUID(data)
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if uid != 1000 {
		t.Errorf("uid = %d, want 1000", uid)
	}
}

func TestProcParseStatusUIDMissing(t *testing.T) {
	data := []byte("Name:\tbash\nState:\tS (sleeping)\nGid:\t0\t0\t0\t0\n")
	if _, ok := procParseStatusUID(data); ok {
		t.Errorf("expected ok=false when Uid: line is absent")
	}
}

func TestProcParseCmdline(t *testing.T) {
	got := procParseCmdline([]byte("/usr/bin/php\x00-f\x00x.php\x00"))
	if got != "/usr/bin/php -f x.php" {
		t.Errorf("cmdline = %q, want %q", got, "/usr/bin/php -f x.php")
	}
	if got := procParseCmdline(nil); got != "" {
		t.Errorf("empty cmdline = %q, want \"\"", got)
	}
	if got := procParseCmdline([]byte{}); got != "" {
		t.Errorf("empty cmdline = %q, want \"\"", got)
	}
}

func TestSnapshotIntegration(t *testing.T) {
	root := t.TempDir()

	pidDir := filepath.Join(root, "1234")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatalf("mkdir pid dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(procMakeStat(1234, "xmrig", "R", 1, 512)), 0o644); err != nil {
		t.Fatalf("write stat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte("Uid:\t1000\t1000\t1000\t1000\n"), 0o644); err != nil {
		t.Fatalf("write status: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("xmrig\x00--coin\x00monero\x00"), 0o644); err != nil {
		t.Fatalf("write cmdline: %v", err)
	}

	// Entries that must be ignored: a non-numeric dir and a loose file.
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatalf("mkdir self: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "cpuinfo"), []byte("processor\t: 0\n"), 0o644); err != nil {
		t.Fatalf("write cpuinfo: %v", err)
	}

	// exe symlink is optional: some CI filesystems disallow symlinks.
	symlinkOK := true
	if err := os.Symlink("/usr/bin/xmrig", filepath.Join(pidDir, "exe")); err != nil {
		symlinkOK = false
	}

	m, err := snapshot(root)
	if err != nil {
		t.Fatalf("snapshot returned error: %v", err)
	}
	if len(m) != 1 {
		t.Fatalf("map length = %d, want 1 (self/cpuinfo must be ignored)", len(m))
	}

	info, ok := m[1234]
	if !ok {
		t.Fatalf("pid 1234 missing from snapshot")
	}
	if info.Comm != "xmrig" {
		t.Errorf("Comm = %q, want %q", info.Comm, "xmrig")
	}
	if info.PPID != 1 {
		t.Errorf("PPID = %d, want 1", info.PPID)
	}
	if info.UID != 1000 {
		t.Errorf("UID = %d, want 1000", info.UID)
	}
	if info.State != "R" {
		t.Errorf("State = %q, want %q", info.State, "R")
	}
	if info.Cmdline != "xmrig --coin monero" {
		t.Errorf("Cmdline = %q, want %q", info.Cmdline, "xmrig --coin monero")
	}
	if info.RSSKB != 512*int64(os.Getpagesize())/1024 {
		t.Errorf("RSSKB = %d, want %d", info.RSSKB, 512*int64(os.Getpagesize())/1024)
	}
	if symlinkOK {
		if info.Exe != "/usr/bin/xmrig" {
			t.Errorf("Exe = %q, want %q", info.Exe, "/usr/bin/xmrig")
		}
		if info.ExeDeleted {
			t.Errorf("ExeDeleted = true, want false")
		}
	} else {
		t.Log("symlink creation unsupported on this filesystem; skipping Exe assertion")
	}
}

func TestSnapshotMissingRoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "proc", "root")
	m, err := snapshot(missing)
	if err != nil {
		t.Fatalf("expected nil error for missing procRoot, got %v", err)
	}
	if len(m) != 0 {
		t.Fatalf("expected empty map for missing procRoot, got %d entries", len(m))
	}
}

func TestSnapshotSkipsUnparseablePid(t *testing.T) {
	root := t.TempDir()

	good := filepath.Join(root, "10")
	if err := os.MkdirAll(good, 0o755); err != nil {
		t.Fatalf("mkdir good: %v", err)
	}
	if err := os.WriteFile(filepath.Join(good, "stat"), []byte(procMakeStat(10, "good", "S", 1, 100)), 0o644); err != nil {
		t.Fatalf("write good stat: %v", err)
	}

	bad := filepath.Join(root, "20")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatalf("mkdir bad: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bad, "stat"), []byte("totally unparseable stat"), 0o644); err != nil {
		t.Fatalf("write bad stat: %v", err)
	}

	m, err := snapshot(root)
	if err != nil {
		t.Fatalf("snapshot returned error: %v", err)
	}
	if _, ok := m[10]; !ok {
		t.Errorf("pid 10 (valid) should be present")
	}
	if _, ok := m[20]; ok {
		t.Errorf("pid 20 (unparseable stat) should be absent")
	}
}

func TestSnapshotCompleteMarksMalformedAndOversizedInputs(t *testing.T) {
	root := t.TempDir()
	writeProcFixture(t, root, 10, "xmrig", "R", 1, 1000, "xmrig", "/usr/bin/xmrig")
	bad := filepath.Join(root, "20")
	if err := os.MkdirAll(bad, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "stat"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	procs, complete, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if complete || procs[10].Comm != "xmrig" {
		t.Fatalf("malformed sibling: complete=%v procs=%v", complete, procs)
	}

	if err := os.WriteFile(filepath.Join(root, "10", "cmdline"), make([]byte, procMaxCmdlineBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, complete, err := snapshotComplete(root); err != nil || complete {
		t.Fatalf("oversized cmdline: complete=%v err=%v", complete, err)
	}
}

func TestSnapshotCompleteMissingLiveMetadataIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeProcFixture(t, root, 10, "xmrig", "R", 1, 1000, "xmrig", "/usr/bin/xmrig")
	if err := os.Remove(filepath.Join(root, "10", "status")); err != nil {
		t.Fatal(err)
	}
	procs, complete, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if complete || procs[10].Comm != "xmrig" {
		t.Fatalf("missing live status: complete=%v procs=%v", complete, procs)
	}
}

// procKernelThreadStat builds a /proc/<pid>/stat line whose starttime (field 22)
// is 0, exactly as kthreadd (PID 2) and the early boot kernel threads legitimately
// report. It mirrors writeProcFixture's field layout so procParseStatIdentity reads
// state=tokens[0], ppid=tokens[1], starttime=tokens[19], rss=tokens[21].
func procKernelThreadStat(pid int, comm, state string, ppid int) string {
	return strconv.Itoa(pid) + " (" + comm + ") " + state + " " + strconv.Itoa(ppid) +
		" " + strconv.Itoa(pid) + " " + strconv.Itoa(pid) +
		" 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 0 12345678 200" +
		" 18446744073709551615 1 1 0 0 0 0 0"
}

// TestProcParseStatIdentityStarttimeZeroValid pins that a starttime of 0 is a
// VALID kernel value, not a parse failure: procParseStatIdentity must return
// ok=true with startTicks==0 for a kthreadd-like stat line. Rejecting it here was
// the root of the census-wide completeness/prune regression.
func TestProcParseStatIdentityStarttimeZeroValid(t *testing.T) {
	pid, comm, _, ppid, _, startTicks, ok := procParseStatIdentity([]byte(procKernelThreadStat(2, "kthreadd", "S", 0)))
	if !ok {
		t.Fatal("starttime 0 rejected as unparseable; kernel threads would vanish from every census")
	}
	if startTicks != 0 {
		t.Errorf("startTicks = %d, want 0", startTicks)
	}
	if pid != 2 || comm != "kthreadd" || ppid != 0 {
		t.Errorf("identity = pid %d comm %q ppid %d; want 2 kthreadd 0", pid, comm, ppid)
	}
}

// TestSnapshotCompleteKernelThreadDoesNotDegrade proves the end-to-end effect: a
// procfs census containing a kernel thread with starttime 0 must stay complete (so
// absence pruning still runs and a later PID reuse can re-alert) and must still
// include that thread. Before the fix the starttime-0 parse miss dropped the
// thread AND flipped the snapshot-wide complete flag to false on every census,
// permanently disabling the prune step.
func TestSnapshotCompleteKernelThreadDoesNotDegrade(t *testing.T) {
	root := t.TempDir()

	// A userland process with a normal starttime (control); empty cmdline/exe so
	// only the starttime under test can affect completeness.
	writeProcFixture(t, root, 10, "bash", "S", 1, 1000, "", "")
	// A kernel thread whose starttime is 0 (overwrite the fixture's stat line).
	writeProcFixture(t, root, 2, "kthreadd", "S", 0, 0, "", "")
	writeFixtureFile(t, filepath.Join(root, "2", "stat"), procKernelThreadStat(2, "kthreadd", "S", 0))

	procs, complete, err := snapshotComplete(root)
	if err != nil {
		t.Fatalf("snapshotComplete error: %v", err)
	}
	if !complete {
		t.Fatal("kernel thread with starttime 0 degraded snapshot to incomplete; absence pruning would be disabled every census")
	}
	if _, ok := procs[2]; !ok {
		t.Fatal("kernel thread (starttime 0) absent from census")
	}
	if procs[2].StartTicks != 0 {
		t.Errorf("kthreadd StartTicks = %d, want 0", procs[2].StartTicks)
	}
	if _, ok := procs[10]; !ok {
		t.Error("control process pid 10 absent from census")
	}
}
