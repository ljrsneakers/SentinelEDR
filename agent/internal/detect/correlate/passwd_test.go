package correlate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParsePasswdOversizeLineDoesNotDropLaterAccounts locks fix (c): a single
// line longer than bufio.Scanner's default 64 KiB token must not abort the scan
// and silently drop every account after it. Without the sc.Buffer call in
// parsePasswd, the 70 KiB comment line below makes Scan return false and "victim"
// is never parsed — a correlation false-negative an attacker could use to hide a
// login planted after a padded line. Falsification: delete the sc.Buffer call
// and this test fails (victim missing).
func TestParsePasswdOversizeLineDoesNotDropLaterAccounts(t *testing.T) {
	var b strings.Builder
	b.WriteString("root:x:0:0:root:/root:/bin/bash\n")
	// A 70 KiB comment line: skipped on content (leading '#') but, as one token,
	// long enough to trip bufio's default 64 KiB limit.
	b.WriteString("#")
	b.WriteString(strings.Repeat("A", 70*1024))
	b.WriteString("\n")
	b.WriteString("victim:x:1337:1337::/home/victim:/bin/bash\n")

	m := parsePasswd([]byte(b.String()))
	if uid, ok := m["victim"]; !ok || uid != 1337 {
		t.Fatalf("account after an oversize line must still parse: got uid=%d ok=%v", uid, ok)
	}
	if uid, ok := m["root"]; !ok || uid != 0 {
		t.Fatalf("root before the oversize line must parse: got uid=%d ok=%v", uid, ok)
	}
}

// TestPasswdReadFileCapsAtLimit locks fix (b): the production reader never pulls
// more than passwdMaxRead bytes into memory, even if root points the passwd path
// at an oversized file. Falsification: revert the resolver's open to os.ReadFile
// and this reads the whole file (len > passwdMaxRead).
func TestPasswdReadFileCapsAtLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	big := make([]byte, passwdMaxRead+4096)
	for i := range big {
		big[i] = 'x'
	}
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := passwdReadFile(path)
	if err != nil {
		t.Fatalf("passwdReadFile: %v", err)
	}
	if len(got) != passwdMaxRead {
		t.Fatalf("read must cap at passwdMaxRead=%d, got %d", passwdMaxRead, len(got))
	}
}

// TestLookupThroughProductionReader proves the swapped-in FIFO-safe bounded
// reader still resolves a real on-disk passwd file end-to-end (open -> parse ->
// cache -> lookup), so the (a)/(b) hardening did not regress the happy path. It
// mirrors how New wires the resolver, only pointing at a temp file.
func TestLookupThroughProductionReader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	content := "root:x:0:0:root:/root:/bin/bash\n" +
		"alice:x:1001:1001::/home/alice:/bin/bash\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &passwdResolver{
		path: path,
		stat: func(s string) (int64, error) {
			fi, err := os.Stat(s)
			if err != nil {
				return 0, err
			}
			return fi.ModTime().UnixNano(), nil
		},
		open: passwdReadFile,
	}
	if uid, ok := p.lookup("alice"); !ok || uid != 1001 {
		t.Fatalf("lookup(alice) = (%d,%v), want (1001,true)", uid, ok)
	}
	if uid, ok := p.lookup("root"); !ok || uid != 0 {
		t.Fatalf("lookup(root) = (%d,%v), want (0,true)", uid, ok)
	}
	if _, ok := p.lookup("nobody-here"); ok {
		t.Fatal("lookup of a missing user must return ok=false")
	}
}
