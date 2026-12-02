package network

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// netfsWriteFile writes content to path, creating any missing parent directories.
// It fails the test on error so callers reading fixtures stay terse.
func netfsWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNetfsParseAddr(t *testing.T) {
	// IPv4: bytes are little-endian, so "0100007F" reverses to 127.0.0.1.
	if ip, port, ok := netfsParseAddr("0100007F:0035"); !ok || ip != "127.0.0.1" || port != 53 {
		t.Errorf(`netfsParseAddr("0100007F:0035") = (%q, %d, %v), want ("127.0.0.1", 53, true)`, ip, port, ok)
	}
	// Unspecified address and port zero.
	if ip, port, ok := netfsParseAddr("00000000:0000"); !ok || ip != "0.0.0.0" || port != 0 {
		t.Errorf(`netfsParseAddr("00000000:0000") = (%q, %d, %v), want ("0.0.0.0", 0, true)`, ip, port, ok)
	}
	// IPv6 loopback: reversing within each 32-bit word yields "::1".
	if ip, port, ok := netfsParseAddr("00000000000000000000000001000000:0035"); !ok || port != 53 {
		t.Errorf("IPv6 loopback parse = (%q, %d, %v), want ok with port 53", ip, port, ok)
	} else if ip != "::1" {
		t.Errorf("IPv6 loopback ip = %q, want ::1", ip)
	} else if net.ParseIP(ip) == nil {
		t.Errorf("IPv6 loopback ip = %q does not parse as an IP", ip)
	}
	// Bad hex-IP length.
	if _, _, ok := netfsParseAddr("ABCD:0050"); ok {
		t.Error("expected ok=false for a bad-length hex IP")
	}
	// Missing colon separator.
	if _, _, ok := netfsParseAddr("00000000"); ok {
		t.Error("expected ok=false when the colon separator is missing")
	}
}

func TestNetfsState(t *testing.T) {
	cases := map[string]string{
		"0A": StateListen,
		"01": StateEstablished,
		"06": StateTimeWait,
		"0B": StateClosing,
		"ZZ": "",
		"":   "",
		"FF": "", // parses but is not a known state code
	}
	for in, want := range cases {
		if got := netfsState(in); got != want {
			t.Errorf("netfsState(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSnapshotDegradesWithoutProcfs verifies snapshot on a tree with no /proc/net
// files returns an empty result and a nil error rather than failing.
func TestSnapshotDegradesWithoutProcfs(t *testing.T) {
	conns, err := snapshot(t.TempDir())
	if err != nil {
		t.Fatalf("snapshot without procfs returned error: %v", err)
	}
	if len(conns) != 0 {
		t.Errorf("expected no connections, got %d", len(conns))
	}
}

// TestSnapshotFixture builds a minimal fake procfs (one LISTEN row plus the fd
// symlink and comm that attribute it) and checks the assembled ConnInfo.
func TestSnapshotFixture(t *testing.T) {
	root := t.TempDir()
	const inode = 55555

	// /proc/net/tcp: header + one LISTEN row (st 0A) on 0.0.0.0:22 (port 0x0016),
	// uid at field 7, inode 55555 at field 9, padded to a realistic column count.
	netfsWriteFile(t, filepath.Join(root, "net", "tcp"),
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000 100 0 0 10 0\n")

	// Owning process 1234: fd 3 is the listening socket; comm is "sshd".
	fdDir := filepath.Join(root, "1234", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[55555]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	netfsWriteFile(t, filepath.Join(root, "1234", "comm"), "sshd\n")

	conns, err := snapshot(root)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(conns) != 1 {
		t.Fatalf("expected 1 connection, got %d: %+v", len(conns), conns)
	}
	c := conns[0]
	if c.Proto != "tcp" {
		t.Errorf("Proto = %q, want tcp", c.Proto)
	}
	if c.LocalIP != "0.0.0.0" {
		t.Errorf("LocalIP = %q, want 0.0.0.0", c.LocalIP)
	}
	if c.LocalPort != 22 {
		t.Errorf("LocalPort = %d, want 22", c.LocalPort)
	}
	if c.State != StateListen {
		t.Errorf("State = %q, want %q", c.State, StateListen)
	}
	if c.Inode != inode {
		t.Errorf("Inode = %d, want %d", c.Inode, inode)
	}
	if c.PID != 1234 {
		t.Errorf("PID = %d, want 1234", c.PID)
	}
	if c.Comm != "sshd" {
		t.Errorf("Comm = %q, want sshd", c.Comm)
	}
}

// TestSnapshotCompleteAbsentIPv6FamilyIsComplete pins the ipv6.disable=1 case:
// /proc/net/tcp6 and /proc/net/udp6 do not exist while the IPv4 tables are fully
// readable. An absent socket family is EMPTY, not unreliable, so the census must
// report tablesComplete and every IPv4 ESTABLISHED row must survive. (Previously
// the absent IPv6 tables pinned tablesComplete=false, so networkReliablePartial
// stripped all outbound sockets on such a host and the beacon rules never fired.)
func TestSnapshotCompleteAbsentIPv6FamilyIsComplete(t *testing.T) {
	root := t.TempDir()
	header := "sl local_address rem_address st tx rx tr when retrnsmt uid timeout inode\n"
	// An established outbound IPv4 socket to 45.9.148.99:4444 (a known C2 port).
	netfsWriteFile(t, filepath.Join(root, "net", "tcp"),
		header+"  0: 0100007F:C350 6394092D:115C 01 00000000:00000000 00:00000000 00000000     0        0 424242 1\n")
	netfsWriteFile(t, filepath.Join(root, "net", "udp"), header)
	// tcp6 and udp6 are deliberately NOT created (ipv6.disable=1).

	conns, status, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if !status.tablesComplete {
		t.Fatalf("absent IPv6 family wrongly marked the census incomplete: %+v", status)
	}
	var found bool
	for _, c := range conns {
		if c.State == StateEstablished && c.RemoteIP == "45.9.148.99" && c.RemotePort == 4444 {
			found = true
		}
	}
	if !found {
		t.Fatalf("established IPv4 outbound row did not survive an absent IPv6 family: %+v", conns)
	}
}

// TestSnapshotCompleteUnreadableTableIsIncomplete locks the other half of the
// distinction: a socket table that EXISTS but cannot be read as a regular file
// (here tcp6 is a directory) is a genuine read FAILURE that may hide sockets, so
// the census must be reported incomplete — unlike a simply-absent family.
func TestSnapshotCompleteUnreadableTableIsIncomplete(t *testing.T) {
	root := t.TempDir()
	header := "sl local_address rem_address st tx rx tr when retrnsmt uid timeout inode\n"
	for _, pf := range netfsProtoFiles {
		if pf.name == "tcp6" {
			continue
		}
		netfsWriteFile(t, filepath.Join(root, "net", pf.name), header)
	}
	// tcp6 as a directory: it exists (not ENOENT) but is not a regular file, so
	// netfsOpenRegular returns netfsReadFailed.
	if err := os.MkdirAll(filepath.Join(root, "net", "tcp6"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, status, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if status.tablesComplete {
		t.Fatalf("unreadable (non-regular) table wrongly marked complete: %+v", status)
	}
}

func TestSnapshotCompleteMalformedRowIsIncomplete(t *testing.T) {
	root := t.TempDir()
	header := "sl local_address rem_address st tx rx tr when retrnsmt uid timeout inode\n"
	for _, pf := range netfsProtoFiles {
		content := header
		if pf.name == "tcp" {
			content += "malformed row\n"
		}
		netfsWriteFile(t, filepath.Join(root, "net", pf.name), content)
	}
	_, status, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if status.complete || status.tablesComplete {
		t.Fatalf("malformed row reported complete: %+v", status)
	}
}

func TestSnapshotCompleteOversizedTableIsIncomplete(t *testing.T) {
	root := t.TempDir()
	header := "sl local_address rem_address st tx rx tr when retrnsmt uid timeout inode\n"
	for _, pf := range netfsProtoFiles {
		netfsWriteFile(t, filepath.Join(root, "net", pf.name), header)
	}
	path := filepath.Join(root, "net", "tcp")
	if err := os.WriteFile(path, make([]byte, netfsMaxTableBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	_, status, err := snapshotComplete(root)
	if err != nil {
		t.Fatal(err)
	}
	if status.complete || status.tablesComplete {
		t.Fatalf("oversized table reported complete: %+v", status)
	}
}
