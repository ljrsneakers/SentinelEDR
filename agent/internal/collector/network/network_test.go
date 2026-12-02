package network

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// newTestCollector builds a collector with a nil logger (New falls back to the
// default) for the orchestration/helper tests owned by this file.
func newTestCollector() *Collector {
	return New(Config{}, nil)
}

func TestNewDefaults(t *testing.T) {
	c := New(Config{}, nil)
	if c.cfg.ScanInterval != defaultScanInterval {
		t.Errorf("ScanInterval = %v, want %v", c.cfg.ScanInterval, defaultScanInterval)
	}
	if c.cfg.ProcRoot != defaultProcRoot {
		t.Errorf("ProcRoot = %q, want %q", c.cfg.ProcRoot, defaultProcRoot)
	}
	if c.Name() != "network" {
		t.Errorf("Name() = %q, want network", c.Name())
	}
	if c.seen == nil {
		t.Error("seen map not initialised")
	}
}

func TestSeverityFor(t *testing.T) {
	cases := []struct {
		weight int
		want   model.Severity
	}{
		{95, model.SevCritical},
		{90, model.SevCritical},
		{89, model.SevHigh},
		{70, model.SevHigh},
		{69, model.SevMedium},
		{40, model.SevMedium},
		{39, model.SevLow},
		{0, model.SevLow},
	}
	for _, c := range cases {
		if got := severityFor(c.weight); got != c.want {
			t.Errorf("severityFor(%d) = %v, want %v", c.weight, got, c.want)
		}
	}
}

func TestTitleFor(t *testing.T) {
	cases := map[string]string{
		"c2":            "Suspicious outbound C2 connection",
		"cryptominer":   "Cryptomining pool connection",
		"reverse_shell": "Reverse shell network connection",
		"backdoor":      "Suspicious listening port (possible backdoor)",
		"web_rce":       "Web server made a suspicious outbound connection",
		"anything_else": "Suspicious network connection",
	}
	for at, want := range cases {
		if got := titleFor(at); got != want {
			t.Errorf("titleFor(%q) = %q, want %q", at, got, want)
		}
	}
}

func TestTraceKey(t *testing.T) {
	if got := traceKey(ConnInfo{Exe: "/bin/bash", RemoteIP: "1.2.3.4"}); got != "/bin/bash" {
		t.Errorf("traceKey with exe = %q, want /bin/bash", got)
	}
	if got := traceKey(ConnInfo{RemoteIP: "1.2.3.4"}); got != "conn:1.2.3.4" {
		t.Errorf("traceKey without exe = %q, want conn:1.2.3.4", got)
	}
	if got := traceKey(ConnInfo{LocalPort: 1337}); got != "conn:1337" {
		t.Errorf("traceKey with only local port = %q, want conn:1337", got)
	}
}

func TestIsRealRemote(t *testing.T) {
	for _, ip := range []string{"", "0.0.0.0", "::", "127.0.0.1", "::1"} {
		if isRealRemote(ip) {
			t.Errorf("isRealRemote(%q) = true, want false", ip)
		}
	}
	for _, ip := range []string{"185.220.101.5", "10.0.0.9", "2001:db8::1"} {
		if !isRealRemote(ip) {
			t.Errorf("isRealRemote(%q) = false, want true", ip)
		}
	}
}

func TestPidLabelAndNonEmpty(t *testing.T) {
	if pidLabel(0) != "?" || pidLabel(-1) != "?" {
		t.Error("pidLabel(<=0) should be ?")
	}
	if pidLabel(42) != "42" {
		t.Error("pidLabel(42) should be 42")
	}
	if nonEmpty("", "x") != "x" || nonEmpty("a", "x") != "a" {
		t.Error("nonEmpty mismatch")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Errorf("truncate short = %q", got)
	}
	if got := truncate("hello", 3); got != "hel…" {
		t.Errorf("truncate long = %q, want hel…", got)
	}
}

func TestListenPorts(t *testing.T) {
	conns := []ConnInfo{
		{Proto: "tcp", LocalPort: 22, State: StateListen},
		{Proto: "tcp", LocalPort: 80, State: StateListen},
		{Proto: "tcp", LocalPort: 44001, State: StateEstablished},
	}
	got := listenPorts(conns)
	if !got[22] || !got[80] {
		t.Error("expected 22 and 80 to be listeners")
	}
	if got[44001] {
		t.Error("established socket must not be a listener")
	}
}

func TestDedupKey(t *testing.T) {
	// Two outbound beacons to the same C2 on different ephemeral local ports
	// collapse to one key; a listener keys on its local port.
	a := ConnInfo{Proto: "tcp", LocalPort: 44001, RemoteIP: "1.2.3.4", RemotePort: 4444, PID: 10, State: StateEstablished}
	b := ConnInfo{Proto: "tcp", LocalPort: 55002, RemoteIP: "1.2.3.4", RemotePort: 4444, PID: 10, State: StateEstablished}
	d := Detection{ID: "c2_port"}
	if dedupKey(a, d) != dedupKey(b, d) {
		t.Error("beacons to same remote/pid/rule should share a dedup key")
	}
	lst := ConnInfo{Proto: "tcp", LocalPort: 1337, RemoteIP: "0.0.0.0", RemotePort: 0, PID: 9, State: StateListen}
	if got := dedupKey(lst, Detection{ID: "backdoor_listener"}); got != "tcp|listen|1337|9|backdoor_listener" {
		t.Errorf("listener dedup key = %q", got)
	}
}

func TestEventShapingOutbound(t *testing.T) {
	c := newTestCollector()
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "10.0.0.5", LocalPort: 44001,
		RemoteIP: "185.220.101.5", RemotePort: 4444, State: StateEstablished,
		UID: 33, PID: 1234, Comm: "bash", Exe: "/bin/bash",
	}
	d := Detection{ID: "c2_port", AttackType: "c2", Desc: "outbound to known C2 port 4444", Weight: 88, Evidence: "remote port 4444"}
	e := c.event(conn, d)

	if e.Type != model.EventNetwork {
		t.Errorf("Type = %v, want network", e.Type)
	}
	if e.Severity != model.SevHigh {
		t.Errorf("Severity = %v, want high", e.Severity)
	}
	if e.Score != 88 {
		t.Errorf("Score = %d, want 88", e.Score)
	}
	if e.Title != "Suspicious outbound C2 connection" {
		t.Errorf("Title = %q", e.Title)
	}
	if e.TraceKey != "/bin/bash" {
		t.Errorf("TraceKey = %q, want /bin/bash", e.TraceKey)
	}
	wantEnt := map[string]string{
		"ip": "185.220.101.5", "pid": "1234", "process": "bash",
		"file": "/bin/bash", "user": "33",
	}
	for k, v := range wantEnt {
		if e.Entities[k] != v {
			t.Errorf("Entities[%q] = %q, want %q", k, e.Entities[k], v)
		}
	}
	if e.Data["attack_type"] != "c2" || e.Data["rule"] != "c2_port" {
		t.Errorf("Data attack_type/rule wrong: %v / %v", e.Data["attack_type"], e.Data["rule"])
	}
	if e.Data["remote_port"] != 4444 {
		t.Errorf("Data[remote_port] = %v, want 4444", e.Data["remote_port"])
	}
	if e.Data["state"] != "ESTABLISHED" {
		t.Errorf("Data[state] = %v, want ESTABLISHED", e.Data["state"])
	}
	if e.Data["evidence"] != "remote port 4444" {
		t.Errorf("Data[evidence] = %v", e.Data["evidence"])
	}
}

func TestEventShapingListenerHasNoIPEntity(t *testing.T) {
	c := newTestCollector()
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 1337,
		RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen,
		UID: 0, PID: 9, Comm: "nc", Exe: "/bin/nc",
	}
	d := Detection{ID: "backdoor_listener", AttackType: "backdoor", Desc: "shell tool listening", Weight: 78}
	e := c.event(conn, d)
	if _, ok := e.Entities["ip"]; ok {
		t.Error("listener event must not carry an ip entity")
	}
	if e.Entities["file"] != "/bin/nc" {
		t.Errorf("Entities[file] = %q, want /bin/nc", e.Entities["file"])
	}
	if e.Title != "Suspicious listening port (possible backdoor)" {
		t.Errorf("Title = %q", e.Title)
	}
}

// TestScanDegradesWithoutProcfs points the collector at a directory with no
// /proc/net files; snapshot must degrade to empty and scan must emit nothing
// without panicking.
func TestScanDegradesWithoutProcfs(t *testing.T) {
	c := New(Config{ProcRoot: t.TempDir()}, nil)
	var got []model.Event
	c.scan(func(e model.Event) error { got = append(got, e); return nil })
	if len(got) != 0 {
		t.Errorf("expected no events on a host without procfs, got %d", len(got))
	}
}

// TestScanIPv6DisabledStillDetectsOutbound is the end-to-end regression for the
// ipv6.disable=1 blind spot: with only the IPv4 socket tables present (no tcp6 /
// udp6), an established outbound connection to a known C2 port must still produce
// a c2_port event. Before the fix the absent IPv6 tables pinned
// tablesComplete=false, networkReliablePartial stripped the ESTABLISHED row, and
// the c2_port rule never fired on an IPv4-only host.
func TestScanIPv6DisabledStillDetectsOutbound(t *testing.T) {
	root := t.TempDir()
	header := "sl local_address rem_address st tx rx tr when retrnsmt uid timeout inode\n"
	// Established outbound IPv4 socket to 45.9.148.99:4444 (a known C2 port); the
	// local port is ephemeral and is not a listener in this snapshot.
	netfsWriteFile(t, filepath.Join(root, "net", "tcp"),
		header+"  0: 0100007F:C350 6394092D:115C 01 00000000:00000000 00:00000000 00000000     0        0 424242 1\n")
	netfsWriteFile(t, filepath.Join(root, "net", "udp"), header)
	// No tcp6 / udp6: this is an IPv4-only (ipv6.disable=1) host.

	c := New(Config{ProcRoot: root}, nil)
	var got []model.Event
	c.scan(func(e model.Event) error { got = append(got, e); return nil })

	var c2 bool
	for _, e := range got {
		if e.Data["rule"] == "c2_port" {
			c2 = true
		}
	}
	if !c2 {
		t.Fatalf("expected a c2_port detection on an IPv4-only host, got %d events: %+v", len(got), got)
	}
}

func TestEmitConnectionsDeliveryFailureDoesNotCommitButStillPrunes(t *testing.T) {
	c := newTestCollector()
	oldConn := ConnInfo{Proto: "tcp", LocalPort: 1337, PID: 7, State: StateListen, Comm: "nc"}
	oldDetection := Detection{ID: "backdoor_listener"}
	c.seen[dedupKey(oldConn, oldDetection)] = true
	fresh := ConnInfo{
		Proto: "tcp", LocalPort: 50000, RemoteIP: "45.9.148.99", RemotePort: 4444,
		PID: 8, State: StateEstablished,
	}

	if c.emitConnections([]ConnInfo{fresh}, func(model.Event) error { panic("NETWORK_DELIVERY_SECRET") }, true) {
		t.Fatal("panicking delivery reported success")
	}
	freshKey := dedupKey(fresh, Detection{ID: "c2_port"})
	if c.seen[freshKey] {
		t.Fatal("failed delivery committed a fresh key")
	}
	if c.seen[dedupKey(oldConn, oldDetection)] {
		t.Fatal("complete observation pass kept an absent key after a failed delivery")
	}
}

func TestEmitConnectionsPartialRetainsAbsenceState(t *testing.T) {
	c := newTestCollector()
	oldConn := ConnInfo{Proto: "tcp", LocalPort: 1337, PID: 7, State: StateListen, Comm: "nc"}
	oldDetection := Detection{ID: "backdoor_listener"}
	c.seen[dedupKey(oldConn, oldDetection)] = true
	fresh := ConnInfo{Proto: "tcp", LocalPort: 4444, PID: 8, State: StateListen, Comm: "nc"}
	var events []model.Event

	if !c.emitConnections([]ConnInfo{fresh}, func(event model.Event) error { events = append(events, event); return nil }, false) {
		t.Fatal("healthy partial delivery failed")
	}
	if len(events) != 1 || !c.seen[dedupKey(oldConn, oldDetection)] {
		t.Fatalf("partial result did not report fresh fact and retain old state: events=%d seen=%v", len(events), c.seen)
	}
}

func TestReliablePartialKeepsOnlyListeners(t *testing.T) {
	listener := ConnInfo{State: StateListen, LocalPort: 22}
	outbound := ConnInfo{State: StateEstablished, RemoteIP: "45.9.148.99"}
	got := networkReliablePartial([]ConnInfo{outbound, listener})
	if len(got) != 1 || got[0] != listener {
		t.Fatalf("reliable partial = %+v, want listener only", got)
	}
}

func TestEventSanitizesProcMetadata(t *testing.T) {
	c := newTestCollector()
	secret := "PROC_META_SECRET"
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 50000, RemoteIP: "45.9.148.99", RemotePort: 4444,
		State: StateEstablished, PID: 9, Comm: "bash\n" + secret, Exe: "/bin/bash\x00" + secret,
	}
	event := c.event(conn, Detection{ID: "c2_port", AttackType: "c2", Weight: 88})
	if strings.Contains(event.Message, "\n") || strings.Contains(event.Entities["process"], "\n") || strings.Contains(event.Entities["file"], "\x00") {
		t.Fatalf("control bytes survived metadata sanitization: %#v", event)
	}
}

// boundTestDetection is the single rule every boundTestBeacons conn fires.
var boundTestDetection = Detection{ID: "c2_port"}

// boundTestBeacons returns n established outbound beacons to a known C2 port,
// each owned by a distinct pid starting at firstPID, so every conn fires exactly
// one c2_port detection with its own dedup key.
func boundTestBeacons(firstPID, n int) []ConnInfo {
	conns := make([]ConnInfo, n)
	for i := range conns {
		conns[i] = ConnInfo{
			Proto: "tcp", LocalPort: 50000, RemoteIP: "45.9.148.99", RemotePort: 4444,
			State: StateEstablished, PID: firstPID + i,
		}
	}
	return conns
}

// networkPanicHandler is a slog handler whose every record panics, standing in
// for a broken diagnostic sink.
type networkPanicHandler struct{}

func (networkPanicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (networkPanicHandler) Handle(context.Context, slog.Record) error { panic("NETWORK_LOG_SECRET") }
func (h networkPanicHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h networkPanicHandler) WithGroup(string) slog.Handler           { return h }

// TestEmitConnectionsIncompleteSeenStaysBounded is the D-15 regression: a
// persistently incomplete census that keeps observing fresh detections (closed
// sockets are never re-observed) must not grow the de-dup table past
// maxSeenKeys, while every fresh detection is still reported exactly once and
// every key observed in the current scan survives the bound.
func TestEmitConnectionsIncompleteSeenStaysBounded(t *testing.T) {
	c := newTestCollector()
	const batch = 4096
	rounds := maxSeenKeys/batch + 3 // cumulative distinct keys well past the bound
	for r := 0; r < rounds; r++ {
		conns := boundTestBeacons(1+r*batch, batch)
		emitted := 0
		if !c.emitConnections(conns, func(model.Event) error { emitted++; return nil }, false) {
			t.Fatalf("round %d: healthy incomplete delivery failed", r)
		}
		if emitted != batch {
			t.Fatalf("round %d: emitted %d fresh detections, want %d", r, emitted, batch)
		}
		if len(c.seen) > maxSeenKeys {
			t.Fatalf("round %d: seen holds %d keys, bound is %d", r, len(c.seen), maxSeenKeys)
		}
		for _, conn := range conns {
			if !c.seen[dedupKey(conn, boundTestDetection)] {
				t.Fatalf("round %d: key observed in this scan was dropped", r)
			}
		}
	}
}

// TestEmitConnectionsIncompleteBoundDropsOnlyUnobserved pins the over-bound
// policy at its exact edge: at the bound an incomplete scan still retains absence
// state as before; one key past it keeps only the keys observed in that scan
// without re-emitting them; and a dropped detection seen again re-alerts once (a
// duplicate, never a miss). A panicking log sink must not disturb any of it.
func TestEmitConnectionsIncompleteBoundDropsOnlyUnobserved(t *testing.T) {
	c := New(Config{}, slog.New(networkPanicHandler{}))
	stale := boundTestBeacons(1, maxSeenKeys)
	for _, conn := range stale {
		c.seen[dedupKey(conn, boundTestDetection)] = true
	}
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitConnections(nil, emit, false) {
		t.Fatal("empty incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != maxSeenKeys {
		t.Fatalf("at the bound: emitted=%d seen=%d, want 0 and %d (absence state retained)", emitted, len(c.seen), maxSeenKeys)
	}

	keep := stale[0]
	fresh := boundTestBeacons(maxSeenKeys+1, 1)[0]
	if !c.emitConnections([]ConnInfo{keep, fresh}, emit, false) {
		t.Fatal("over-bound incomplete scan failed despite a panicking log sink")
	}
	if emitted != 1 {
		t.Fatalf("over-bound scan emitted %d, want only the fresh detection", emitted)
	}
	if len(c.seen) != 2 || !c.seen[dedupKey(keep, boundTestDetection)] || !c.seen[dedupKey(fresh, boundTestDetection)] {
		t.Fatalf("over-bound scan left %d keys, want exactly the 2 observed in it", len(c.seen))
	}

	emitted = 0
	if !c.emitConnections([]ConnInfo{stale[1], keep, fresh}, emit, false) {
		t.Fatal("post-bound incomplete scan failed")
	}
	if emitted != 1 || !c.seen[dedupKey(stale[1], boundTestDetection)] {
		t.Fatalf("dropped detection seen again: emitted=%d, want exactly 1 re-alert", emitted)
	}
}

// TestEmitConnectionsIncompleteLiveSetAboveBoundIsNotReemitted characterizes why
// the bound drops only unobserved keys instead of clearing the table: when the
// live detection set alone exceeds maxSeenKeys, a clear-all policy would re-emit
// the whole live set on every incomplete tick. Observed keys must instead stay
// committed, so the next identical scan is silent.
func TestEmitConnectionsIncompleteLiveSetAboveBoundIsNotReemitted(t *testing.T) {
	c := newTestCollector()
	live := boundTestBeacons(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitConnections(live, emit, false) || emitted != len(live) {
		t.Fatalf("first incomplete scan emitted %d, want %d", emitted, len(live))
	}
	emitted = 0
	if !c.emitConnections(live, emit, false) {
		t.Fatal("second incomplete scan failed")
	}
	if emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("second identical incomplete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
}

// TestEmitConnectionsCompleteSnapshotUnaffectedByBound pins that the bound only
// governs incomplete scans: a complete census keeps every live key even above
// maxSeenKeys, stays silent on a repeat, and still prunes absent keys.
func TestEmitConnectionsCompleteSnapshotUnaffectedByBound(t *testing.T) {
	c := newTestCollector()
	live := boundTestBeacons(1, maxSeenKeys+64)
	emitted := 0
	emit := func(model.Event) error { emitted++; return nil }

	if !c.emitConnections(live, emit, true) || emitted != len(live) || len(c.seen) != len(live) {
		t.Fatalf("complete scan: emitted=%d seen=%d, want %d both", emitted, len(c.seen), len(live))
	}
	emitted = 0
	if !c.emitConnections(live, emit, true) || emitted != 0 || len(c.seen) != len(live) {
		t.Fatalf("repeat complete scan: emitted=%d seen=%d, want 0 and %d", emitted, len(c.seen), len(live))
	}
	if !c.emitConnections(live[:10], emit, true) || emitted != 0 || len(c.seen) != 10 {
		t.Fatalf("shrunk complete scan: emitted=%d seen=%d, want 0 and 10", emitted, len(c.seen))
	}
}
