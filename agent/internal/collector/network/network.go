// Package network implements host network-connection monitoring. On a periodic
// tick it snapshots every socket under procfs (/proc/net/{tcp,tcp6,udp,udp6}),
// attributes each to its owning process via the socket-inode -> pid map, runs a
// rule catalog over each connection (outbound C2 ports, cryptomining pool
// endpoints, a shell/interpreter holding an established outbound socket, a web
// server reaching out, suspicious backdoor listeners) and emits a network event
// per newly-detected threat. Detections are de-duplicated so a long-lived beacon
// alerts once, not on every tick.
//
// The package is split so the detection and the procfs I/O stay independently
// testable, mirroring the process/FIM/webshell layout:
//   - network.go  public types, the Run loop, de-duplication and event shaping
//   - rules.go    the rule catalog: classify(conn, listeners) []Detection
//   - netfs.go    the reader: snapshot(procRoot) ([]ConnInfo, error)
//
// snapshot degrades to an empty result on a host without procfs (e.g. a Windows
// developer box), so the whole agent compiles and runs everywhere while doing
// real work only on the Linux target.
//
// Correlation: each event carries the owning process's pid and exe (as the
// "file" entity) so the center-side attack-chain correlator stitches network
// beacons to the process/webshell signals that share the same binary, and the
// remote IP (as the "ip" entity) so beacons to one C2 group together and tie to
// ssh/weblog signals from the same address. The attack_type values emitted here
// (c2, cryptominer, reverse_shell, backdoor, web_rce) all already resolve in the
// center's ATT&CK tacticLookup, so no center change is needed to place these
// events on the kill chain.
package network

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// Severity band thresholds on a Detection.Weight (0-100). They are the single
// source of truth mapping a rule's weight onto model.Severity.
const (
	scoreMedium   = 40
	scoreHigh     = 70
	scoreCritical = 90
)

// Collector defaults.
const (
	defaultScanInterval = 30 * time.Second
	defaultProcRoot     = "/proc"
	// maxEvidenceLen caps a rule's evidence snippet (runes).
	maxEvidenceLen = 160
	// maxSeenKeys bounds the de-dup table across scans that cannot authorize
	// absence pruning. An incomplete census retains every committed key, so a
	// persistently incomplete /proc/net would otherwise grow the table forever
	// with keys of long-closed sockets. Detections are rare (a clean host holds
	// none; a compromised or proxy-heavy one, at most a few thousand live
	// endpoint/pid keys), so 16,384 leaves >10x headroom over a realistic live
	// set. Each key is <= ~80 bytes, so with map overhead the table stays near
	// 2 MiB, and the per-scan alive map preallocated from it stays bounded too.
	maxSeenKeys = 1 << 14
)

// Canonical TCP connection states. netfs.go maps the hex st code in /proc/net/*
// onto exactly these strings; rules.go and this file compare against them. UDP
// rows and unknown codes carry an empty State. Keeping the names here makes the
// reader (which sets them) and the rules (which read them) agree by construction.
const (
	StateEstablished = "ESTABLISHED"
	StateSynSent     = "SYN_SENT"
	StateSynRecv     = "SYN_RECV"
	StateFinWait1    = "FIN_WAIT1"
	StateFinWait2    = "FIN_WAIT2"
	StateTimeWait    = "TIME_WAIT"
	StateClose       = "CLOSE"
	StateCloseWait   = "CLOSE_WAIT"
	StateLastAck     = "LAST_ACK"
	StateListen      = "LISTEN"
	StateClosing     = "CLOSING"
)

// ConnInfo is a point-in-time snapshot of one socket, assembled from a
// /proc/net/* row joined to its owning process via the socket inode. Fields that
// could not be resolved (e.g. an unattributable inode) are left zero/empty
// rather than failing the whole snapshot.
type ConnInfo struct {
	Proto      string // "tcp", "tcp6", "udp" or "udp6"
	LocalIP    string // parsed local address (dotted-quad or colon IPv6)
	LocalPort  int    // local port
	RemoteIP   string // parsed remote address; "0.0.0.0"/"::" for a listener
	RemotePort int    // remote port; 0 for a listener
	State      string // one of the State* constants; "" for UDP/unknown
	Inode      int64  // socket inode (join key to the owning process)
	UID        int    // socket owner uid (from the /proc/net/* row)
	PID        int    // owning pid (0 if the inode could not be attributed)
	Comm       string // owning process short name ("" if unknown)
	Exe        string // owning process resolved exe path ("" if unknown)
}

// Detection is one triggered network-security rule.
type Detection struct {
	ID         string // stable rule id, e.g. "c2_port"
	AttackType string // model attack_type, e.g. "c2"
	Desc       string // short human description
	Weight     int    // 0-100, drives the event Score and severity band
	Evidence   string // short single-line snippet
}

// Config controls the network collector.
type Config struct {
	// ScanInterval is the re-snapshot cadence; <= 0 defaults to 30s.
	ScanInterval time.Duration
	// ProcRoot is the procfs mount to read; "" defaults to "/proc". It is
	// injectable so tests can point the collector at a fixture tree.
	ProcRoot string
}

// Collector snapshots the socket table on a ticker and emits network events on
// detection. It is single-goroutine (Run drives the only loop), so its de-dup
// state needs no locking.
type Collector struct {
	cfg  Config
	log  *slog.Logger
	seen map[string]bool // de-dup key -> already alerted (pruned as sockets close; bounded by maxSeenKeys)
}

// New builds a network collector, applying defaults.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = defaultProcRoot
	}
	return &Collector{cfg: cfg, log: log, seen: make(map[string]bool)}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "network" }

// Run scans immediately (so an already-open beacon is caught at startup) then on
// every tick until ctx is cancelled. A snapshot error is logged and the loop
// continues — a transient procfs read hiccup must not take the collector down.
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	c.scan(emit)
	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			c.scan(emit)
		}
	}
}

// scan takes one socket-table snapshot, classifies every connection, and emits
// an event for each detection not already reported. De-dup keys for connections
// that have since closed are pruned so a later reconnect re-alerts.
func (c *Collector) scan(emit collector.Emit) {
	conns, status, err := snapshotComplete(c.cfg.ProcRoot)
	if err != nil {
		c.safeLogSnapshotFailure()
		return
	}
	if !status.complete {
		c.safeLogSnapshotIncomplete()
	}
	if !status.tablesComplete {
		conns = networkReliablePartial(conns)
	}
	c.emitConnections(conns, emit, status.complete)
}

// networkReliablePartial retains only direct listener facts when the global
// census is incomplete. Outbound classification depends on the complete set of
// listening ports and could otherwise turn a missed listener row into a false
// beacon. An observed listener remains a reliable positive fact by itself.
func networkReliablePartial(conns []ConnInfo) []ConnInfo {
	partial := make([]ConnInfo, 0, len(conns))
	for _, conn := range conns {
		if conn.State == StateListen {
			partial = append(partial, conn)
		}
	}
	return partial
}

// emitConnections reports positive facts from a partial socket snapshot but
// only authorizes absence pruning when every socket table was read and parsed.
// A dedup key is committed only after the pipeline accepts its event. After
// the first rejection the pass stops emitting but still classifies every
// connection, so the observed set stays complete and the pruning and bound
// below run exactly as on a fully delivered pass; unsent keys stay uncommitted
// and are retried next scan. Across incomplete scans the table is bounded by
// maxSeenKeys: past it, keys not observed in this scan are dropped, exactly as
// a complete scan would.
func (c *Collector) emitConnections(conns []ConnInfo, emit collector.Emit, prune bool) bool {
	listeners := listenPorts(conns)
	alive := make(map[string]bool, len(c.seen))
	delivered := true
	for _, conn := range conns {
		for _, d := range classify(conn, listeners) {
			key := dedupKey(conn, d)
			alive[key] = true
			if !delivered || c.seen[key] {
				continue
			}
			if !emitNetworkEvent(emit, c.event(conn, d)) {
				c.safeLogEmitFailure()
				delivered = false
				continue
			}
			c.seen[key] = true
		}
	}
	if prune {
		c.dropUnobserved(alive)
	} else if len(c.seen) > maxSeenKeys {
		// An incomplete census cannot prove absence, so stale keys normally
		// survive it. Past the bound, fall back to the complete-scan rule: keep
		// every key observed in this scan and drop the rest. Dropping a key can
		// only re-alert it later (a duplicate), never suppress a detection, and a
		// still-observed key is never re-emitted, so a live set above the bound
		// cannot turn into a per-tick alert storm that floods the shared buffer.
		if c.dropUnobserved(alive) > 0 {
			c.safeLogSeenBounded()
		}
	}
	return delivered
}

// dropUnobserved deletes every de-dup key not observed in the current scan and
// reports how many were removed.
func (c *Collector) dropUnobserved(alive map[string]bool) int {
	dropped := 0
	for k := range c.seen {
		if !alive[k] {
			delete(c.seen, k)
			dropped++
		}
	}
	return dropped
}

func emitNetworkEvent(emit collector.Emit, event model.Event) (ok bool) {
	if emit == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return emit(event) == nil
}

func (c *Collector) safeLogSnapshotFailure() {
	defer func() { _ = recover() }()
	c.log.Warn("network snapshot failed; state retained")
}

func (c *Collector) safeLogSnapshotIncomplete() {
	defer func() { _ = recover() }()
	c.log.Warn("network snapshot incomplete; state retained")
}

func (c *Collector) safeLogSeenBounded() {
	defer func() { _ = recover() }()
	c.log.Warn("network dedup state reached bound on incomplete snapshot; unobserved keys dropped")
}

func (c *Collector) safeLogEmitFailure() {
	defer func() { _ = recover() }()
	c.log.Error("network event delivery failed; will retry")
}

// listenPorts collects the set of local TCP LISTEN ports in a snapshot. Rules
// use it to tell an inbound connection to a legitimate local service (whose
// local port is a known listener) from a genuinely outbound socket.
func listenPorts(conns []ConnInfo) map[int]bool {
	m := make(map[int]bool)
	for _, c := range conns {
		if c.State == StateListen {
			m[c.LocalPort] = true
		}
	}
	return m
}

// dedupKey identifies "the same detection on the same socket". For a listener it
// keys on the local port (two backdoor listeners are distinct); for any other
// state it keys on the remote endpoint so a beacon reconnecting on a fresh
// ephemeral local port collapses to a single alert. The pid folds in so a reused
// inode under a different process re-alerts.
func dedupKey(c ConnInfo, d Detection) string {
	if c.State == StateListen {
		return c.Proto + "|listen|" + strconv.Itoa(c.LocalPort) + "|" + strconv.Itoa(c.PID) + "|" + d.ID
	}
	return c.Proto + "|" + c.RemoteIP + "|" + strconv.Itoa(c.RemotePort) + "|" + strconv.Itoa(c.PID) + "|" + d.ID
}

// event shapes a Detection on a connection into a model.Event. The owning exe
// (when known) is carried as the "file" entity and the remote IP as the "ip"
// entity so the center-side attack-chain correlator can stitch this beacon to
// process/webshell signals sharing the binary and to ssh/weblog signals sharing
// the address.
func (c *Collector) event(conn ConnInfo, d Detection) model.Event {
	comm := networkCleanMetadata(conn.Comm, 64)
	exe := networkEvidencePath(conn.Exe)
	data := map[string]any{
		"attack_type": d.AttackType,
		"rule":        d.ID,
		"proto":       conn.Proto,
		"local_ip":    conn.LocalIP,
		"local_port":  conn.LocalPort,
		"remote_ip":   conn.RemoteIP,
		"remote_port": conn.RemotePort,
		"uid":         conn.UID,
	}
	if conn.State != "" {
		data["state"] = conn.State
	}
	if conn.PID > 0 {
		data["pid"] = conn.PID
	}
	if comm != "" {
		data["comm"] = comm
	}
	if exe != "" {
		data["exe"] = exe
	}
	if d.Evidence != "" {
		data["evidence"] = truncate(d.Evidence, maxEvidenceLen)
	}

	entities := map[string]string{
		"user": strconv.Itoa(conn.UID),
	}
	if conn.State != StateListen && isRealRemote(conn.RemoteIP) {
		entities["ip"] = conn.RemoteIP
	}
	if conn.PID > 0 {
		entities["pid"] = strconv.Itoa(conn.PID)
	}
	if comm != "" {
		entities["process"] = comm
	}
	if exe != "" {
		entities["file"] = exe
	}

	return model.Event{
		Type:     model.EventNetwork,
		Severity: severityFor(d.Weight),
		Score:    d.Weight,
		Title:    titleFor(d.AttackType),
		Message: fmt.Sprintf("%s %s:%d -> %s:%d (%s, pid %s/%s, uid %d): %s",
			conn.Proto, nonEmpty(conn.LocalIP, "?"), conn.LocalPort,
			nonEmpty(conn.RemoteIP, "?"), conn.RemotePort,
			nonEmpty(conn.State, "-"), pidLabel(conn.PID), nonEmpty(comm, "?"),
			conn.UID, d.Desc),
		TraceKey: traceKey(conn),
		Entities: entities,
		Data:     data,
	}
}

// severityFor maps a rule weight onto the shared severity enum.
func severityFor(weight int) model.Severity {
	switch {
	case weight >= scoreCritical:
		return model.SevCritical
	case weight >= scoreHigh:
		return model.SevHigh
	case weight >= scoreMedium:
		return model.SevMedium
	default:
		return model.SevLow
	}
}

// titleFor gives a stable, human title per attack type, with a generic fallback.
func titleFor(attackType string) string {
	switch attackType {
	case "c2":
		return "Suspicious outbound C2 connection"
	case "cryptominer":
		return "Cryptomining pool connection"
	case "reverse_shell":
		return "Reverse shell network connection"
	case "backdoor":
		return "Suspicious listening port (possible backdoor)"
	case "web_rce":
		return "Web server made a suspicious outbound connection"
	default:
		return "Suspicious network connection"
	}
}

// traceKey ties events on the same process/binary together. A stable exe path is
// preferred (correlates with the process collector, which keys on exe too);
// otherwise the remote address, so repeated beacons to one C2 share a trace.
func traceKey(c ConnInfo) string {
	if exe := networkEvidencePath(c.Exe); exe != "" {
		return exe
	}
	if c.RemoteIP != "" {
		return "conn:" + c.RemoteIP
	}
	return "conn:" + strconv.Itoa(c.LocalPort)
}

// networkCleanMetadata keeps a process name single-line and bounded before it
// reaches logs, entities or structured event data. Kernel comm is short but
// process-chosen (prctl), so every Unicode control character is dropped — C1
// controls such as U+0085 included — and surrounding whitespace is trimmed after
// the drop so a control byte cannot shield an edge space. The Center's evidence
// contract rejects both. Executable paths use networkEvidencePath instead.
func networkCleanMetadata(value string, maxRunes int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	return truncate(strings.TrimSpace(value), maxRunes)
}

// isRealRemote reports whether ip is a routable remote worth using as a
// correlation token — excluding the unspecified/loopback/link-local addresses
// that carry no cross-host meaning. It delegates to the same ruleRoutableRemote
// predicate the detection rules use, so the entity ("ip") layer and the rule
// catalog agree by construction (no hand-synced duplicate to drift). Unlike the
// genuinely cross-package classifyReserved copies, both live in this package, so
// a single source of truth is preferable to a duplicate.
func isRealRemote(ip string) bool {
	return ruleRoutableRemote(ip)
}

// pidLabel renders a pid for the message, or "?" when unattributed.
func pidLabel(pid int) string {
	if pid <= 0 {
		return "?"
	}
	return strconv.Itoa(pid)
}

// nonEmpty returns s, or def when s is empty.
func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
