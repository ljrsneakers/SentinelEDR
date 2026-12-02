package network

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	netfsMaxTableBytes = 16 << 20
	netfsMaxRows       = 262144
	netfsMaxPIDs       = 1 << 20
	netfsMaxFDsPerPID  = 1 << 20
	netfsMaxCommBytes  = 256
)

// netfsProtoFile pairs a file name under <procRoot>/net with the ConnInfo.Proto
// value carried by every row that file contains.
type netfsProtoFile struct {
	name  string // file name under <procRoot>/net
	proto string // Proto stamped on rows read from it
}

// netfsProtoFiles is the fixed set of socket tables snapshot reads, in order.
var netfsProtoFiles = []netfsProtoFile{
	{"tcp", "tcp"},
	{"tcp6", "tcp6"},
	{"udp", "udp"},
	{"udp6", "udp6"},
}

// snapshot reads /proc/net/{tcp,tcp6,udp,udp6} under procRoot, attributes each
// socket to its owning process via the socket-inode -> pid map, and returns one
// ConnInfo per row. The compatibility wrapper discards the completeness bit;
// production scan uses snapshotComplete so a partial procfs census cannot
// authorize absence pruning.
func snapshot(procRoot string) ([]ConnInfo, error) {
	conns, _, err := snapshotComplete(procRoot)
	return conns, err
}

type netfsSnapshotStatus struct {
	tablesComplete bool
	complete       bool
}

// snapshotComplete returns reliable positive socket facts together with an
// explicit completeness bit. Missing procfs as a whole is a portable empty
// input; once any socket table exists, every expected table must be readable,
// bounded and structurally parseable before absence pruning is safe.
func snapshotComplete(procRoot string) ([]ConnInfo, netfsSnapshotStatus, error) {
	if procRoot == "" || !filepath.IsAbs(procRoot) || filepath.Clean(procRoot) != procRoot {
		return nil, netfsSnapshotStatus{}, fmt.Errorf("invalid proc root")
	}
	if _, err := os.Stat(filepath.Join(procRoot, "net")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if procRoot == defaultProcRoot {
				return nil, netfsSnapshotStatus{}, fmt.Errorf("proc net missing")
			}
			return nil, netfsSnapshotStatus{tablesComplete: true, complete: true}, nil
		}
		return nil, netfsSnapshotStatus{}, fmt.Errorf("open proc net: %w", err)
	}
	inodeToPID, inodeComplete := netfsInodeMapComplete(procRoot)

	// Per-snapshot process-metadata cache: a pid shared by many sockets is read
	// from procfs only once. The [2]string holds {comm, exe}.
	type procMeta struct {
		comm     string
		exe      string
		complete bool
	}
	metaCache := map[int]procMeta{}
	metaComplete := true
	meta := func(pid int) (comm, exe string) {
		if m, ok := metaCache[pid]; ok {
			return m.comm, m.exe
		}
		comm, exe, ok := netfsProcMetaComplete(procRoot, pid)
		if !ok {
			metaComplete = false
		}
		metaCache[pid] = procMeta{comm: comm, exe: exe, complete: ok}
		return comm, exe
	}

	var conns []ConnInfo
	tablesComplete := true
	for _, pf := range netfsProtoFiles {
		data, state := netfsReadBounded(filepath.Join(procRoot, "net", pf.name), netfsMaxTableBytes)
		switch state {
		case netfsReadOK:
			rows, tableComplete := netfsParseRowsComplete(data, pf.proto, inodeToPID, meta)
			tablesComplete = tablesComplete && tableComplete
			conns = append(conns, rows...)
		case netfsReadMissing:
			// An absent socket-family table is an EMPTY family, not an unreliable
			// census: /proc/net/tcp6 and /proc/net/udp6 simply do not exist on a
			// host booted with ipv6.disable=1, and a file that does not exist can
			// hide no open sockets. Treat it as a complete, empty contribution.
			// Collapsing it into "incomplete" (as a read FAILURE below is) would
			// pin every IPv4-only host to tablesComplete==false forever, so
			// networkReliablePartial would strip all ESTABLISHED/SYN_SENT rows and
			// the outbound-beacon rules (c2_port, miner_pool, reverse_shell_conn,
			// webserver_outbound) would silently never fire on such a host.
			continue
		default:
			// netfsReadFailed: truncation, a non-regular file, a permission error
			// or a bounded-size overflow. Sockets may genuinely be hidden here, so
			// absence pruning is unsafe — mark the census incomplete.
			tablesComplete = false
			continue
		}
	}
	return conns, netfsSnapshotStatus{
		tablesComplete: tablesComplete,
		complete:       tablesComplete && inodeComplete && metaComplete,
	}, nil
}

// netfsParseRows parses the bytes of one /proc/net/{tcp,tcp6,udp,udp6} file into
// ConnInfo rows stamped with proto. The header line is skipped and malformed rows
// (fewer than 10 fields, or unparseable address/uid/inode) are dropped. Each
// non-zero inode is attributed via inodeToPID; when a pid is found its comm/exe
// are resolved through meta (the per-snapshot cache).
func netfsParseRowsComplete(data []byte, proto string, inodeToPID map[int64]int, meta func(int) (comm, exe string)) ([]ConnInfo, bool) {
	var out []ConnInfo
	complete := true
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "local_address") || !strings.Contains(lines[0], "inode") {
		return nil, false
	}
	for i, line := range lines {
		if i == 0 {
			continue // header row
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if i > netfsMaxRows {
			complete = false
			break
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			complete = false
			continue
		}

		localIP, localPort, ok := netfsParseAddr(fields[1])
		if !ok {
			complete = false
			continue
		}
		remoteIP, remotePort, ok := netfsParseAddr(fields[2])
		if !ok {
			complete = false
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil || uid < 0 {
			complete = false
			continue
		}
		inode, err := strconv.ParseInt(fields[9], 10, 64)
		if err != nil || inode < 0 {
			complete = false
			continue
		}

		conn := ConnInfo{
			Proto:      proto,
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			Inode:      inode,
			UID:        uid,
		}
		// Only TCP rows carry a meaningful connection state; UDP has none.
		if proto == "tcp" || proto == "tcp6" {
			conn.State = netfsState(fields[3])
			if conn.State == "" {
				complete = false
				continue
			}
		}
		// Attribute a real inode to its owning process. Inode 0 (common on
		// TIME_WAIT and some LISTEN rows) is left unattributed: PID 0, no comm/exe.
		if inode != 0 {
			if pid, ok := inodeToPID[inode]; ok {
				conn.PID = pid
				conn.Comm, conn.Exe = meta(pid)
			}
		}
		out = append(out, conn)
	}
	return out, complete
}

// netfsParseAddr decodes a /proc/net address token of the form "<hexIP>:<hexPort>"
// into a printable IP and a decimal port. The kernel writes the address bytes in
// host (little-endian) order, so an 8-char IPv4 hex is byte-reversed and a 32-char
// IPv6 hex is reversed within each of its four 32-bit words. ok is false for a
// malformed token or an unexpected hex-IP length.
func netfsParseAddr(hexAddr string) (ip string, port int, ok bool) {
	colon := strings.IndexByte(hexAddr, ':')
	if colon < 0 {
		return "", 0, false
	}
	hexIP := hexAddr[:colon]
	hexPort := hexAddr[colon+1:]

	p, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", 0, false
	}

	switch len(hexIP) {
	case 8: // IPv4: 4 bytes, little-endian.
		b, err := hex.DecodeString(hexIP)
		if err != nil {
			return "", 0, false
		}
		return net.IPv4(b[3], b[2], b[1], b[0]).String(), int(p), true
	case 32: // IPv6: 16 bytes as 4 little-endian 32-bit words.
		src, err := hex.DecodeString(hexIP)
		if err != nil {
			return "", 0, false
		}
		buf := make([]byte, 16)
		for w := 0; w < 4; w++ {
			// Reverse each 32-bit word from host order into network order.
			buf[w*4+0] = src[w*4+3]
			buf[w*4+1] = src[w*4+2]
			buf[w*4+2] = src[w*4+1]
			buf[w*4+3] = src[w*4+0]
		}
		return net.IP(buf).String(), int(p), true
	default:
		return "", 0, false
	}
}

// netfsState maps the hex "st" code of a /proc/net/tcp* row onto a canonical
// State* string. An unknown or unparseable code yields "".
func netfsState(hexSt string) string {
	v, err := strconv.ParseUint(hexSt, 16, 8)
	if err != nil {
		return ""
	}
	switch v {
	case 0x01:
		return StateEstablished
	case 0x02:
		return StateSynSent
	case 0x03:
		return StateSynRecv
	case 0x04:
		return StateFinWait1
	case 0x05:
		return StateFinWait2
	case 0x06:
		return StateTimeWait
	case 0x07:
		return StateClose
	case 0x08:
		return StateCloseWait
	case 0x09:
		return StateLastAck
	case 0x0A:
		return StateListen
	case 0x0B:
		return StateClosing
	default:
		return ""
	}
}

// netfsInodeMap builds a socket-inode -> owning-pid index by scanning every
// numeric pid directory under procRoot and reading its open file descriptors. An
// fd whose readlink target is "socket:[<inode>]" ties that inode to the pid. All
// I/O errors are ignored: a non-root agent cannot read other users' fds and
// processes come and go mid-scan, so a partial map simply leaves some sockets
// unattributed. A missing procfs yields an empty map.
func netfsInodeMapComplete(procRoot string) (map[int64]int, bool) {
	m := map[int64]int{}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return m, false
	}
	complete := true
	pids := 0
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue // not a pid directory ("self", "net", "cpuinfo", ...)
		}
		pids++
		if pids > netfsMaxPIDs {
			return m, false
		}
		fdDir := filepath.Join(procRoot, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				complete = false
			}
			continue
		}
		if len(fds) > netfsMaxFDsPerPID {
			complete = false
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					complete = false
				}
				continue
			}
			if inode, ok := netfsSocketInode(target); ok {
				m[inode] = pid
			}
		}
	}
	return m, complete
}

// netfsSocketInode extracts the inode from an fd readlink target of the form
// "socket:[12345]". ok is false for any other link target (regular files, pipes,
// anon inodes, ...).
func netfsSocketInode(target string) (int64, bool) {
	const prefix = "socket:["
	if !strings.HasPrefix(target, prefix) || !strings.HasSuffix(target, "]") {
		return 0, false
	}
	num := target[len(prefix) : len(target)-1]
	inode, err := strconv.ParseInt(num, 10, 64)
	if err != nil {
		return 0, false
	}
	return inode, true
}

// netfsProcMeta resolves a pid's short command name and executable path from
// procfs. comm comes from /proc/<pid>/comm with trailing whitespace trimmed; exe
// from the /proc/<pid>/exe symlink with a trailing " (deleted)" marker stripped.
// Either is "" when the corresponding entry cannot be read.
func netfsProcMetaComplete(procRoot string, pid int) (comm, exe string, complete bool) {
	base := filepath.Join(procRoot, strconv.Itoa(pid))

	if data, state := netfsReadBounded(filepath.Join(base, "comm"), netfsMaxCommBytes); state == netfsReadOK {
		comm = strings.TrimRight(string(data), " \t\r\n")
		complete = true
	}
	if target, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		exe = strings.TrimSuffix(target, " (deleted)")
	}
	return comm, exe, complete
}

type netfsReadState uint8

const (
	netfsReadFailed netfsReadState = iota
	netfsReadMissing
	netfsReadOK
)

func netfsReadBounded(path string, maxBytes int64) ([]byte, netfsReadState) {
	f, ok := netfsOpenRegular(path)
	if ok == netfsReadMissing {
		return nil, netfsReadMissing
	}
	if ok != netfsReadOK {
		return nil, netfsReadFailed
	}
	defer func() { _ = f.Close() }()
	data, err := readAtMost(f, maxBytes)
	if err != nil || int64(len(data)) > maxBytes {
		return nil, netfsReadFailed
	}
	return data, netfsReadOK
}
