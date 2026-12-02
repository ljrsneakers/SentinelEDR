package process

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	procMaxProcesses    = 1 << 20
	procMaxStatBytes    = 64 << 10
	procMaxStatusBytes  = 1 << 20
	procMaxCmdlineBytes = 1 << 20
)

// procPageSize is the system page size in bytes, computed once at init.
// Used to convert RSS from pages (as reported in /proc/<pid>/stat) to KiB.
var procPageSize = os.Getpagesize()

// snapshot reads every process under procRoot (typically "/proc") into a map
// keyed by PID. On a host without procfs (os.ReadDir(procRoot) fails), it
// returns an empty map and a NIL error so the collector degrades to a no-op.
func snapshot(procRoot string) (map[int]ProcInfo, error) {
	result, _, err := snapshotComplete(procRoot)
	return result, err
}

// snapshotComplete returns parsed process facts and whether every enumerated
// PID stayed readable within budget. A PID disappearing during the scan is a
// normal race; malformed, oversized or permission-denied inputs freeze absence
// pruning while preserving other reliable positive facts.
func snapshotComplete(procRoot string) (map[int]ProcInfo, bool, error) {
	result := map[int]ProcInfo{}
	if procRoot == "" || !filepath.IsAbs(procRoot) || filepath.Clean(procRoot) != procRoot {
		return result, false, fmt.Errorf("invalid proc root")
	}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && procRoot != defaultProcRoot {
			return result, true, nil
		}
		return result, false, fmt.Errorf("read proc root: %w", err)
	}
	complete := true
	processes := 0

	for _, entry := range entries {
		name := entry.Name()
		// Only all-digit entries are PID directories; skip "self", "cpuinfo", etc.
		if !procIsAllDigits(name) {
			continue
		}
		processes++
		if processes > procMaxProcesses {
			return result, false, nil
		}
		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}

		pidDir, dirState := procOpenPIDDir(procRoot, name)
		if dirState == procReadMissing {
			continue
		}
		if dirState != procReadOK {
			complete = false
			continue
		}

		// stat is mandatory: if it can't be read or parsed, skip the whole pid.
		statData, state := procReadPIDFile(pidDir, "stat", procMaxStatBytes)
		if state == procReadMissing {
			procClosePIDDir(pidDir)
			continue
		}
		if state != procReadOK {
			procClosePIDDir(pidDir)
			complete = false
			continue
		}
		parsedPID, comm, processState, ppid, rssPages, startTicks, ok := procParseStatIdentity(statData)
		if !ok {
			procClosePIDDir(pidDir)
			complete = false
			continue
		}
		if parsedPID != pid {
			procClosePIDDir(pidDir)
			complete = false
			continue
		}

		info := ProcInfo{
			PID:        pid,
			PPID:       ppid,
			Comm:       comm,
			State:      processState,
			RSSKB:      rssPages * int64(procPageSize) / 1024,
			StartTicks: startTicks,
		}

		// status → real uid. A process may vanish mid-read; skip this field on error.
		if statusData, readState := procReadPIDFile(pidDir, "status", procMaxStatusBytes); readState == procReadOK {
			if uid, ok := procParseStatusUID(statusData); ok {
				info.UID = uid
			} else {
				complete = false
			}
		} else if readState == procReadMissing && procPIDGone(pidDir) {
			procClosePIDDir(pidDir)
			continue
		} else {
			complete = false
		}

		// cmdline → full argv. Empty for kernel threads.
		if cmdlineData, readState := procReadPIDFile(pidDir, "cmdline", procMaxCmdlineBytes); readState == procReadOK {
			info.Cmdline = procParseCmdline(cmdlineData)
		} else if readState == procReadMissing && procPIDGone(pidDir) {
			procClosePIDDir(pidDir)
			continue
		} else {
			complete = false
		}

		// exe symlink → resolved executable path; may be marked "(deleted)".
		if target, linkState := procReadPIDLink(pidDir, "exe", 4096); linkState == procReadOK {
			const deletedSuffix = " (deleted)"
			if strings.HasSuffix(target, deletedSuffix) {
				info.ExeDeleted = true
				info.Exe = strings.TrimSuffix(target, deletedSuffix)
			} else {
				info.Exe = target
			}
			if device, inode, identityState := procStatPIDExecutable(pidDir); identityState == procReadOK {
				info.ExeDevice = device
				info.ExeInode = inode
			}
		} else if info.Cmdline != "" {
			if linkState == procReadMissing && procPIDGone(pidDir) {
				procClosePIDDir(pidDir)
				continue
			}
			complete = false
		}
		procClosePIDDir(pidDir)

		result[pid] = info
	}

	return result, complete, nil
}

func procPIDGone(dir procPIDDir) bool {
	_, state := procReadPIDFile(dir, "stat", procMaxStatBytes)
	return state == procReadMissing
}

type procReadState uint8

const (
	procReadUnsafe procReadState = iota
	procReadMissing
	procReadOK
)

func procReadBounded(path string, maxBytes int64) ([]byte, procReadState) {
	f, state := procOpenRegular(path)
	if state != procReadOK {
		return nil, state
	}
	defer func() { _ = f.Close() }()
	return procReadFromHandle(f, maxBytes)
}

func procReadFromHandle(f *os.File, maxBytes int64) ([]byte, procReadState) {
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, procReadUnsafe
	}
	return data, procReadOK
}

// procIsAllDigits reports whether s is non-empty and consists only of ASCII digits.
func procIsAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// procParseStat parses the contents of /proc/<pid>/stat.
//
// The tricky part is field 2 (comm), which is wrapped in parentheses and may
// itself contain spaces and ')' characters (e.g. "12 (my )( proc) S 3 ..."),
// so comm is taken as the substring between the FIRST '(' and the LAST ')'.
//
// After the last ')', the remaining space-separated tokens map to stat fields
// starting at field 3, so field N lives at tokens[N-3]:
//
//	tokens[0]  = field 3  = state
//	tokens[1]  = field 4  = ppid
//	tokens[19] = field 22 = starttime (clock ticks since boot)
//	tokens[21] = field 24 = rss (in pages)
//
// Returns ok=false if the data can't be parsed.
func procParseStat(data []byte) (pid int, comm string, state string, ppid int, rssPages int64, ok bool) {
	pid, comm, state, ppid, rssPages, _, ok = procParseStatIdentity(data)
	return
}

func procParseStatIdentity(data []byte) (pid int, comm string, state string, ppid int, rssPages int64, startTicks uint64, ok bool) {
	s := string(data)

	openIdx := strings.IndexByte(s, '(')
	closeIdx := strings.LastIndexByte(s, ')')
	if openIdx < 0 || closeIdx < 0 || closeIdx < openIdx {
		return 0, "", "", 0, 0, 0, false
	}

	// pid is field 1, appearing before the first '('.
	pid, err := strconv.Atoi(strings.TrimSpace(s[:openIdx]))
	if err != nil {
		return 0, "", "", 0, 0, 0, false
	}

	comm = s[openIdx+1 : closeIdx]

	// Remaining fields start at field 3 (state).
	rest := strings.Fields(s[closeIdx+1:])
	if len(rest) < 22 { // need at least up to tokens[21] (field 24, rss)
		return 0, "", "", 0, 0, 0, false
	}

	state = rest[0]

	ppid, err = strconv.Atoi(rest[1])
	if err != nil {
		return 0, "", "", 0, 0, 0, false
	}

	rssPages, err = strconv.ParseInt(rest[21], 10, 64)
	if err != nil {
		return 0, "", "", 0, 0, 0, false
	}
	startTicks, err = strconv.ParseUint(rest[19], 10, 64)
	if err != nil {
		return 0, "", "", 0, 0, 0, false
	}
	// A starttime of 0 is a VALID kernel value, not a parse failure: kthreadd
	// (PID 2) and the early boot kernel threads (ksoftirqd, migration, rcu_*)
	// start at boot tick 0. Rejecting 0 here dropped every kernel thread from the
	// census AND — because the caller turns any parse miss into a snapshot-wide
	// complete=false — permanently disabled absence pruning, so exited processes'
	// dedup keys were never cleared and a later PID reuse could not re-alert. The
	// sole consumer that must avoid a 0 identity, the response_identity_v1
	// projection, already guards with StartTicks > 0, so surfacing the real 0
	// value here is safe.

	return pid, comm, state, ppid, rssPages, startTicks, true
}

func procReadBootID(procRoot string) string {
	data, state := procReadBounded(filepath.Join(procRoot, "sys", "kernel", "random", "boot_id"), 64)
	if state != procReadOK {
		return ""
	}
	value := strings.TrimSpace(string(data))
	if !procValidUUID(value) {
		return ""
	}
	return value
}

func procValidUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

// procParseStatusUID scans /proc/<pid>/status for the "Uid:" line and returns
// the FIRST integer after it (the real uid). The line is tab/space separated,
// e.g. "Uid:\t1000\t1000\t1000\t1000". Returns ok=false if not found or unparseable.
func procParseStatusUID(data []byte) (uid int, ok bool) {
	const prefix = "Uid:"
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line[len(prefix):])
		if len(fields) == 0 {
			return 0, false
		}
		uid, err := strconv.Atoi(fields[0])
		if err != nil {
			return 0, false
		}
		return uid, true
	}
	return 0, false
}

// procParseCmdline decodes /proc/<pid>/cmdline: arguments are NUL-separated,
// so NULs are replaced with spaces and any trailing separators trimmed.
// Kernel threads have an empty cmdline and yield "".
func procParseCmdline(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	s := strings.ReplaceAll(string(data), "\x00", " ")
	return strings.TrimRight(s, " \x00")
}
