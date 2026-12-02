//go:build linux

package hostaction

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	processLedgerFileName   = ".hostaction-process-ledger.db"
	processLedgerBucketName = "process_requests_v1"
	processLedgerCommitted  = "committed"
	processLedgerSucceeded  = "succeeded"
	processLedgerStale      = "stale_or_unsafe"
	processLedgerFailed     = "failed"
	processLedgerUnknown    = "execution_unknown"
	maxProcStatBytes        = 16 << 10
	maxProcStatusBytes      = 64 << 10
	maxProcCgroupBytes      = 64 << 10
	maxProcessAncestors     = 256
	maxProcessGracePeriod   = 30 * time.Second
	maxAllowedCgroups       = 128
	maxCgroupPathBytes      = 512
)

type processLedgerRecord struct {
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	UpdatedUnix int64  `json:"updated_unix"`
}

type processLedger struct {
	db     *bolt.DB
	anchor *os.File
}

type processIdentity struct {
	pid        int
	ppid       int
	startTicks uint64
	uid        uint32
	exeDevice  uint64
	exeInode   uint64
}

type ProcessExecutor struct {
	mu                sync.Mutex
	policy            Policy
	procPath          string
	procFD            int
	cgroupPath        string
	cgroupFD          int
	statePath         string
	stateFD           int
	bootID            string
	gracePeriod       time.Duration
	requireDescendant bool
	allowedCgroups    map[string]struct{}
	protectedCgroups  map[string]struct{}
	ledger            *processLedger
	closed            bool
}

func OpenProcessExecutor(cfg ProcessExecutorConfig) (*ProcessExecutor, error) {
	productionMode := !cfg.RequireDescendant
	if cfg.Policy.AgentPID != os.Getpid() || cfg.GracePeriod <= 0 || cfg.GracePeriod > maxProcessGracePeriod ||
		(productionMode && (len(cfg.AllowedCgroups) == 0 || len(cfg.AllowedCgroups) > maxAllowedCgroups)) ||
		len(cfg.ProtectedCgroups) > maxAllowedCgroups ||
		(!productionMode && (len(cfg.AllowedCgroups) != 0 || len(cfg.ProtectedCgroups) != 0)) {
		return nil, ErrExecutorUnavailable
	}
	procPath, ok := canonicalDirectory(cfg.ProcRoot)
	if !ok {
		return nil, ErrExecutorUnavailable
	}
	statePath, ok := canonicalDirectory(cfg.StateDir)
	if !ok || pathsOverlap(procPath, statePath) {
		return nil, ErrExecutorUnavailable
	}
	procFD, err := openPinnedDirectory(procPath)
	if err != nil || !isProcFilesystem(procFD) {
		if procFD >= 0 {
			_ = unix.Close(procFD)
		}
		return nil, ErrExecutorUnavailable
	}
	stateFD, err := openPinnedDirectory(statePath)
	if err != nil || !privateOwnedDirectory(stateFD) {
		_ = unix.Close(procFD)
		if stateFD >= 0 {
			_ = unix.Close(stateFD)
		}
		return nil, ErrExecutorUnavailable
	}
	executor := &ProcessExecutor{
		policy: clonePolicy(cfg.Policy), procPath: procPath, procFD: procFD,
		statePath: statePath, stateFD: stateFD, gracePeriod: cfg.GracePeriod,
		requireDescendant: cfg.RequireDescendant, cgroupFD: -1,
	}
	fail := func() (*ProcessExecutor, error) {
		_ = executor.Close()
		return nil, ErrExecutorUnavailable
	}
	if !directoryUnchanged(procPath, procFD) || !directoryUnchanged(statePath, stateFD) {
		return fail()
	}
	bootID, err := readBootID(procFD)
	if err != nil {
		return fail()
	}
	executor.bootID = bootID
	if err := executor.protectLocalSupervisionChain(); err != nil {
		return fail()
	}
	if productionMode {
		cgroupPath, valid := canonicalDirectory(cfg.CgroupRoot)
		if !valid {
			return fail()
		}
		cgroupFD, openErr := openPinnedDirectory(cgroupPath)
		if openErr != nil || !isCgroup2Filesystem(cgroupFD) {
			if cgroupFD >= 0 {
				_ = unix.Close(cgroupFD)
			}
			return fail()
		}
		executor.cgroupPath, executor.cgroupFD = cgroupPath, cgroupFD
		executor.allowedCgroups = make(map[string]struct{}, len(cfg.AllowedCgroups))
		executor.protectedCgroups = make(map[string]struct{}, len(cfg.ProtectedCgroups))
		agentCgroup, readErr := readProcessCgroup(executor.procFD, os.Getpid())
		if readErr != nil {
			return fail()
		}
		for _, allowed := range cfg.AllowedCgroups {
			if !validCgroupPath(allowed) || allowed == "/" || builtInProtectedCgroup(allowed) || allowed == agentCgroup {
				return fail()
			}
			if _, duplicate := executor.allowedCgroups[allowed]; duplicate {
				return fail()
			}
			executor.allowedCgroups[allowed] = struct{}{}
		}
		for _, protected := range cfg.ProtectedCgroups {
			if !validCgroupPath(protected) {
				return fail()
			}
			if _, duplicate := executor.protectedCgroups[protected]; duplicate {
				return fail()
			}
			if _, allowed := executor.allowedCgroups[protected]; allowed {
				return fail()
			}
			executor.protectedCgroups[protected] = struct{}{}
		}
	}
	ledger, err := openProcessLedger(stateFD)
	if err != nil {
		return fail()
	}
	executor.ledger = ledger
	return executor, nil
}

func (e *ProcessExecutor) DryRun(req ProcessRequest) ProcessResult {
	return e.dryRun(req)
}

func (e *ProcessExecutor) dryRun(req ProcessRequest) (result ProcessResult) {
	result = ProcessResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = ProcessResult{RequestID: req.RequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || ValidateProcessRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || !e.localAuthorityUnchanged() {
		result.Outcome = OutcomeFailed
		return result
	}
	pidfd, _, outcome := e.openVerifiedPIDFD(req)
	if pidfd >= 0 {
		_ = unix.Close(pidfd)
	}
	result.Outcome = outcome
	if outcome == OutcomeSucceeded {
		result.Outcome = OutcomeReady
	}
	return result
}

func (e *ProcessExecutor) Execute(req ProcessRequest) ProcessResult {
	return e.execute(req)
}

func (e *ProcessExecutor) execute(req ProcessRequest) (result ProcessResult) {
	result = ProcessResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	actionCommitted := false
	defer func() {
		if recover() != nil {
			outcome := OutcomeFailed
			if actionCommitted {
				outcome = OutcomeExecutionUnknown
			}
			result = ProcessResult{RequestID: req.RequestID, Outcome: outcome}
		}
	}()
	if e == nil || ValidateProcessRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !e.localAuthorityUnchanged() {
		result.Outcome = OutcomeFailed
		return result
	}
	fingerprint := processRequestFingerprint(req)
	record, found, err := e.ledger.get(req.RequestID)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	if found {
		if record.Fingerprint != fingerprint {
			return result
		}
		result.Replayed = true
		switch record.State {
		case processLedgerSucceeded:
			result.Outcome = OutcomeSucceeded
		case processLedgerStale:
			result.Outcome = OutcomeStaleOrUnsafe
		case processLedgerFailed:
			result.Outcome = OutcomeFailed
		case processLedgerCommitted, processLedgerUnknown:
			result.Outcome = OutcomeExecutionUnknown
			if record.State == processLedgerCommitted {
				record.State = processLedgerUnknown
				record.UpdatedUnix = time.Now().Unix()
				_ = e.ledger.put(req.RequestID, record)
			}
		default:
			result.Outcome = OutcomeFailed
		}
		return result
	}

	pidfd, frozenCgroup, outcome := e.openVerifiedPIDFD(req)
	if outcome != OutcomeSucceeded {
		if outcome == OutcomeStaleOrUnsafe {
			return e.storeProcessTerminal(req, fingerprint, processLedgerStale, outcome, false)
		}
		result.Outcome = outcome
		return result
	}
	defer func() { _ = unix.Close(pidfd) }()
	record = processLedgerRecord{
		Version: 1, Fingerprint: fingerprint, State: processLedgerCommitted, UpdatedUnix: time.Now().Unix(),
	}
	if e.ledger.put(req.RequestID, record) != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	actionCommitted = true
	if _, err := e.verifyProcess(req, frozenCgroup); err != nil {
		return e.storeProcessTerminal(req, fingerprint, processLedgerStale, OutcomeStaleOrUnsafe, false)
	}
	if err := unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return e.storeProcessTerminal(req, fingerprint, processLedgerStale, OutcomeStaleOrUnsafe, false)
		}
		return e.storeProcessTerminal(req, fingerprint, processLedgerFailed, OutcomeFailed, false)
	}
	exited, err := waitPIDFD(pidfd, e.gracePeriod)
	if err != nil {
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	}
	if exited {
		return e.storeProcessTerminal(req, fingerprint, processLedgerSucceeded, OutcomeSucceeded, false)
	}
	if !req.Escalate {
		return e.storeProcessTerminal(req, fingerprint, processLedgerFailed, OutcomeFailed, false)
	}
	if !e.localAuthorityUnchanged() {
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	}
	if _, err := e.verifyProcess(req, frozenCgroup); err != nil {
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	}
	if exited, err = pidfdExited(pidfd); err != nil {
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	} else if exited {
		return e.storeProcessTerminal(req, fingerprint, processLedgerSucceeded, OutcomeSucceeded, false)
	}
	if err := unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return e.storeProcessTerminal(req, fingerprint, processLedgerSucceeded, OutcomeSucceeded, false)
		}
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	}
	exited, err = waitPIDFD(pidfd, e.gracePeriod)
	if err != nil {
		return e.storeProcessTerminal(req, fingerprint, processLedgerUnknown, OutcomeExecutionUnknown, false)
	}
	if !exited {
		return e.storeProcessTerminal(req, fingerprint, processLedgerFailed, OutcomeFailed, false)
	}
	return e.storeProcessTerminal(req, fingerprint, processLedgerSucceeded, OutcomeSucceeded, false)
}

func (e *ProcessExecutor) storeProcessTerminal(req ProcessRequest, fingerprint, state, outcome string, replay bool) ProcessResult {
	record := processLedgerRecord{
		Version: 1, Fingerprint: fingerprint, State: state, UpdatedUnix: time.Now().Unix(),
	}
	if e.ledger.put(req.RequestID, record) != nil {
		return ProcessResult{RequestID: req.RequestID, Outcome: OutcomeExecutionUnknown, Replayed: replay}
	}
	return ProcessResult{RequestID: req.RequestID, Outcome: outcome, Replayed: replay}
}

func (e *ProcessExecutor) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	var failed bool
	if e.ledger != nil && e.ledger.close() != nil {
		failed = true
	}
	if e.procFD >= 0 && unix.Close(e.procFD) != nil {
		failed = true
	}
	if e.cgroupFD >= 0 && unix.Close(e.cgroupFD) != nil {
		failed = true
	}
	if e.stateFD >= 0 && unix.Close(e.stateFD) != nil {
		failed = true
	}
	e.procFD, e.cgroupFD, e.stateFD = -1, -1, -1
	if failed {
		return ErrExecutorUnavailable
	}
	return nil
}

func (e *ProcessExecutor) localAuthorityUnchanged() bool {
	valid := directoryUnchanged(e.procPath, e.procFD) && isProcFilesystem(e.procFD) &&
		directoryUnchanged(e.statePath, e.stateFD) && privateOwnedDirectory(e.stateFD)
	if e.cgroupFD >= 0 {
		valid = valid && directoryUnchanged(e.cgroupPath, e.cgroupFD) && isCgroup2Filesystem(e.cgroupFD)
	}
	return valid
}

func (e *ProcessExecutor) protectLocalSupervisionChain() error {
	if e.policy.ProtectedPIDs == nil {
		e.policy.ProtectedPIDs = make(map[int]struct{})
	}
	current := os.Getpid()
	e.policy.ProtectedPIDs[current] = struct{}{}
	for count := 0; count < maxProcessAncestors; count++ {
		identity, err := readProcessIdentity(e.procFD, current)
		if err != nil {
			return ErrExecutorUnavailable
		}
		if identity.ppid <= 1 {
			return nil
		}
		e.policy.ProtectedPIDs[identity.ppid] = struct{}{}
		current = identity.ppid
	}
	return ErrExecutorUnavailable
}

func (e *ProcessExecutor) openVerifiedPIDFD(req ProcessRequest) (int, string, string) {
	frozenCgroup, err := e.verifyProcess(req, "")
	if err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return -1, "", OutcomeStaleOrUnsafe
		}
		return -1, "", OutcomeFailed
	}
	pidfd, err := unix.PidfdOpen(req.PID, 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return -1, "", OutcomeStaleOrUnsafe
		}
		return -1, "", OutcomeFailed
	}
	unix.CloseOnExec(pidfd)
	if _, err := e.verifyProcess(req, frozenCgroup); err != nil {
		_ = unix.Close(pidfd)
		if errors.Is(err, ErrUnsafeTarget) {
			return -1, "", OutcomeStaleOrUnsafe
		}
		return -1, "", OutcomeFailed
	}
	exited, err := pidfdExited(pidfd)
	if err != nil {
		_ = unix.Close(pidfd)
		return -1, "", OutcomeFailed
	}
	if exited {
		_ = unix.Close(pidfd)
		return -1, "", OutcomeStaleOrUnsafe
	}
	return pidfd, frozenCgroup, OutcomeSucceeded
}

func (e *ProcessExecutor) verifyProcess(req ProcessRequest, expectedCgroup string) (string, error) {
	if req.BootID != e.bootID || !e.localAuthorityUnchanged() {
		return "", ErrUnsafeTarget
	}
	identity, err := readProcessIdentity(e.procFD, req.PID)
	if err != nil {
		return "", err
	}
	if identity.pid != req.PID || identity.startTicks != req.ExpectedStartTicks || identity.uid != req.ExpectedUID ||
		identity.exeDevice != req.ExpectedExecutableDevice || identity.exeInode != req.ExpectedExecutableInode {
		return "", ErrUnsafeTarget
	}
	if e.requireDescendant && !isDescendantOf(e.procFD, identity.ppid, e.policy.AgentPID) {
		return "", ErrUnsafeTarget
	}
	if _, protected := e.policy.ProtectedPIDs[req.PID]; protected {
		return "", ErrUnsafeTarget
	}
	if e.requireDescendant {
		return "", nil
	}
	cgroup, err := readProcessCgroup(e.procFD, req.PID)
	if err != nil || expectedCgroup != "" && cgroup != expectedCgroup {
		return "", ErrUnsafeTarget
	}
	_, protected := e.protectedCgroups[cgroup]
	if _, allowed := e.allowedCgroups[cgroup]; !allowed || protected || builtInProtectedCgroup(cgroup) {
		return "", ErrUnsafeTarget
	}
	return cgroup, nil
}

func readProcessCgroup(procFD, pid int) (string, error) {
	pidDir, err := unix.Openat(procFD, strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", ErrUnsafeTarget
	}
	defer func() { _ = unix.Close(pidDir) }()
	data, err := readProcFile(pidDir, "cgroup", maxProcCgroupBytes)
	if err != nil {
		return "", err
	}
	line := strings.TrimSuffix(string(data), "\n")
	if strings.Contains(line, "\n") || !strings.HasPrefix(line, "0::") {
		return "", ErrUnsafeTarget
	}
	value := strings.TrimPrefix(line, "0::")
	if !validCgroupPath(value) {
		return "", ErrUnsafeTarget
	}
	return value, nil
}

func validCgroupPath(value string) bool {
	if value == "" || len(value) > maxCgroupPathBytes || !strings.HasPrefix(value, "/") ||
		path.Clean(value) != value || strings.Contains(value, "\\") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func builtInProtectedCgroup(value string) bool {
	base := path.Base(value)
	switch base {
	case "init.scope", "systemd-journald.service", "systemd-logind.service", "dbus.service",
		"ssh.service", "sshd.service", "NetworkManager.service", "systemd-networkd.service",
		"docker.service", "containerd.service", "sentineledr-agent.service", "security-agent.service":
		return true
	default:
		return false
	}
}

func readProcessIdentity(procFD, pid int) (processIdentity, error) {
	pidDir, err := unix.Openat(procFD, strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return processIdentity{}, ErrUnsafeTarget
		}
		return processIdentity{}, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(pidDir) }()
	statData, err := readProcFile(pidDir, "stat", maxProcStatBytes)
	if err != nil {
		return processIdentity{}, err
	}
	parsedPID, ppid, startTicks, ok := parseProcStatIdentity(statData)
	if !ok {
		return processIdentity{}, ErrUnsafeTarget
	}
	statusData, err := readProcFile(pidDir, "status", maxProcStatusBytes)
	if err != nil {
		return processIdentity{}, err
	}
	uid, ok := parseProcStatusUID(statusData)
	if !ok {
		return processIdentity{}, ErrUnsafeTarget
	}
	exeFD, err := unix.Openat(pidDir, "exe", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return processIdentity{}, ErrUnsafeTarget
		}
		return processIdentity{}, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(exeFD) }()
	var stat unix.Stat_t
	if unix.Fstat(exeFD, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Dev == 0 || stat.Ino == 0 {
		return processIdentity{}, ErrUnsafeTarget
	}
	return processIdentity{
		pid: parsedPID, ppid: ppid, startTicks: startTicks, uid: uid,
		exeDevice: stat.Dev, exeInode: stat.Ino,
	}, nil
}

func readProcFile(dirFD int, name string, limit int) ([]byte, error) {
	if name == "" || strings.Contains(name, "/") || limit <= 0 {
		return nil, ErrExecutorUnavailable
	}
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return nil, ErrUnsafeTarget
		}
		return nil, ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "host-action-proc")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrExecutorUnavailable
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, ErrExecutorUnavailable
	}
	return data, nil
}

func readBootID(procFD int) (string, error) {
	current, err := unix.Dup(procFD)
	if err != nil {
		return "", ErrExecutorUnavailable
	}
	unix.CloseOnExec(current)
	for _, part := range []string{"sys", "kernel", "random"} {
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return "", ErrExecutorUnavailable
		}
		current = next
	}
	defer func() { _ = unix.Close(current) }()
	data, err := readProcFile(current, "boot_id", 64)
	if err != nil {
		return "", ErrExecutorUnavailable
	}
	value := strings.TrimSpace(string(data))
	if !validUUID(value) {
		return "", ErrExecutorUnavailable
	}
	return value, nil
}

func parseProcStatIdentity(data []byte) (pid, ppid int, startTicks uint64, ok bool) {
	value := string(data)
	open := strings.IndexByte(value, '(')
	close := strings.LastIndexByte(value, ')')
	if open < 0 || close <= open {
		return 0, 0, 0, false
	}
	pid64, err := strconv.ParseInt(strings.TrimSpace(value[:open]), 10, 32)
	if err != nil || pid64 <= 1 {
		return 0, 0, 0, false
	}
	fields := strings.Fields(value[close+1:])
	if len(fields) <= 19 {
		return 0, 0, 0, false
	}
	ppid64, err := strconv.ParseInt(fields[1], 10, 32)
	if err != nil || ppid64 < 0 {
		return 0, 0, 0, false
	}
	startTicks, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil || startTicks == 0 {
		return 0, 0, 0, false
	}
	return int(pid64), int(ppid64), startTicks, true
}

func parseProcStatusUID(data []byte) (uint32, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line[len("Uid:"):])
		if len(fields) == 0 {
			return 0, false
		}
		uid, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return 0, false
		}
		return uint32(uid), true
	}
	return 0, false
}

func isDescendantOf(procFD, parent, ancestor int) bool {
	current := parent
	for count := 0; count < maxProcessAncestors; count++ {
		if current == ancestor {
			return true
		}
		if current <= 1 {
			return false
		}
		identity, err := readProcessIdentity(procFD, current)
		if err != nil || identity.ppid == current {
			return false
		}
		current = identity.ppid
	}
	return false
}

func pidfdExited(pidfd int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	_, err := unix.Poll(fds, 0)
	if err != nil {
		return false, ErrExecutorUnavailable
	}
	if fds[0].Revents&unix.POLLNVAL != 0 {
		return false, ErrExecutorUnavailable
	}
	return fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0, nil
}

func waitPIDFD(pidfd int, wait time.Duration) (bool, error) {
	deadline := time.Now().Add(wait)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return pidfdExited(pidfd)
		}
		milliseconds := int((remaining + time.Millisecond - 1) / time.Millisecond)
		fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		_, err := unix.Poll(fds, milliseconds)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || fds[0].Revents&unix.POLLNVAL != 0 {
			return false, ErrExecutorUnavailable
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return true, nil
		}
	}
}

func isProcFilesystem(fd int) bool {
	var stat unix.Statfs_t
	return unix.Fstatfs(fd, &stat) == nil && uint64(stat.Type) == uint64(unix.PROC_SUPER_MAGIC)
}

func isCgroup2Filesystem(fd int) bool {
	var stat unix.Statfs_t
	return unix.Fstatfs(fd, &stat) == nil && uint64(stat.Type) == uint64(unix.CGROUP2_SUPER_MAGIC)
}

func processRequestFingerprint(req ProcessRequest) string {
	hasher := sha256.New()
	for _, value := range []string{
		"sentineledr-host-process-request-v1", req.RequestID, req.SourceEventID, req.Action, req.BootID,
		strconv.Itoa(req.PID), strconv.FormatUint(req.ExpectedStartTicks, 10),
		strconv.FormatUint(req.ExpectedExecutableDevice, 10), strconv.FormatUint(req.ExpectedExecutableInode, 10),
		strconv.FormatUint(uint64(req.ExpectedUID), 10), strconv.FormatBool(req.Escalate),
	} {
		writeHashField(hasher, value)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func openProcessLedger(stateFD int) (*processLedger, error) {
	fd, err := unix.Openat(stateFD, processLedgerFileName, unix.O_RDWR|unix.O_CREAT|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	anchor := os.NewFile(uintptr(fd), "host-action-process-ledger-anchor")
	if anchor == nil {
		_ = unix.Close(fd)
		return nil, ErrExecutorUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 ||
		stat.Uid != uint32(os.Geteuid()) {
		_ = anchor.Close()
		return nil, ErrExecutorUnavailable
	}
	db, err := bolt.Open(fmt.Sprintf("/proc/self/fd/%d", fd), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		_ = anchor.Close()
		return nil, ErrExecutorUnavailable
	}
	ledger := &processLedger{db: db, anchor: anchor}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, createErr := tx.CreateBucketIfNotExists([]byte(processLedgerBucketName))
		return createErr
	}); err != nil {
		_ = ledger.close()
		return nil, ErrExecutorUnavailable
	}
	return ledger, nil
}

func (l *processLedger) get(requestID string) (processLedgerRecord, bool, error) {
	var record processLedgerRecord
	var found bool
	err := l.db.View(func(tx *bolt.Tx) error {
		value := tx.Bucket([]byte(processLedgerBucketName)).Get([]byte(requestID))
		if value == nil {
			return nil
		}
		found = true
		return json.Unmarshal(value, &record)
	})
	if err != nil || found && (record.Version != 1 || !validSHA256(record.Fingerprint)) {
		return processLedgerRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *processLedger) put(requestID string, record processLedgerRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > 1024 {
		return ErrExecutorUnavailable
	}
	err = l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(processLedgerBucketName))
		if bucket.Get([]byte(requestID)) == nil && bucket.Stats().KeyN >= maxLedgerEntries {
			return ErrExecutorUnavailable
		}
		if err := bucket.Put([]byte(requestID), encoded); err != nil {
			return ErrExecutorUnavailable
		}
		return nil
	})
	if err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func (l *processLedger) close() error {
	if l == nil {
		return nil
	}
	var failed bool
	if l.db != nil && l.db.Close() != nil {
		failed = true
	}
	if l.anchor != nil && l.anchor.Close() != nil {
		failed = true
	}
	if failed {
		return ErrExecutorUnavailable
	}
	return nil
}
