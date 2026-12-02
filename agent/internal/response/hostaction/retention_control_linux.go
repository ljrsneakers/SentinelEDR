//go:build linux

package hostaction

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

const (
	retentionHoldFileName   = ".retention-evidence-holds.json"
	retentionStatusFileName = ".retention-status.json"
	maxRetentionControlFile = 1 << 20
)

type retentionHoldRegistry struct {
	Version         int      `json:"version"`
	EvidenceHoldIDs []string `json:"evidence_hold_ids"`
}

// RetentionLocalStatus is an aggregate-only local snapshot. It deliberately
// excludes request identities, paths, object names, digests and diagnostics.
type RetentionLocalStatus struct {
	Version     int   `json:"version"`
	UpdatedUnix int64 `json:"updated_unix"`
	Scanned     int   `json:"scanned"`
	Purged      int   `json:"purged"`
	Retained    int   `json:"retained"`
	Failed      int   `json:"failed"`
}

// RetentionControlSnapshot is safe for a local aggregate status command.
type RetentionControlSnapshot struct {
	EvidenceHoldCount int
	StatusAvailable   bool
	Status            RetentionLocalStatus
}

// SetRetentionEvidenceHold atomically updates the local startup-only hold
// registry while holding the existing quarantine ledger's exclusive bbolt
// lock. The operation therefore fails while the Agent or a migration tool is
// running; an operator confirmation alone cannot prove stopped state.
func SetRetentionEvidenceHold(vaultDir, requestID string, held bool) (int, error) {
	if !validUUID(requestID) {
		return 0, ErrExecutorUnavailable
	}
	path, fd, err := openRetentionControlDirectory(vaultDir)
	if err != nil {
		return 0, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	ledger, err := openExistingFileLedgerExclusive(fd)
	if err != nil {
		return 0, ErrExecutorUnavailable
	}
	count, updateErr := setRetentionEvidenceHoldAt(path, fd, requestID, held)
	closeErr := ledger.close()
	if updateErr != nil || closeErr != nil {
		return 0, ErrExecutorUnavailable
	}
	return count, nil
}

func setRetentionEvidenceHoldAt(path string, fd int, requestID string, held bool) (int, error) {
	registry, err := readRetentionHoldRegistryAt(fd, true)
	if err != nil {
		return 0, ErrExecutorUnavailable
	}
	holds := make(map[string]struct{}, len(registry.EvidenceHoldIDs)+1)
	for _, id := range registry.EvidenceHoldIDs {
		holds[id] = struct{}{}
	}
	if held {
		if len(holds) >= maxLedgerEntries {
			if _, exists := holds[requestID]; !exists {
				return 0, ErrExecutorUnavailable
			}
		}
		holds[requestID] = struct{}{}
	} else {
		delete(holds, requestID)
	}
	ids := make([]string, 0, len(holds))
	for id := range holds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	encoded, err := json.Marshal(retentionHoldRegistry{Version: 1, EvidenceHoldIDs: ids})
	if err != nil || len(encoded) > maxRetentionControlFile || !directoryUnchanged(path, fd) ||
		writeRetentionAtomicAt(fd, retentionHoldFileName, encoded) != nil || !directoryUnchanged(path, fd) {
		return 0, ErrExecutorUnavailable
	}
	return len(ids), nil
}

// ReadRetentionControlSnapshot reads only bounded local aggregate state.
func ReadRetentionControlSnapshot(vaultDir string) (RetentionControlSnapshot, error) {
	path, fd, err := openRetentionControlDirectory(vaultDir)
	if err != nil {
		return RetentionControlSnapshot{}, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	registry, err := readRetentionHoldRegistryAt(fd, true)
	if err != nil {
		return RetentionControlSnapshot{}, ErrExecutorUnavailable
	}
	status, found, err := readRetentionStatusAt(fd)
	if err != nil || !directoryUnchanged(path, fd) {
		return RetentionControlSnapshot{}, ErrExecutorUnavailable
	}
	return RetentionControlSnapshot{
		EvidenceHoldCount: len(registry.EvidenceHoldIDs), StatusAvailable: found, Status: status,
	}, nil
}

func openRetentionControlDirectory(vaultDir string) (string, int, error) {
	path, ok := canonicalDirectory(vaultDir)
	if !ok {
		return "", -1, ErrExecutorUnavailable
	}
	fd, err := openPinnedDirectory(path)
	if err != nil || !privateOwnedDirectory(fd) || !directoryUnchanged(path, fd) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return "", -1, ErrExecutorUnavailable
	}
	return path, fd, nil
}

func (e *FileExecutor) loadRetentionEvidenceHolds() ([]string, error) {
	if e == nil || e.vaultFD < 0 || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return nil, ErrExecutorUnavailable
	}
	registry, err := readRetentionHoldRegistryAt(e.vaultFD, true)
	if err != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return nil, ErrExecutorUnavailable
	}
	return append([]string(nil), registry.EvidenceHoldIDs...), nil
}

func (e *FileExecutor) writeRetentionStatus(result RetentionSweepResult) {
	defer func() { _ = recover() }()
	if e == nil || e.vaultFD < 0 || !validRetentionSweepResult(result) ||
		!directoryUnchanged(e.vaultPath, e.vaultFD) {
		return
	}
	status := RetentionLocalStatus{
		Version: 1, UpdatedUnix: time.Now().Unix(), Scanned: result.Scanned,
		Purged: result.Purged, Retained: result.Retained, Failed: result.Failed,
	}
	encoded, err := json.Marshal(status)
	if err != nil || writeRetentionAtomicAt(e.vaultFD, retentionStatusFileName, encoded) != nil {
		return
	}
}

func readRetentionHoldRegistryAt(dirFD int, missingIsEmpty bool) (retentionHoldRegistry, error) {
	data, found, err := readRetentionControlFileAt(dirFD, retentionHoldFileName)
	if err != nil {
		return retentionHoldRegistry{}, ErrExecutorUnavailable
	}
	if !found {
		if missingIsEmpty {
			return retentionHoldRegistry{Version: 1, EvidenceHoldIDs: []string{}}, nil
		}
		return retentionHoldRegistry{}, ErrExecutorUnavailable
	}
	var registry retentionHoldRegistry
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&registry) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		registry.Version != 1 || len(registry.EvidenceHoldIDs) > maxLedgerEntries {
		return retentionHoldRegistry{}, ErrExecutorUnavailable
	}
	seen := make(map[string]struct{}, len(registry.EvidenceHoldIDs))
	for _, id := range registry.EvidenceHoldIDs {
		if !validUUID(id) {
			return retentionHoldRegistry{}, ErrExecutorUnavailable
		}
		if _, duplicate := seen[id]; duplicate {
			return retentionHoldRegistry{}, ErrExecutorUnavailable
		}
		seen[id] = struct{}{}
	}
	return registry, nil
}

func readRetentionStatusAt(dirFD int) (RetentionLocalStatus, bool, error) {
	data, found, err := readRetentionControlFileAt(dirFD, retentionStatusFileName)
	if err != nil || !found {
		return RetentionLocalStatus{}, found, err
	}
	var status RetentionLocalStatus
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&status) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		status.Version != 1 || status.UpdatedUnix <= 0 || !validRetentionSweepResult(RetentionSweepResult{
		Scanned: status.Scanned, Purged: status.Purged, Retained: status.Retained, Failed: status.Failed,
	}) {
		return RetentionLocalStatus{}, false, ErrExecutorUnavailable
	}
	return status, true, nil
}

func readRetentionControlFileAt(dirFD int, name string) ([]byte, bool, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "retention-local-state")
	if file == nil {
		_ = unix.Close(fd)
		return nil, false, ErrExecutorUnavailable
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) ||
		stat.Size < 0 || stat.Size > maxRetentionControlFile {
		return nil, false, ErrExecutorUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRetentionControlFile+1))
	if err != nil || len(data) > maxRetentionControlFile {
		return nil, false, ErrExecutorUnavailable
	}
	return data, true, nil
}

func writeRetentionAtomicAt(dirFD int, name string, data []byte) error {
	if dirFD < 0 || len(data) == 0 || len(data) > maxRetentionControlFile {
		return ErrExecutorUnavailable
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return ErrExecutorUnavailable
	}
	temporary := ".retention-state-" + hex.EncodeToString(random[:]) + ".tmp"
	fd, err := unix.Openat(dirFD, temporary,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "retention-local-state-temporary")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(dirFD, temporary, 0)
		return ErrExecutorUnavailable
	}
	success := false
	defer func() {
		_ = file.Close()
		if !success {
			_ = unix.Unlinkat(dirFD, temporary, 0)
		}
	}()
	if written, err := file.Write(data); err != nil || written != len(data) || file.Sync() != nil ||
		file.Close() != nil || unix.Renameat(dirFD, temporary, dirFD, name) != nil || unix.Fsync(dirFD) != nil {
		return ErrExecutorUnavailable
	}
	success = true
	return nil
}

func validRetentionSweepResult(result RetentionSweepResult) bool {
	return result.Scanned >= 0 && result.Scanned <= MaxRetentionSweepBatch && result.Purged >= 0 &&
		result.Retained >= 0 && result.Failed >= 0 &&
		(result.Purged+result.Retained+result.Failed <= result.Scanned ||
			result.Scanned == 0 && result.Purged == 0 && result.Retained == 0 && result.Failed == 1)
}
