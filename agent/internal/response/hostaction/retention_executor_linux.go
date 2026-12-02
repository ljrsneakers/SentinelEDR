//go:build linux

package hostaction

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	maxRetentionLedgerRecordBytes = 2048

	retentionPrepared  = "prepared"
	retentionSucceeded = "succeeded"
	retentionStale     = "stale_or_unsafe"
)

type retentionLedgerRecord struct {
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	UpdatedUnix int64  `json:"updated_unix"`
}

// RetentionDryRun proves current eligibility and authenticates the exact v2
// object without mutating either the vault or any ledger.
func (e *FileExecutor) RetentionDryRun(policy QuarantineRetentionPolicy, req QuarantineRetentionRequest) FileResult {
	return e.retentionDryRun(policy, req)
}

func (e *FileExecutor) retentionDryRun(policy QuarantineRetentionPolicy,
	req QuarantineRetentionRequest,
) (result FileResult) {
	result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || !validRetentionRequest(req) || !validRetentionPolicy(policy) || req.EvidenceHold {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}
	metadata, quarantineRecord, restoreRecord, outcome := e.loadRetentionSource(req)
	if outcome != OutcomeReady {
		result.Outcome = outcome
		return result
	}
	object, _, missing, err := e.openAuthenticatedRetentionObject(metadata)
	if object != nil {
		_ = object.Close()
	}
	if err != nil || missing {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	decision := EvaluateQuarantineRetention(policy, retentionFacts(
		req, quarantineRecord, restoreRecord, time.Now().Unix(), req.EvidenceHold, true,
	))
	if !decision.Eligible {
		return result
	}
	result.Outcome = OutcomeReady
	return result
}

// PurgeQuarantine removes only the authenticated encrypted vault object. It
// never removes quarantine, restore or retention ledger records. This method
// is intentionally not wired to configuration, a scheduler, Center or API.
func (e *FileExecutor) PurgeQuarantine(policy QuarantineRetentionPolicy,
	req QuarantineRetentionRequest,
) FileResult {
	return e.purgeQuarantine(policy, req)
}

func (e *FileExecutor) purgeQuarantine(policy QuarantineRetentionPolicy,
	req QuarantineRetentionRequest,
) (result FileResult) {
	result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || !validRetentionRequest(req) || !validRetentionPolicy(policy) || req.EvidenceHold {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}

	record, found, err := e.ledger.getRetention(req.QuarantineRequestID)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	if found {
		result.Replayed = true
		if record.State != retentionSucceeded && record.State != retentionStale &&
			record.State != retentionPrepared {
			result.Outcome = OutcomeFailed
			return result
		}
	}

	metadata, quarantineRecord, restoreRecord, outcome := e.loadRetentionSource(req)
	if outcome != OutcomeReady {
		result.Outcome = outcome
		return result
	}
	fingerprint := retentionRequestFingerprint(req, metadata)
	if found && record.Fingerprint != fingerprint {
		result.Outcome = OutcomeRejected
		return result
	}
	if found {
		switch record.State {
		case retentionSucceeded:
			result.Outcome = OutcomeSucceeded
			return result
		case retentionStale:
			result.Outcome = OutcomeStaleOrUnsafe
			return result
		}
	}

	object, pinnedStat, missing, openErr := e.openAuthenticatedRetentionObject(metadata)
	if openErr != nil {
		if found {
			return e.finishRetentionStale(req.QuarantineRequestID, record, true)
		}
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	if missing {
		if !found {
			result.Outcome = OutcomeStaleOrUnsafe
			return result
		}
		return e.finishMissingRetentionObject(req.QuarantineRequestID, record, true)
	}
	defer func() { _ = object.Close() }()

	decision := EvaluateQuarantineRetention(policy, retentionFacts(
		req, quarantineRecord, restoreRecord, time.Now().Unix(), req.EvidenceHold, true,
	))
	if !decision.Eligible {
		return result
	}
	if !found {
		record = retentionLedgerRecord{
			Version: 1, Fingerprint: fingerprint, State: retentionPrepared, UpdatedUnix: time.Now().Unix(),
		}
		if e.ledger.putRetention(req.QuarantineRequestID, record) != nil {
			result.Outcome = OutcomeFailed
			return result
		}
	}

	objectRequest := FileRequest{
		ExpectedSize: metadata.ExpectedSize, ExpectedSHA256: metadata.ExpectedSHA256,
	}
	if !e.verifyVaultObject(metadata.ObjectName, objectRequest, metadata.QuarantineFingerprint,
		metadata.Version, metadata.KeyIdentity) ||
		!retentionObjectStillPinned(e, object, pinnedStat, metadata.ObjectName) {
		return e.finishRetentionStale(req.QuarantineRequestID, record, found)
	}
	if err := unix.Unlinkat(e.vaultFD, metadata.ObjectName, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return e.finishMissingRetentionObject(req.QuarantineRequestID, record, true)
		}
		result.Outcome = OutcomeFailed
		result.Replayed = found
		return result
	}
	if unix.Fsync(e.vaultFD) != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeExecutionUnknown
		result.Replayed = found
		return result
	}
	record.State = retentionSucceeded
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putRetention(req.QuarantineRequestID, record) != nil {
		result.Outcome = OutcomeExecutionUnknown
		result.Replayed = found
		return result
	}
	result.Outcome = OutcomeSucceeded
	result.Replayed = found
	return result
}

func (e *FileExecutor) loadRetentionSource(req QuarantineRetentionRequest) (
	quarantineMetadata, ledgerRecord, restoreLedgerRecord, string,
) {
	quarantineRecord, found, err := e.ledger.get(req.QuarantineRequestID)
	if err != nil {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeFailed
	}
	if !found {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	metadata, err := e.openQuarantineMetadata(req.QuarantineRequestID, quarantineRecord)
	if err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeStaleOrUnsafe
		}
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeFailed
	}
	restoreRecord, found, err := e.ledger.getRestore(req.RestoreRequestID)
	if err != nil {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeFailed
	}
	if !found || restoreRecord.State != restoreSucceeded {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	if restoreRecord.Version == 2 && (restoreRecord.QuarantineRequestID != req.QuarantineRequestID ||
		restoreRecord.RootID != metadata.RootID) {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	expectedRestore := RestoreFileRequest{
		RequestID: req.RestoreRequestID, QuarantineRequestID: req.QuarantineRequestID,
		Action: ActionRestoreFile, RootID: metadata.RootID,
	}
	if restoreRecord.Fingerprint != restoreRequestFingerprint(expectedRestore) {
		return quarantineMetadata{}, ledgerRecord{}, restoreLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	return metadata, quarantineRecord, restoreRecord, OutcomeReady
}

func (e *FileExecutor) openAuthenticatedRetentionObject(metadata quarantineMetadata) (
	*os.File, unix.Stat_t, bool, error,
) {
	var empty unix.Stat_t
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return nil, empty, false, ErrExecutorUnavailable
	}
	fd, err := unix.Openat(e.vaultFD, metadata.ObjectName,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, empty, true, nil
	}
	if err != nil {
		return nil, empty, false, ErrUnsafeTarget
	}
	file := os.NewFile(uintptr(fd), "host-action-retention-object")
	if file == nil {
		_ = unix.Close(fd)
		return nil, empty, false, ErrExecutorUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !validRetentionObjectStat(&stat) {
		_ = file.Close()
		return nil, empty, false, ErrUnsafeTarget
	}
	objectRequest := FileRequest{
		ExpectedSize: metadata.ExpectedSize, ExpectedSHA256: metadata.ExpectedSHA256,
	}
	if !e.verifyVaultObject(metadata.ObjectName, objectRequest, metadata.QuarantineFingerprint,
		metadata.Version, metadata.KeyIdentity) ||
		!retentionObjectStillPinned(e, file, stat, metadata.ObjectName) {
		_ = file.Close()
		return nil, empty, false, ErrUnsafeTarget
	}
	return file, stat, false, nil
}

func retentionObjectStillPinned(e *FileExecutor, file *os.File, pinned unix.Stat_t, name string) bool {
	if e == nil || file == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return false
	}
	var held, current unix.Stat_t
	return unix.Fstat(int(file.Fd()), &held) == nil && validRetentionObjectStat(&held) &&
		unix.Fstatat(e.vaultFD, name, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		validRetentionObjectStat(&current) && held.Dev == pinned.Dev && held.Ino == pinned.Ino &&
		current.Dev == held.Dev && current.Ino == held.Ino && current.Size == held.Size
}

func validRetentionObjectStat(stat *unix.Stat_t) bool {
	return stat != nil && stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Mode&0o7777 == 0o600 &&
		stat.Nlink == 1 && stat.Uid == uint32(os.Geteuid())
}

func (e *FileExecutor) finishMissingRetentionObject(requestID string,
	record retentionLedgerRecord, replayed bool,
) FileResult {
	result := FileResult{RequestID: requestID, Outcome: OutcomeExecutionUnknown, Replayed: replayed}
	if unix.Fsync(e.vaultFD) != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return result
	}
	var stat unix.Stat_t
	quarantineRecord, found, err := e.ledger.get(requestID)
	if err != nil || !found || quarantineRecord.ObjectName == "" ||
		!errors.Is(unix.Fstatat(e.vaultFD, quarantineRecord.ObjectName, &stat, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) {
		return result
	}
	record.State = retentionSucceeded
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putRetention(requestID, record) != nil {
		return result
	}
	result.Outcome = OutcomeSucceeded
	return result
}

func (e *FileExecutor) finishRetentionStale(requestID string,
	record retentionLedgerRecord, replayed bool,
) FileResult {
	result := FileResult{RequestID: requestID, Outcome: OutcomeFailed, Replayed: replayed}
	record.State = retentionStale
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putRetention(requestID, record) != nil {
		return result
	}
	result.Outcome = OutcomeStaleOrUnsafe
	return result
}

func retentionFacts(req QuarantineRetentionRequest, quarantineRecord ledgerRecord,
	restoreRecord restoreLedgerRecord, now int64, evidenceHold, objectAuthenticated bool,
) QuarantineRetentionFacts {
	return QuarantineRetentionFacts{
		QuarantineRequestID: req.QuarantineRequestID, RestoreRequestID: req.RestoreRequestID,
		RestoreQuarantineRequestID: req.QuarantineRequestID,
		QuarantineVersion:          quarantineRecord.Version, QuarantineState: OutcomeSucceeded,
		RestoreState: OutcomeSucceeded, QuarantineUpdatedUnix: quarantineRecord.UpdatedUnix,
		RestoreUpdatedUnix: restoreRecord.UpdatedUnix, NowUnix: now,
		MetadataAuthenticated: true, ObjectAuthenticated: objectAuthenticated, EvidenceHold: evidenceHold,
	}
}

func validRetentionRequest(req QuarantineRetentionRequest) bool {
	return validUUID(req.QuarantineRequestID) && validUUID(req.RestoreRequestID) &&
		req.QuarantineRequestID != req.RestoreRequestID
}

func validRetentionPolicy(policy QuarantineRetentionPolicy) bool {
	return policy.Enabled && policy.RetentionSeconds >= MinQuarantineRetentionSeconds &&
		policy.RetentionSeconds <= MaxQuarantineRetentionSeconds
}

func retentionRequestFingerprint(req QuarantineRetentionRequest, metadata quarantineMetadata) string {
	hasher := sha256.New()
	for _, value := range []string{
		"sentineledr-quarantine-retention-request-v1", req.QuarantineRequestID,
		req.RestoreRequestID, metadata.QuarantineFingerprint, metadata.ObjectName,
	} {
		writeHashField(hasher, value)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func (l *fileLedger) getRetention(requestID string) (retentionLedgerRecord, bool, error) {
	var record retentionLedgerRecord
	var found bool
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(retentionBucketName))
		if bucket == nil {
			return ErrExecutorUnavailable
		}
		value := bucket.Get([]byte(requestID))
		if value == nil {
			return nil
		}
		found = true
		return json.Unmarshal(value, &record)
	})
	if err != nil || found && !validRetentionLedgerRecord(record) {
		return retentionLedgerRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putRetention(requestID string, record retentionLedgerRecord) error {
	if !validUUID(requestID) || !validRetentionLedgerRecord(record) {
		return ErrExecutorUnavailable
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxRetentionLedgerRecordBytes {
		return ErrExecutorUnavailable
	}
	return l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(retentionBucketName))
		if bucket == nil {
			return ErrExecutorUnavailable
		}
		if bucket.Get([]byte(requestID)) == nil && bucket.Stats().KeyN >= maxLedgerEntries {
			return ErrExecutorUnavailable
		}
		if err := bucket.Put([]byte(requestID), encoded); err != nil {
			return ErrExecutorUnavailable
		}
		return nil
	})
}

func validRetentionLedgerRecord(record retentionLedgerRecord) bool {
	if record.Version != 1 || !validSHA256(record.Fingerprint) || record.UpdatedUnix <= 0 {
		return false
	}
	switch record.State {
	case retentionPrepared, retentionSucceeded, retentionStale:
		return true
	default:
		return false
	}
}
