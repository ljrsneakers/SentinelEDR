//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	keyRollbackBucketName = "file_key_rollback_v1"
	keyRollbackRecordKey  = "active-rollback"
	maxKeyRollbackBytes   = 3072
	keyRollbackDomain     = "sentineledr-quarantine-active-rollback-v1"
)

type quarantineActiveRollbackRecord struct {
	Version            int    `json:"version"`
	State              string `json:"state"`
	SwitchFingerprint  string `json:"switch_fingerprint"`
	FromActiveIdentity string `json:"from_active_identity"`
	ToActiveIdentity   string `json:"to_active_identity"`
	PreparedUnix       int64  `json:"prepared_unix"`
	RolledBackUnix     int64  `json:"rolled_back_unix"`
	Fingerprint        string `json:"fingerprint"`
}

func (e *FileExecutor) admitActiveRollbackStartup(previous []byte, dualSet QuarantineKeySet,
	configuredEvidenceHoldIDs []string, switchRecord quarantineActiveSwitchRecord,
	rollback quarantineActiveRollbackRecord,
) error {
	if !rollbackMatchesSwitch(rollback, switchRecord) {
		return ErrExecutorUnavailable
	}
	activeIdentity, activeOK := dualSet.ActiveIdentity()
	previousIdentity, previousOK := dualSet.PreviousIdentity()
	if !activeOK || !previousOK {
		return ErrExecutorUnavailable
	}
	copy(e.previous[:], previous)
	e.keySet = dualSet
	switch rollback.State {
	case QuarantineActiveRollbackPrepared:
		if activeIdentity == rollback.FromActiveIdentity &&
			previousIdentity == rollback.ToActiveIdentity {
			inventory, err := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
			if err != nil || !activeRollbackInventoryReady(inventory) {
				return ErrExecutorUnavailable
			}
			return nil
		}
		if activeIdentity != rollback.ToActiveIdentity ||
			previousIdentity != rollback.FromActiveIdentity {
			return ErrExecutorUnavailable
		}
		inventory, err := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
		if err != nil || !activeRollbackInventoryReady(inventory) {
			return ErrExecutorUnavailable
		}
		completed := rollback
		completed.State = QuarantineActiveRolledBack
		completed.RolledBackUnix = time.Now().Unix()
		completed.Fingerprint = activeRollbackRecordFingerprint(completed)
		if completed.RolledBackUnix < completed.PreparedUnix ||
			e.ledger.completeActiveRollback(rollback, completed) != nil {
			return ErrExecutorUnavailable
		}
		return nil
	case QuarantineActiveRolledBack:
		if activeIdentity != rollback.ToActiveIdentity ||
			previousIdentity != rollback.FromActiveIdentity {
			return ErrExecutorUnavailable
		}
		inventory, err := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
		if err != nil || !activeRollbackInventoryReady(inventory) {
			return ErrExecutorUnavailable
		}
		return nil
	default:
		return ErrExecutorUnavailable
	}
}

// RollbackActiveMasterKeyFiles reverses one completely activated local switch.
// It persists an independent prepared fact before atomically exchanging the
// same two configured files. Once an exchange may have happened, no error path
// exchanges the files again or otherwise attempts an implicit rollback.
func (e *FileExecutor) RollbackActiveMasterKeyFiles(activePath, previousPath string,
	configuredEvidenceHoldIDs []string,
) (result QuarantineActiveRollbackResult) {
	result = activeRollbackFixedResult(OutcomeRejected, QuarantineActiveRollbackBlocked)
	defer func() {
		if recover() != nil {
			result = activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
		}
	}()
	if e == nil || activePath == "" || previousPath == "" || activePath == previousPath {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!e.keySet.HasPrevious() {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}
	currentActive, activeOK := e.keySet.ActiveIdentity()
	currentPrevious, previousOK := e.keySet.PreviousIdentity()
	if !activeOK || !previousOK {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}
	switchRecord, switchFound, err := e.ledger.getActiveSwitch()
	if err != nil {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}
	if !switchFound || switchRecord.State != QuarantineActiveSwitchActivated {
		return result
	}
	rollback, found, err := e.ledger.getActiveRollback()
	if err != nil {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}
	if _, retirementFound, retirementErr := e.ledger.getPreviousKeyRetirement(); retirementErr != nil {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	} else if retirementFound {
		return result
	}
	replayed := found
	if !found {
		if currentActive != switchRecord.NewActiveIdentity ||
			currentPrevious != switchRecord.OldActiveIdentity {
			return result
		}
		inventory, inventoryErr := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeRollbackInventoryReady(inventory) {
			return result
		}
		if validatePrivateMasterKeyFiles(
			activePath, previousPath, currentActive, currentPrevious,
		) != nil {
			return result
		}
		now := time.Now().Unix()
		if now <= 0 {
			return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
		}
		rollback = newActiveRollbackRecord(switchRecord, now)
		if e.ledger.putPreparedActiveRollback(rollback) != nil {
			return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
		}
	}
	if !rollbackMatchesSwitch(rollback, switchRecord) {
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}

	switch rollback.State {
	case QuarantineActiveRollbackPrepared:
		switch {
		case currentActive == rollback.FromActiveIdentity &&
			currentPrevious == rollback.ToActiveIdentity:
			inventory, inventoryErr := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
			if inventoryErr != nil || !activeRollbackInventoryReady(inventory) {
				return result
			}
			swapped, swapErr := swapPrivateMasterKeyFiles(
				activePath, previousPath, currentActive, currentPrevious,
			)
			if swapErr != nil {
				if swapped {
					return activeRollbackFixedResult(
						OutcomeExecutionUnknown, QuarantineActiveRollbackExecutionUnknown,
					)
				}
				return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
			}
			e.key, e.previous = e.previous, e.key
			e.keySet, err = NewQuarantineKeySet(e.key[:], e.previous[:])
			if err != nil {
				return activeRollbackFixedResult(
					OutcomeExecutionUnknown, QuarantineActiveRollbackExecutionUnknown,
				)
			}
		case currentActive == rollback.ToActiveIdentity &&
			currentPrevious == rollback.FromActiveIdentity:
		default:
			return result
		}
		inventory, inventoryErr := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeRollbackInventoryReady(inventory) {
			return activeRollbackFixedResult(
				OutcomeExecutionUnknown, QuarantineActiveRollbackExecutionUnknown,
			)
		}
		completed := rollback
		completed.State = QuarantineActiveRolledBack
		completed.RolledBackUnix = time.Now().Unix()
		completed.Fingerprint = activeRollbackRecordFingerprint(completed)
		if completed.RolledBackUnix < completed.PreparedUnix ||
			e.ledger.completeActiveRollback(rollback, completed) != nil {
			return activeRollbackFixedResult(
				OutcomeExecutionUnknown, QuarantineActiveRollbackExecutionUnknown,
			)
		}
		inventory.Outcome = OutcomeSucceeded
		inventory.Reason = QuarantineActiveRollbackCompleted
		inventory.State = QuarantineActiveRolledBack
		inventory.Replayed = replayed
		return inventory
	case QuarantineActiveRolledBack:
		if currentActive != rollback.ToActiveIdentity ||
			currentPrevious != rollback.FromActiveIdentity {
			return result
		}
		inventory, inventoryErr := e.activeRollbackInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeRollbackInventoryReady(inventory) {
			return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
		}
		inventory.Outcome = OutcomeSucceeded
		inventory.Reason = QuarantineActiveRollbackReplayed
		inventory.State = QuarantineActiveRolledBack
		inventory.Replayed = true
		return inventory
	default:
		return activeRollbackFixedResult(OutcomeFailed, QuarantineActiveRollbackFailed)
	}
}

func (e *FileExecutor) activeRollbackInventoryLocked(configured []string) (
	QuarantineActiveRollbackResult, error,
) {
	inventory, err := e.activeSwitchInventoryLocked(configured)
	if err != nil {
		return QuarantineActiveRollbackResult{}, ErrExecutorUnavailable
	}
	return QuarantineActiveRollbackResult{
		Summary:                inventory.Summary,
		VaultEntries:           inventory.VaultEntries,
		UntrackedVaultEntries:  inventory.UntrackedVaultEntries,
		UntrackedLedgerRecords: inventory.UntrackedLedgerRecords,
	}, nil
}

func activeRollbackFixedResult(outcome, reason string) QuarantineActiveRollbackResult {
	return QuarantineActiveRollbackResult{Outcome: outcome, Reason: reason}
}

func newActiveRollbackRecord(switchRecord quarantineActiveSwitchRecord,
	preparedUnix int64,
) quarantineActiveRollbackRecord {
	record := quarantineActiveRollbackRecord{
		Version: 1, State: QuarantineActiveRollbackPrepared,
		SwitchFingerprint:  switchRecord.Fingerprint,
		FromActiveIdentity: switchRecord.NewActiveIdentity,
		ToActiveIdentity:   switchRecord.OldActiveIdentity,
		PreparedUnix:       preparedUnix,
	}
	record.Fingerprint = activeRollbackRecordFingerprint(record)
	return record
}

func activeRollbackRecordFingerprint(record quarantineActiveRollbackRecord) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, keyRollbackDomain)
	for _, value := range []string{
		strconv.Itoa(record.Version), record.State, record.SwitchFingerprint,
		record.FromActiveIdentity, record.ToActiveIdentity,
		strconv.FormatInt(record.PreparedUnix, 10),
		strconv.FormatInt(record.RolledBackUnix, 10),
	} {
		_, _ = hash.Write([]byte{0})
		_, _ = io.WriteString(hash, value)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validActiveRollbackRecord(record quarantineActiveRollbackRecord) bool {
	if record.Version != 1 || !validSHA256(record.SwitchFingerprint) ||
		!validQuarantineKeyIdentity(record.FromActiveIdentity) ||
		!validQuarantineKeyIdentity(record.ToActiveIdentity) ||
		record.FromActiveIdentity == record.ToActiveIdentity || record.PreparedUnix <= 0 ||
		record.Fingerprint != activeRollbackRecordFingerprint(record) {
		return false
	}
	switch record.State {
	case QuarantineActiveRollbackPrepared:
		return record.RolledBackUnix == 0
	case QuarantineActiveRolledBack:
		return record.RolledBackUnix >= record.PreparedUnix
	default:
		return false
	}
}

func rollbackMatchesSwitch(rollback quarantineActiveRollbackRecord,
	switchRecord quarantineActiveSwitchRecord,
) bool {
	return switchRecord.State == QuarantineActiveSwitchActivated &&
		rollback.SwitchFingerprint == switchRecord.Fingerprint &&
		rollback.FromActiveIdentity == switchRecord.NewActiveIdentity &&
		rollback.ToActiveIdentity == switchRecord.OldActiveIdentity
}

func (l *fileLedger) getActiveRollback() (quarantineActiveRollbackRecord, bool, error) {
	var record quarantineActiveRollbackRecord
	var found bool
	if l == nil || l.db == nil {
		return record, false, ErrExecutorUnavailable
	}
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(keyRollbackBucketName))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		key, value := cursor.First()
		if key == nil || string(key) != keyRollbackRecordKey || value == nil ||
			len(value) > maxKeyRollbackBytes {
			return ErrExecutorUnavailable
		}
		if nextKey, _ := cursor.Next(); nextKey != nil {
			return ErrExecutorUnavailable
		}
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&record) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
			!validActiveRollbackRecord(record) {
			return ErrExecutorUnavailable
		}
		found = true
		return nil
	})
	if err != nil {
		return quarantineActiveRollbackRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putPreparedActiveRollback(record quarantineActiveRollbackRecord) error {
	if l == nil || l.db == nil || l.db.IsReadOnly() ||
		record.State != QuarantineActiveRollbackPrepared || !validActiveRollbackRecord(record) {
		return ErrExecutorUnavailable
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxKeyRollbackBytes {
		return ErrExecutorUnavailable
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		bucket, createErr := tx.CreateBucketIfNotExists([]byte(keyRollbackBucketName))
		if createErr != nil || bucket.Stats().KeyN != 0 {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(keyRollbackRecordKey), encoded)
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func (l *fileLedger) completeActiveRollback(expected,
	completed quarantineActiveRollbackRecord,
) error {
	if l == nil || l.db == nil || l.db.IsReadOnly() ||
		expected.State != QuarantineActiveRollbackPrepared ||
		completed.State != QuarantineActiveRolledBack || !validActiveRollbackRecord(expected) ||
		!validActiveRollbackRecord(completed) ||
		expected.SwitchFingerprint != completed.SwitchFingerprint ||
		expected.FromActiveIdentity != completed.FromActiveIdentity ||
		expected.ToActiveIdentity != completed.ToActiveIdentity ||
		expected.PreparedUnix != completed.PreparedUnix {
		return ErrExecutorUnavailable
	}
	expectedBytes, err := json.Marshal(expected)
	if err != nil {
		return ErrExecutorUnavailable
	}
	completedBytes, err := json.Marshal(completed)
	if err != nil || len(completedBytes) > maxKeyRollbackBytes {
		return ErrExecutorUnavailable
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(keyRollbackBucketName))
		if bucket == nil || !bytes.Equal(
			bucket.Get([]byte(keyRollbackRecordKey)), expectedBytes,
		) {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(keyRollbackRecordKey), completedBytes)
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}
