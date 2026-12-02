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
	keyRetirementBucketName = "file_key_retirement_v1"
	keyRetirementRecordKey  = "previous-retirement"
	maxKeyRetirementBytes   = 3072
	keyRetirementDomain     = "sentineledr-quarantine-previous-retirement-v1"
)

type quarantinePreviousKeyRetirementRecord struct {
	Version             int    `json:"version"`
	State               string `json:"state"`
	TerminalFingerprint string `json:"terminal_fingerprint"`
	ActiveIdentity      string `json:"active_identity"`
	PreviousIdentity    string `json:"previous_identity"`
	RetiredUnix         int64  `json:"retired_unix"`
	Fingerprint         string `json:"fingerprint"`
}

// RetirePreviousMasterKey proves that the configured previous key is no
// longer referenced and durably records that fact. It deliberately does not
// edit configuration or delete, overwrite, rename, or otherwise mutate either
// key file.
func (e *FileExecutor) RetirePreviousMasterKey(activePath, previousPath string,
	configuredEvidenceHoldIDs []string,
) (result QuarantinePreviousKeyRetirementResult) {
	result = previousKeyRetirementFixedResult(OutcomeRejected, QuarantinePreviousKeyRetirementBlocked)
	defer func() {
		if recover() != nil {
			result = previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
		}
	}()
	if e == nil || activePath == "" || previousPath == "" || activePath == previousPath {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!e.keySet.HasPrevious() {
		return previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
	}
	activeIdentity, activeOK := e.keySet.ActiveIdentity()
	previousIdentity, previousOK := e.keySet.PreviousIdentity()
	if !activeOK || !previousOK || validatePrivateMasterKeyFiles(
		activePath, previousPath, activeIdentity, previousIdentity,
	) != nil {
		return result
	}
	terminalFingerprint, terminalOK := e.retirementTerminalLocked(activeIdentity, previousIdentity)
	if !terminalOK {
		return result
	}
	record, found, err := e.ledger.getPreviousKeyRetirement()
	if err != nil {
		return previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
	}
	if found && !retirementMatchesTerminal(
		record, terminalFingerprint, activeIdentity, previousIdentity,
	) {
		return previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
	}
	inventory, err := e.previousKeyRetirementInventoryLocked(configuredEvidenceHoldIDs)
	if err != nil || !previousKeyRetirementInventoryReady(inventory) {
		return result
	}
	if !found {
		now := time.Now().Unix()
		if now <= 0 {
			return previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
		}
		record = newPreviousKeyRetirementRecord(
			terminalFingerprint, activeIdentity, previousIdentity, now,
		)
		if e.ledger.putPreviousKeyRetirement(record) != nil {
			return previousKeyRetirementFixedResult(OutcomeFailed, QuarantinePreviousKeyRetirementFailed)
		}
	}
	inventory.Outcome = OutcomeSucceeded
	inventory.State = QuarantinePreviousKeyRetired
	inventory.Replayed = found
	if found {
		inventory.Reason = QuarantinePreviousKeyRetirementReplayed
	} else {
		inventory.Reason = QuarantinePreviousKeyRetirementCompleted
	}
	return inventory
}

func (e *FileExecutor) retirementTerminalLocked(activeIdentity, previousIdentity string) (string, bool) {
	switchRecord, found, err := e.ledger.getActiveSwitch()
	if err != nil || !found || switchRecord.State != QuarantineActiveSwitchActivated {
		return "", false
	}
	rollback, rollbackFound, err := e.ledger.getActiveRollback()
	if err != nil {
		return "", false
	}
	if !rollbackFound {
		return switchRecord.Fingerprint,
			activeIdentity == switchRecord.NewActiveIdentity && previousIdentity == switchRecord.OldActiveIdentity
	}
	if rollback.State != QuarantineActiveRolledBack || !rollbackMatchesSwitch(rollback, switchRecord) {
		return "", false
	}
	return rollback.Fingerprint,
		activeIdentity == rollback.ToActiveIdentity && previousIdentity == rollback.FromActiveIdentity
}

func (e *FileExecutor) previousKeyRetirementInventoryLocked(configured []string) (
	QuarantinePreviousKeyRetirementResult, error,
) {
	inventory, err := e.activeSwitchInventoryLocked(configured)
	if err != nil {
		return QuarantinePreviousKeyRetirementResult{}, ErrExecutorUnavailable
	}
	return QuarantinePreviousKeyRetirementResult{
		Summary: inventory.Summary, VaultEntries: inventory.VaultEntries,
		UntrackedVaultEntries:  inventory.UntrackedVaultEntries,
		UntrackedLedgerRecords: inventory.UntrackedLedgerRecords,
	}, nil
}

func (e *FileExecutor) admitRetiredSingleKeyStartup(configured []string) error {
	record, found, err := e.ledger.getPreviousKeyRetirement()
	if err != nil || !found {
		return ErrExecutorUnavailable
	}
	activeIdentity, ok := e.keySet.ActiveIdentity()
	if !ok {
		return ErrExecutorUnavailable
	}
	switchRecord, switchFound, err := e.ledger.getActiveSwitch()
	if err != nil || !switchFound || switchRecord.State != QuarantineActiveSwitchActivated {
		return ErrExecutorUnavailable
	}
	rollback, rollbackFound, err := e.ledger.getActiveRollback()
	if err != nil {
		return ErrExecutorUnavailable
	}
	terminalFingerprint := switchRecord.Fingerprint
	previousIdentity := switchRecord.OldActiveIdentity
	expectedActive := switchRecord.NewActiveIdentity
	if rollbackFound {
		if rollback.State != QuarantineActiveRolledBack || !rollbackMatchesSwitch(rollback, switchRecord) {
			return ErrExecutorUnavailable
		}
		terminalFingerprint = rollback.Fingerprint
		previousIdentity = rollback.FromActiveIdentity
		expectedActive = rollback.ToActiveIdentity
	}
	if activeIdentity != expectedActive || !retirementMatchesTerminal(
		record, terminalFingerprint, activeIdentity, previousIdentity,
	) || !e.activeOnlyInventoryReadyLocked(configured) {
		return ErrExecutorUnavailable
	}
	return nil
}

func previousKeyRetirementFixedResult(outcome, reason string) QuarantinePreviousKeyRetirementResult {
	return QuarantinePreviousKeyRetirementResult{Outcome: outcome, Reason: reason}
}

func newPreviousKeyRetirementRecord(terminalFingerprint, activeIdentity,
	previousIdentity string, retiredUnix int64,
) quarantinePreviousKeyRetirementRecord {
	record := quarantinePreviousKeyRetirementRecord{
		Version: 1, State: QuarantinePreviousKeyRetired,
		TerminalFingerprint: terminalFingerprint, ActiveIdentity: activeIdentity,
		PreviousIdentity: previousIdentity, RetiredUnix: retiredUnix,
	}
	record.Fingerprint = previousKeyRetirementRecordFingerprint(record)
	return record
}

func previousKeyRetirementRecordFingerprint(record quarantinePreviousKeyRetirementRecord) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, keyRetirementDomain)
	for _, value := range []string{
		strconv.Itoa(record.Version), record.State, record.TerminalFingerprint,
		record.ActiveIdentity, record.PreviousIdentity, strconv.FormatInt(record.RetiredUnix, 10),
	} {
		_, _ = hash.Write([]byte{0})
		_, _ = io.WriteString(hash, value)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validPreviousKeyRetirementRecord(record quarantinePreviousKeyRetirementRecord) bool {
	return record.Version == 1 && record.State == QuarantinePreviousKeyRetired &&
		validSHA256(record.TerminalFingerprint) &&
		validQuarantineKeyIdentity(record.ActiveIdentity) &&
		validQuarantineKeyIdentity(record.PreviousIdentity) &&
		record.ActiveIdentity != record.PreviousIdentity && record.RetiredUnix > 0 &&
		record.Fingerprint == previousKeyRetirementRecordFingerprint(record)
}

func retirementMatchesTerminal(record quarantinePreviousKeyRetirementRecord,
	terminalFingerprint, activeIdentity, previousIdentity string,
) bool {
	return validPreviousKeyRetirementRecord(record) &&
		record.TerminalFingerprint == terminalFingerprint &&
		record.ActiveIdentity == activeIdentity && record.PreviousIdentity == previousIdentity
}

func (l *fileLedger) getPreviousKeyRetirement() (quarantinePreviousKeyRetirementRecord, bool, error) {
	var record quarantinePreviousKeyRetirementRecord
	var found bool
	if l == nil || l.db == nil {
		return record, false, ErrExecutorUnavailable
	}
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(keyRetirementBucketName))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		key, value := cursor.First()
		if key == nil || string(key) != keyRetirementRecordKey || value == nil ||
			len(value) > maxKeyRetirementBytes {
			return ErrExecutorUnavailable
		}
		if nextKey, _ := cursor.Next(); nextKey != nil {
			return ErrExecutorUnavailable
		}
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&record) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
			!validPreviousKeyRetirementRecord(record) {
			return ErrExecutorUnavailable
		}
		found = true
		return nil
	})
	if err != nil {
		return quarantinePreviousKeyRetirementRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putPreviousKeyRetirement(record quarantinePreviousKeyRetirementRecord) error {
	if l == nil || l.db == nil || l.db.IsReadOnly() || !validPreviousKeyRetirementRecord(record) {
		return ErrExecutorUnavailable
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxKeyRetirementBytes {
		return ErrExecutorUnavailable
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		bucket, createErr := tx.CreateBucketIfNotExists([]byte(keyRetirementBucketName))
		if createErr != nil || bucket.Stats().KeyN != 0 {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(keyRetirementRecordKey), encoded)
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}
