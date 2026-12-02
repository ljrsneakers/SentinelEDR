//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	keySwitchBucketName = "file_key_rotation_v1"
	keySwitchRecordKey  = "active-switch"
	maxKeySwitchBytes   = 2048
	keySwitchDomain     = "sentineledr-quarantine-active-switch-v1"
)

type quarantineActiveSwitchRecord struct {
	Version           int    `json:"version"`
	State             string `json:"state"`
	OldActiveIdentity string `json:"old_active_identity"`
	NewActiveIdentity string `json:"new_active_identity"`
	PreparedUnix      int64  `json:"prepared_unix"`
	ActivatedUnix     int64  `json:"activated_unix"`
	Fingerprint       string `json:"fingerprint"`
}

// OpenQuarantineActiveKeySwitcher opens only an existing stopped-Agent vault
// and its writer-locked ledger. The first argument remains the current active
// key and the second the current previous slot until an atomic exchange is
// durably observed.
func OpenQuarantineActiveKeySwitcher(vaultDir string, active, previous []byte) (*FileExecutor, error) {
	if len(active) != QuarantineMasterKeyBytes || len(previous) != QuarantineMasterKeyBytes {
		return nil, ErrExecutorUnavailable
	}
	keySet, err := NewQuarantineKeySet(active, previous)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	vaultPath, ok := canonicalDirectory(vaultDir)
	if !ok {
		return nil, ErrExecutorUnavailable
	}
	vaultFD, err := openPinnedDirectory(vaultPath)
	if err != nil || !privateOwnedDirectory(vaultFD) {
		if vaultFD >= 0 {
			_ = unix.Close(vaultFD)
		}
		return nil, ErrExecutorUnavailable
	}
	executor := &FileExecutor{
		roots: make(map[string]pinnedRoot), vaultPath: vaultPath, vaultFD: vaultFD, keySet: keySet,
	}
	copy(executor.key[:], active)
	copy(executor.previous[:], previous)
	fail := func() (*FileExecutor, error) {
		_ = executor.Close()
		return nil, ErrExecutorUnavailable
	}
	if !directoryUnchanged(vaultPath, vaultFD) {
		return fail()
	}
	ledger, err := openExistingFileLedgerExclusive(vaultFD)
	if err != nil {
		return fail()
	}
	executor.ledger = ledger
	return executor, nil
}

// admitDualKeyStartup proves that the configured slot orientation agrees with
// the durable switch marker before publishing the previous key to readers.
// A prepared marker with exchanged files is completed here so an operator can
// safely start the Agent after an interrupted maintenance process.
func (e *FileExecutor) admitDualKeyStartup(previous []byte, dualSet QuarantineKeySet,
	configuredEvidenceHoldIDs []string,
) error {
	if _, found, err := e.ledger.getPreviousKeyRetirement(); err != nil || found {
		return ErrExecutorUnavailable
	}
	record, found, err := e.ledger.getActiveSwitch()
	if err != nil {
		return ErrExecutorUnavailable
	}
	rollback, rollbackFound, err := e.ledger.getActiveRollback()
	if err != nil {
		return ErrExecutorUnavailable
	}
	activeIdentity, activeOK := dualSet.ActiveIdentity()
	previousIdentity, previousOK := dualSet.PreviousIdentity()
	if !activeOK || !previousOK {
		return ErrExecutorUnavailable
	}
	if !found {
		if rollbackFound {
			return ErrExecutorUnavailable
		}
		if !e.activeOnlyInventoryReadyLocked(configuredEvidenceHoldIDs) {
			return ErrExecutorUnavailable
		}
		copy(e.previous[:], previous)
		e.keySet = dualSet
		return nil
	}

	switch record.State {
	case QuarantineActiveSwitchPrepared:
		if rollbackFound {
			return ErrExecutorUnavailable
		}
		if activeIdentity == record.OldActiveIdentity &&
			previousIdentity == record.NewActiveIdentity {
			if !e.activeOnlyInventoryReadyLocked(configuredEvidenceHoldIDs) {
				return ErrExecutorUnavailable
			}
			copy(e.previous[:], previous)
			e.keySet = dualSet
			return nil
		}
		if activeIdentity != record.NewActiveIdentity ||
			previousIdentity != record.OldActiveIdentity {
			return ErrExecutorUnavailable
		}
		copy(e.previous[:], previous)
		e.keySet = dualSet
		inventory, inventoryErr := e.activeSwitchInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeSwitchInventoryReady(inventory, false) {
			return ErrExecutorUnavailable
		}
		activated := record
		activated.State = QuarantineActiveSwitchActivated
		activated.ActivatedUnix = time.Now().Unix()
		activated.Fingerprint = activeSwitchRecordFingerprint(activated)
		if activated.ActivatedUnix < activated.PreparedUnix ||
			e.ledger.activateActiveSwitch(record, activated) != nil {
			return ErrExecutorUnavailable
		}
		return nil
	case QuarantineActiveSwitchActivated:
		if rollbackFound {
			return e.admitActiveRollbackStartup(
				previous, dualSet, configuredEvidenceHoldIDs, record, rollback,
			)
		}
		if activeIdentity != record.NewActiveIdentity ||
			previousIdentity != record.OldActiveIdentity {
			return ErrExecutorUnavailable
		}
		copy(e.previous[:], previous)
		e.keySet = dualSet
		inventory, inventoryErr := e.activeSwitchInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeSwitchInventoryReady(inventory, true) {
			return ErrExecutorUnavailable
		}
		return nil
	default:
		return ErrExecutorUnavailable
	}
}

// SwitchActiveMasterKeyFiles prepares a durable two-slot transition, atomically
// exchanges the configured key file directory entries, authenticates the full
// post-switch inventory and then commits activated. It never rolls back an
// exchange whose durability or post-check is uncertain.
func (e *FileExecutor) SwitchActiveMasterKeyFiles(activePath, previousPath string,
	configuredEvidenceHoldIDs []string,
) (result QuarantineActiveSwitchResult) {
	result = activeSwitchFixedResult(OutcomeRejected, QuarantineActiveSwitchBlocked)
	defer func() {
		if recover() != nil {
			result = activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
		}
	}()
	if e == nil || activePath == "" || previousPath == "" || activePath == previousPath {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!e.keySet.HasPrevious() {
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	}
	currentActive, activeOK := e.keySet.ActiveIdentity()
	currentPrevious, previousOK := e.keySet.PreviousIdentity()
	if !activeOK || !previousOK {
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	}
	record, found, err := e.ledger.getActiveSwitch()
	if err != nil {
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	}
	if _, rollbackFound, rollbackErr := e.ledger.getActiveRollback(); rollbackErr != nil {
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	} else if rollbackFound {
		return result
	}
	if _, retirementFound, retirementErr := e.ledger.getPreviousKeyRetirement(); retirementErr != nil {
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	} else if retirementFound {
		return result
	}
	replayed := found
	if !found {
		if !e.activeOnlyInventoryReadyLocked(configuredEvidenceHoldIDs) {
			return result
		}
		if validatePrivateMasterKeyFiles(
			activePath, previousPath, currentActive, currentPrevious,
		) != nil {
			return result
		}
		now := time.Now().Unix()
		if now <= 0 {
			return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
		}
		record = newActiveSwitchRecord(currentActive, currentPrevious, now)
		if e.ledger.putPreparedActiveSwitch(record) != nil {
			return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
		}
	}

	switch record.State {
	case QuarantineActiveSwitchPrepared:
		switch {
		case currentActive == record.OldActiveIdentity && currentPrevious == record.NewActiveIdentity:
			if !e.activeOnlyInventoryReadyLocked(configuredEvidenceHoldIDs) {
				return result
			}
			swapped, swapErr := swapPrivateMasterKeyFiles(
				activePath, previousPath, currentActive, currentPrevious,
			)
			if swapErr != nil {
				if swapped {
					return activeSwitchFixedResult(OutcomeExecutionUnknown,
						QuarantineActiveSwitchExecutionUnknown)
				}
				return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
			}
			e.key, e.previous = e.previous, e.key
			e.keySet, err = NewQuarantineKeySet(e.key[:], e.previous[:])
			if err != nil {
				return activeSwitchFixedResult(OutcomeExecutionUnknown,
					QuarantineActiveSwitchExecutionUnknown)
			}
		case currentActive == record.NewActiveIdentity && currentPrevious == record.OldActiveIdentity:
		default:
			return result
		}
		inventory, inventoryErr := e.activeSwitchInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeSwitchInventoryReady(inventory, false) {
			return activeSwitchFixedResult(OutcomeExecutionUnknown,
				QuarantineActiveSwitchExecutionUnknown)
		}
		activated := record
		activated.State = QuarantineActiveSwitchActivated
		activated.ActivatedUnix = time.Now().Unix()
		activated.Fingerprint = activeSwitchRecordFingerprint(activated)
		if activated.ActivatedUnix < activated.PreparedUnix ||
			e.ledger.activateActiveSwitch(record, activated) != nil {
			return activeSwitchFixedResult(OutcomeExecutionUnknown,
				QuarantineActiveSwitchExecutionUnknown)
		}
		inventory.Outcome = OutcomeSucceeded
		inventory.Reason = QuarantineActiveSwitchCompleted
		inventory.State = QuarantineActiveSwitchActivated
		inventory.Replayed = replayed
		return inventory
	case QuarantineActiveSwitchActivated:
		if currentActive != record.NewActiveIdentity || currentPrevious != record.OldActiveIdentity {
			return result
		}
		inventory, inventoryErr := e.activeSwitchInventoryLocked(configuredEvidenceHoldIDs)
		if inventoryErr != nil || !activeSwitchInventoryReady(inventory, true) {
			return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
		}
		inventory.Outcome = OutcomeSucceeded
		inventory.Reason = QuarantineActiveSwitchReplayed
		inventory.State = QuarantineActiveSwitchActivated
		inventory.Replayed = true
		return inventory
	default:
		return activeSwitchFixedResult(OutcomeFailed, QuarantineActiveSwitchFailed)
	}
}

func (e *FileExecutor) activeOnlyInventoryReadyLocked(configured []string) bool {
	dual := e.keySet
	activeOnly, err := NewQuarantineKeySet(e.key[:], nil)
	if err != nil {
		return false
	}
	e.keySet = activeOnly
	// Restore the dual-key set even if the inventory scan panics, so a partial scan
	// can never strand the executor in single-key mode for the rest of its life. The
	// caller's recover reports Failed but does not touch e.keySet, and the return
	// expression below reads none of e.keySet, so deferring the restore is identical
	// on the success path and strictly safer on panic.
	defer func() { e.keySet = dual }()
	result, candidates, inventoryErr := e.migrationInventoryLocked(configured)
	return inventoryErr == nil && len(candidates) == 0 && result.Decision.Ready &&
		result.Decision.Reason == QuarantineDualKeyReady
}

func (e *FileExecutor) activeSwitchInventoryLocked(configured []string) (
	QuarantineActiveSwitchResult, error,
) {
	result := activeSwitchFixedResult(OutcomeRejected, QuarantineActiveSwitchBlocked)
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!e.keySet.HasPrevious() {
		return QuarantineActiveSwitchResult{}, ErrExecutorUnavailable
	}
	if _, err := e.preflightEvidenceHolds(configured); err != nil {
		return QuarantineActiveSwitchResult{}, ErrExecutorUnavailable
	}
	snapshot, err := e.ledger.migrationPreflightSnapshot()
	if err != nil {
		return QuarantineActiveSwitchResult{}, ErrExecutorUnavailable
	}
	activeIdentity, activeOK := e.keySet.ActiveIdentity()
	previousIdentity, previousOK := e.keySet.PreviousIdentity()
	if !activeOK || !previousOK {
		return QuarantineActiveSwitchResult{}, ErrExecutorUnavailable
	}
	result.Summary.TotalRecords = len(snapshot.quarantines)
	expected := map[string]struct{}{
		ledgerFileName: {}, retentionHoldFileName: {}, retentionStatusFileName: {},
	}
	for requestID, record := range snapshot.quarantines {
		migration, migrationFound := snapshot.migrations[requestID]
		retention, retentionFound := snapshot.retentions[requestID]
		if validPreflightObjectName(requestID, record.ObjectName) {
			expected[record.ObjectName] = struct{}{}
		}
		if migrationFound {
			expected[migration.SourceObjectName] = struct{}{}
			expected[migration.DestinationObjectName] = struct{}{}
		}
		if record.Version != QuarantineKeyIdentityRecordVersion {
			result.Summary.BlockedLegacy++
			continue
		}
		if record.KeyIdentity != activeIdentity && record.KeyIdentity != previousIdentity {
			result.Summary.UnknownIdentityV3++
			continue
		}
		facts, sourceName, destinationName, factsOK := e.migrationPreflightFacts(
			requestID, record, migration, migrationFound, retention, retentionFound, false,
			record.KeyIdentity,
		)
		if sourceName != "" {
			expected[sourceName] = struct{}{}
		}
		if destinationName != "" {
			expected[destinationName] = struct{}{}
		}
		if !factsOK {
			result.Summary.Conflicts++
			continue
		}
		decision := PlanQuarantineV2Migration(QuarantineMigrationPolicy{
			Enabled: true, ExclusiveAccess: true, SingleKeyMode: true,
		}, facts)
		switch decision.Reason {
		case QuarantineMigrationRetired:
			result.Summary.RetiredWithoutObject++
		case QuarantineMigrationAlreadyV3:
			if record.KeyIdentity == activeIdentity {
				result.Summary.ActiveV3++
			} else {
				result.Summary.PreviousV3++
			}
		default:
			result.Summary.Conflicts++
		}
	}
	for requestID := range snapshot.migrations {
		if _, found := snapshot.quarantines[requestID]; !found {
			result.UntrackedLedgerRecords++
		}
	}
	for requestID := range snapshot.retentions {
		if _, found := snapshot.quarantines[requestID]; !found {
			result.UntrackedLedgerRecords++
		}
	}
	result.VaultEntries, result.UntrackedVaultEntries, err = e.scanMigrationVault(expected)
	if err != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!validActiveSwitchSummary(result.Summary) {
		return QuarantineActiveSwitchResult{}, ErrExecutorUnavailable
	}
	return result, nil
}

func activeSwitchFixedResult(outcome, reason string) QuarantineActiveSwitchResult {
	return QuarantineActiveSwitchResult{Outcome: outcome, Reason: reason}
}

func newActiveSwitchRecord(oldActiveIdentity, newActiveIdentity string,
	preparedUnix int64,
) quarantineActiveSwitchRecord {
	record := quarantineActiveSwitchRecord{
		Version: 1, State: QuarantineActiveSwitchPrepared,
		OldActiveIdentity: oldActiveIdentity, NewActiveIdentity: newActiveIdentity,
		PreparedUnix: preparedUnix,
	}
	record.Fingerprint = activeSwitchRecordFingerprint(record)
	return record
}

func activeSwitchRecordFingerprint(record quarantineActiveSwitchRecord) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, keySwitchDomain)
	for _, value := range []string{
		strconv.Itoa(record.Version), record.State, record.OldActiveIdentity,
		record.NewActiveIdentity, strconv.FormatInt(record.PreparedUnix, 10),
		strconv.FormatInt(record.ActivatedUnix, 10),
	} {
		_, _ = hash.Write([]byte{0})
		_, _ = io.WriteString(hash, value)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validActiveSwitchRecord(record quarantineActiveSwitchRecord) bool {
	if record.Version != 1 || !validQuarantineKeyIdentity(record.OldActiveIdentity) ||
		!validQuarantineKeyIdentity(record.NewActiveIdentity) ||
		record.OldActiveIdentity == record.NewActiveIdentity || record.PreparedUnix <= 0 ||
		record.Fingerprint != activeSwitchRecordFingerprint(record) {
		return false
	}
	switch record.State {
	case QuarantineActiveSwitchPrepared:
		return record.ActivatedUnix == 0
	case QuarantineActiveSwitchActivated:
		return record.ActivatedUnix >= record.PreparedUnix
	default:
		return false
	}
}

func (l *fileLedger) getActiveSwitch() (quarantineActiveSwitchRecord, bool, error) {
	var record quarantineActiveSwitchRecord
	var found bool
	if l == nil || l.db == nil {
		return record, false, ErrExecutorUnavailable
	}
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(keySwitchBucketName))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		key, value := cursor.First()
		if key == nil {
			return ErrExecutorUnavailable
		}
		if string(key) != keySwitchRecordKey || value == nil || len(value) > maxKeySwitchBytes {
			return ErrExecutorUnavailable
		}
		if nextKey, _ := cursor.Next(); nextKey != nil {
			return ErrExecutorUnavailable
		}
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&record) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
			!validActiveSwitchRecord(record) {
			return ErrExecutorUnavailable
		}
		found = true
		return nil
	})
	if err != nil {
		return quarantineActiveSwitchRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putPreparedActiveSwitch(record quarantineActiveSwitchRecord) error {
	if l == nil || l.db == nil || l.db.IsReadOnly() ||
		record.State != QuarantineActiveSwitchPrepared || !validActiveSwitchRecord(record) {
		return ErrExecutorUnavailable
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxKeySwitchBytes {
		return ErrExecutorUnavailable
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		bucket, createErr := tx.CreateBucketIfNotExists([]byte(keySwitchBucketName))
		if createErr != nil || bucket.Stats().KeyN != 0 {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(keySwitchRecordKey), encoded)
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func (l *fileLedger) activateActiveSwitch(expected,
	activated quarantineActiveSwitchRecord,
) error {
	if l == nil || l.db == nil || l.db.IsReadOnly() ||
		expected.State != QuarantineActiveSwitchPrepared ||
		activated.State != QuarantineActiveSwitchActivated || !validActiveSwitchRecord(expected) ||
		!validActiveSwitchRecord(activated) || expected.OldActiveIdentity != activated.OldActiveIdentity ||
		expected.NewActiveIdentity != activated.NewActiveIdentity ||
		expected.PreparedUnix != activated.PreparedUnix {
		return ErrExecutorUnavailable
	}
	expectedBytes, err := json.Marshal(expected)
	if err != nil {
		return ErrExecutorUnavailable
	}
	activatedBytes, err := json.Marshal(activated)
	if err != nil || len(activatedBytes) > maxKeySwitchBytes {
		return ErrExecutorUnavailable
	}
	if err := l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(keySwitchBucketName))
		if bucket == nil || string(bucket.Get([]byte(keySwitchRecordKey))) != string(expectedBytes) {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(keySwitchRecordKey), activatedBytes)
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func validatePrivateMasterKeyFiles(activePath, previousPath, expectedActiveIdentity,
	expectedPreviousIdentity string,
) error {
	activeParent, activeBase, activeFD, err := openTrustedKeyParent(activePath)
	if err != nil {
		return ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(activeFD) }()
	previousParent, previousBase, previousFD, err := openTrustedKeyParent(previousPath)
	if err != nil {
		return ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(previousFD) }()
	if activeParent == previousParent && activeBase == previousBase ||
		!trustedKeyParentUnchanged(activeParent, activeFD) ||
		!trustedKeyParentUnchanged(previousParent, previousFD) ||
		!strictKeyIdentityAt(activeFD, activeBase, expectedActiveIdentity) ||
		!strictKeyIdentityAt(previousFD, previousBase, expectedPreviousIdentity) {
		return ErrExecutorUnavailable
	}
	return nil
}

func swapPrivateMasterKeyFiles(activePath, previousPath, expectedActiveIdentity,
	expectedPreviousIdentity string,
) (bool, error) {
	activeParent, activeBase, activeFD, err := openTrustedKeyParent(activePath)
	if err != nil {
		return false, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(activeFD) }()
	previousParent, previousBase, previousFD, err := openTrustedKeyParent(previousPath)
	if err != nil {
		return false, ErrExecutorUnavailable
	}
	defer func() { _ = unix.Close(previousFD) }()
	if activeParent == previousParent && activeBase == previousBase ||
		!trustedKeyParentUnchanged(activeParent, activeFD) ||
		!trustedKeyParentUnchanged(previousParent, previousFD) ||
		!strictKeyIdentityAt(activeFD, activeBase, expectedActiveIdentity) ||
		!strictKeyIdentityAt(previousFD, previousBase, expectedPreviousIdentity) {
		return false, ErrExecutorUnavailable
	}
	if err := unix.Renameat2(activeFD, activeBase, previousFD, previousBase, unix.RENAME_EXCHANGE); err != nil {
		return false, ErrExecutorUnavailable
	}
	if !trustedKeyParentUnchanged(activeParent, activeFD) ||
		!trustedKeyParentUnchanged(previousParent, previousFD) ||
		!strictKeyIdentityAt(activeFD, activeBase, expectedPreviousIdentity) ||
		!strictKeyIdentityAt(previousFD, previousBase, expectedActiveIdentity) {
		return true, ErrExecutorUnavailable
	}
	if unix.Fsync(activeFD) != nil {
		return true, ErrExecutorUnavailable
	}
	if !sameOpenDirectory(activeFD, previousFD) && unix.Fsync(previousFD) != nil {
		return true, ErrExecutorUnavailable
	}
	if !trustedKeyParentUnchanged(activeParent, activeFD) ||
		!trustedKeyParentUnchanged(previousParent, previousFD) {
		return true, ErrExecutorUnavailable
	}
	return true, nil
}

func openTrustedKeyParent(path string) (string, string, int, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
		return "", "", -1, ErrExecutorUnavailable
	}
	parentPath := filepath.Dir(path)
	current, err := unix.Open(string(filepath.Separator),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil || !trustedKeyDirectory(current) {
		if current >= 0 {
			_ = unix.Close(current)
		}
		return "", "", -1, ErrExecutorUnavailable
	}
	parts := strings.Split(strings.TrimPrefix(parentPath, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(current, part,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil || !trustedKeyDirectory(next) {
			if next >= 0 {
				_ = unix.Close(next)
			}
			return "", "", -1, ErrExecutorUnavailable
		}
		current = next
	}
	return parentPath, filepath.Base(path), current, nil
}

func strictKeyIdentityAt(parentFD int, name, expectedIdentity string) bool {
	fd, err := unix.Openat(parentFD, name,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), "host-response-switch-key")
	if file == nil {
		_ = unix.Close(fd)
		return false
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size != QuarantineMasterKeyBytes ||
		stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	key, readErr := io.ReadAll(io.LimitReader(file, QuarantineMasterKeyBytes+1))
	defer zeroBytes(key)
	return readErr == nil && len(key) == QuarantineMasterKeyBytes &&
		DeriveQuarantineKeyIdentity(key) == expectedIdentity
}

func trustedKeyParentUnchanged(path string, fd int) bool {
	if !trustedKeyDirectory(fd) {
		return false
	}
	var held, current unix.Stat_t
	return unix.Fstat(fd, &held) == nil && unix.Stat(path, &current) == nil &&
		held.Dev == current.Dev && held.Ino == current.Ino &&
		current.Mode&unix.S_IFMT == unix.S_IFDIR
}

func sameOpenDirectory(first, second int) bool {
	var firstStat, secondStat unix.Stat_t
	return unix.Fstat(first, &firstStat) == nil && unix.Fstat(second, &secondStat) == nil &&
		firstStat.Dev == secondStat.Dev && firstStat.Ino == secondStat.Ino
}
