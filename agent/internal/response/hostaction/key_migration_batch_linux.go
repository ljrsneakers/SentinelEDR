//go:build linux

package hostaction

import (
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// OpenQuarantineMigrationExecutor opens only an existing vault and ledger. It
// takes bbolt's exclusive writer lock, which fails while the Agent or another
// stopped-Agent maintenance tool owns the ledger. No bucket is created here;
// initialization happens only after a full inventory admits real candidates.
func OpenQuarantineMigrationExecutor(vaultDir string, masterKey []byte) (*FileExecutor, error) {
	if len(masterKey) != QuarantineMasterKeyBytes {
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
	keySet, err := NewQuarantineKeySet(masterKey, nil)
	if err != nil {
		_ = unix.Close(vaultFD)
		return nil, ErrExecutorUnavailable
	}
	executor := &FileExecutor{
		roots: make(map[string]pinnedRoot), vaultPath: vaultPath, vaultFD: vaultFD, keySet: keySet,
	}
	copy(executor.key[:], masterKey)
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
	if _, found, markerErr := ledger.getActiveSwitch(); markerErr != nil || found {
		return fail()
	}
	if _, found, markerErr := ledger.getActiveRollback(); markerErr != nil || found {
		return fail()
	}
	if _, found, markerErr := ledger.getPreviousKeyRetirement(); markerErr != nil || found {
		return fail()
	}
	return executor, nil
}

// MigrateQuarantineV2Batch migrates a deterministic, bounded prefix of the
// fully authenticated local inventory. Unsafe categories block the entire
// batch before bucket or object mutation. Each candidate is re-authenticated
// by the existing single-object crash-safe executor before any side effect.
func (e *FileExecutor) MigrateQuarantineV2Batch(policy QuarantineMigrationPolicy,
	configuredEvidenceHoldIDs []string, limit int,
) (result QuarantineMigrationBatchResult) {
	result = QuarantineMigrationBatchResult{Outcome: OutcomeRejected, Reason: QuarantineMigrationBatchBlocked}
	defer func() {
		if recover() != nil {
			result = QuarantineMigrationBatchResult{Outcome: OutcomeFailed, Reason: QuarantineMigrationBatchFailed}
		}
	}()
	if e == nil || !validMigrationExecutorPolicy(policy, e) || limit < 1 ||
		limit > MaxQuarantineMigrationBatch {
		return result
	}
	initial, candidates, err := e.migrationInventory(policy, configuredEvidenceHoldIDs)
	if err != nil {
		result.Outcome, result.Reason = OutcomeFailed, QuarantineMigrationBatchFailed
		return result
	}
	result.Scanned = initial.Summary.TotalRecords
	result.Eligible = len(candidates)
	result.Remaining = len(candidates)
	if !migrationBatchInventoryAllowed(initial, len(candidates)) {
		return result
	}
	if len(candidates) == 0 {
		result.Outcome, result.Reason, result.Complete = OutcomeSucceeded, QuarantineMigrationBatchCompleted, true
		return result
	}
	if e.ensureMigrationBuckets() != nil {
		result.Outcome, result.Reason = OutcomeFailed, QuarantineMigrationBatchFailed
		return result
	}
	batchSize := min(limit, len(candidates))
	for _, requestID := range candidates[:batchSize] {
		held, holdErr := e.migrationCandidateHeld(configuredEvidenceHoldIDs, requestID)
		if holdErr != nil {
			result.Outcome, result.Reason = OutcomeFailed, QuarantineMigrationBatchFailed
			return result
		}
		if held {
			return result
		}
		item := e.MigrateQuarantineV2(policy, QuarantineMigrationRequest{QuarantineRequestID: requestID})
		result.Attempted++
		if item.Outcome != OutcomeSucceeded {
			result.Outcome, result.Reason = item.Outcome, QuarantineMigrationBatchFailed
			return result
		}
		result.Succeeded++
		result.Remaining--
		if item.Replayed {
			result.Replayed++
		}
	}
	final, remaining, err := e.migrationInventory(policy, configuredEvidenceHoldIDs)
	if err != nil || !migrationBatchInventoryAllowed(final, len(remaining)) {
		result.Outcome, result.Reason = OutcomeFailed, QuarantineMigrationBatchFailed
		return result
	}
	result.Remaining = len(remaining)
	if len(remaining) == 0 {
		result.Outcome, result.Reason, result.Complete = OutcomeSucceeded, QuarantineMigrationBatchCompleted, true
		return result
	}
	result.Outcome, result.Reason = OutcomeReady, QuarantineMigrationBatchLimit
	return result
}

func migrationBatchInventoryAllowed(result QuarantineMigrationPreflightResult, candidateCount int) bool {
	summary := result.Summary
	return candidateCount >= 0 && candidateCount <= MaxQuarantineMigrationRecords &&
		candidateCount == summary.BlockedV2+summary.MigrationInProgress &&
		summary.BlockedLegacyV1 == 0 && summary.BlockedHeldV2 == 0 &&
		summary.MigrationConflicts == 0 && summary.UnknownIdentityV3 == 0 &&
		result.UntrackedVaultEntries == 0 && result.UntrackedLedgerRecords == 0
}

func (e *FileExecutor) ensureMigrationBuckets() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || e.ledger.db == nil ||
		!directoryUnchanged(e.vaultPath, e.vaultFD) {
		return ErrExecutorUnavailable
	}
	if err := e.ledger.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(ledgerBucketName)) == nil {
			return ErrExecutorUnavailable
		}
		if _, err := tx.CreateBucketIfNotExists([]byte(migrationBucketName)); err != nil {
			return ErrExecutorUnavailable
		}
		if _, err := tx.CreateBucketIfNotExists([]byte(retentionBucketName)); err != nil {
			return ErrExecutorUnavailable
		}
		return nil
	}); err != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return ErrExecutorUnavailable
	}
	return nil
}

func (e *FileExecutor) migrationCandidateHeld(configured []string, requestID string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return false, ErrExecutorUnavailable
	}
	holds, err := e.preflightEvidenceHolds(configured)
	if err != nil {
		return false, ErrExecutorUnavailable
	}
	_, held := holds[requestID]
	return held, nil
}

func openExistingFileLedgerExclusive(vaultFD int) (*fileLedger, error) {
	fd, err := unix.Openat(vaultFD, ledgerFileName,
		unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	anchor := os.NewFile(uintptr(fd), "host-action-ledger-exclusive-anchor")
	if anchor == nil {
		_ = unix.Close(fd)
		return nil, ErrExecutorUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) ||
		stat.Size <= 0 || stat.Size > maxMigrationLedgerFileBytes {
		_ = anchor.Close()
		return nil, ErrExecutorUnavailable
	}
	db, err := bolt.Open(fmt.Sprintf("/proc/self/fd/%d", fd), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil || db.IsReadOnly() {
		if db != nil {
			_ = db.Close()
		}
		_ = anchor.Close()
		return nil, ErrExecutorUnavailable
	}
	ledger := &fileLedger{db: db, anchor: anchor}
	if err := db.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(ledgerBucketName)) == nil {
			return ErrExecutorUnavailable
		}
		return nil
	}); err != nil {
		_ = ledger.close()
		return nil, ErrExecutorUnavailable
	}
	return ledger, nil
}
