//go:build linux

package hostaction

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const maxMigrationLedgerFileBytes = 1 << 30

type migrationPreflightSnapshot struct {
	quarantines map[string]ledgerRecord
	migrations  map[string]quarantineMigrationLedgerRecord
	retentions  map[string]retentionLedgerRecord
}

// OpenMigrationPreflightInspector opens an existing vault without creating a
// file or bucket. bbolt ReadOnly locking fails while the running Agent owns the
// writer lock, so an operator confirmation alone cannot establish exclusivity.
func OpenMigrationPreflightInspector(vaultDir string, masterKey []byte) (*FileExecutor, error) {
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
	ledger, err := openFileLedgerReadOnly(vaultFD)
	if err != nil {
		return fail()
	}
	executor.ledger = ledger
	return executor, nil
}

// MigrationPreflight performs a bounded, read-only inventory while the Agent
// is stopped. configuredEvidenceHoldIDs is a local startup projection; it is
// unioned with the private vault registry and never returned to the caller.
func (e *FileExecutor) MigrationPreflight(policy QuarantineMigrationPolicy,
	configuredEvidenceHoldIDs []string,
) (result QuarantineMigrationPreflightResult, err error) {
	result, _, err = e.migrationInventory(policy, configuredEvidenceHoldIDs)
	return result, err
}

func (e *FileExecutor) migrationInventory(policy QuarantineMigrationPolicy,
	configuredEvidenceHoldIDs []string,
) (result QuarantineMigrationPreflightResult, candidates []string, err error) {
	defer func() {
		if recover() != nil {
			result = QuarantineMigrationPreflightResult{}
			candidates = nil
			err = ErrExecutorUnavailable
		}
	}()
	if e == nil || !validMigrationExecutorPolicy(policy, e) {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.migrationInventoryLocked(configuredEvidenceHoldIDs)
}

func (e *FileExecutor) migrationInventoryLocked(configuredEvidenceHoldIDs []string) (
	result QuarantineMigrationPreflightResult, candidates []string, err error,
) {
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}
	holds, err := e.preflightEvidenceHolds(configuredEvidenceHoldIDs)
	if err != nil {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}
	snapshot, err := e.ledger.migrationPreflightSnapshot()
	if err != nil {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}
	activeIdentity, ok := e.keySet.ActiveIdentity()
	if !ok {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}

	result.Summary.ExclusiveAccess = true
	result.Summary.SingleKeyMode = true
	result.Summary.TotalRecords = len(snapshot.quarantines)
	expectedEntries := map[string]struct{}{
		ledgerFileName: {}, retentionHoldFileName: {}, retentionStatusFileName: {},
	}
	for requestID, record := range snapshot.quarantines {
		migration, migrationFound := snapshot.migrations[requestID]
		retention, retentionFound := snapshot.retentions[requestID]
		_, held := holds[requestID]
		if classifyMigrationPreflightRecord(
			e, &result.Summary, expectedEntries, requestID, record, migration,
			migrationFound, retention, retentionFound, held, activeIdentity,
		) {
			candidates = append(candidates, requestID)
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
	result.VaultEntries, result.UntrackedVaultEntries, err = e.scanMigrationVault(expectedEntries)
	if err != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return QuarantineMigrationPreflightResult{}, nil, ErrExecutorUnavailable
	}
	result.Decision = EvaluateQuarantineDualKeyPreflight(result.Summary)
	if result.UntrackedLedgerRecords > 0 || result.UntrackedVaultEntries > 0 {
		result.Decision = QuarantineDualKeyPreflightDecision{Reason: QuarantineDualKeyConflictBlocked}
	}
	sort.Strings(candidates)
	return result, candidates, nil
}

func (e *FileExecutor) preflightEvidenceHolds(configured []string) (map[string]struct{}, error) {
	if len(configured) > maxLedgerEntries {
		return nil, ErrExecutorUnavailable
	}
	local, err := e.loadRetentionEvidenceHolds()
	if err != nil || len(local)+len(configured) > 2*maxLedgerEntries {
		return nil, ErrExecutorUnavailable
	}
	holds := make(map[string]struct{}, len(local)+len(configured))
	for _, requestID := range local {
		holds[requestID] = struct{}{}
	}
	configuredSeen := make(map[string]struct{}, len(configured))
	for _, requestID := range configured {
		if !validUUID(requestID) {
			return nil, ErrExecutorUnavailable
		}
		if _, duplicate := configuredSeen[requestID]; duplicate {
			return nil, ErrExecutorUnavailable
		}
		configuredSeen[requestID] = struct{}{}
		holds[requestID] = struct{}{}
	}
	if len(holds) > maxLedgerEntries {
		return nil, ErrExecutorUnavailable
	}
	return holds, nil
}

func classifyMigrationPreflightRecord(e *FileExecutor, summary *QuarantineDualKeyPreflightSummary,
	expected map[string]struct{}, requestID string, record ledgerRecord,
	migration quarantineMigrationLedgerRecord, migrationFound bool,
	retention retentionLedgerRecord, retentionFound, held bool, activeIdentity string,
) bool {
	if validPreflightObjectName(requestID, record.ObjectName) {
		expected[record.ObjectName] = struct{}{}
	}
	if migrationFound {
		expected[migration.SourceObjectName] = struct{}{}
		expected[migration.DestinationObjectName] = struct{}{}
	}
	if record.Version == 1 {
		summary.BlockedLegacyV1++
		return false
	}
	if record.Version == QuarantineKeyIdentityRecordVersion && record.KeyIdentity != activeIdentity {
		summary.UnknownIdentityV3++
		return false
	}
	facts, sourceName, destinationName, ok := e.migrationPreflightFacts(
		requestID, record, migration, migrationFound, retention, retentionFound, held, activeIdentity,
	)
	if sourceName != "" {
		expected[sourceName] = struct{}{}
	}
	if destinationName != "" {
		expected[destinationName] = struct{}{}
	}
	if !ok {
		summary.MigrationConflicts++
		return false
	}
	decision := PlanQuarantineV2Migration(QuarantineMigrationPolicy{
		Enabled: true, ExclusiveAccess: true, SingleKeyMode: true,
	}, facts)
	switch {
	case decision.Reason == QuarantineMigrationRetired:
		summary.RetiredWithoutObject++
		return false
	case decision.Reason == QuarantineMigrationEvidenceHold:
		summary.BlockedHeldV2++
		return false
	case decision.Reason == QuarantineMigrationAlreadyV3:
		summary.ActiveV3++
		return false
	case decision.Action == QuarantineMigrationActionPrepare:
		summary.BlockedV2++
		return true
	case decision.Reason == QuarantineMigrationReady:
		summary.MigrationInProgress++
		return true
	default:
		summary.MigrationConflicts++
		return false
	}
}

func (e *FileExecutor) migrationPreflightFacts(requestID string, record ledgerRecord,
	migration quarantineMigrationLedgerRecord, migrationFound bool,
	retention retentionLedgerRecord, retentionFound, held bool, activeIdentity string,
) (QuarantineMigrationFacts, string, string, bool) {
	facts := QuarantineMigrationFacts{
		QuarantineRequestID: requestID, LedgerVersion: record.Version,
		LedgerState: record.State, LedgerKeyIdentity: record.KeyIdentity,
		ActiveKeyIdentity: activeIdentity, EvidenceHold: held,
	}
	if migrationFound {
		facts.MigrationState = migration.State
	}
	if retentionFound {
		facts.RetentionState = retention.State
	}
	metadata, err := e.openQuarantineMetadata(requestID, record)
	if err != nil {
		return facts, "", "", false
	}
	facts.MetadataAuthenticated = true
	sourceName := objectNameForVersion(requestID, metadata.ExpectedSHA256, 2)
	destinationName := objectNameForVersion(
		requestID, metadata.ExpectedSHA256, QuarantineKeyIdentityRecordVersion,
	)
	if migrationFound && (migration.SourceObjectName != sourceName ||
		migration.DestinationObjectName != destinationName) {
		return facts, sourceName, destinationName, false
	}
	sourcePresent, sourceAuthenticated, sourceOK := e.preflightObject(
		sourceName, metadata, 2, "",
	)
	destinationPresent, destinationAuthenticated, destinationOK := e.preflightObject(
		destinationName, metadata, QuarantineKeyIdentityRecordVersion, activeIdentity,
	)
	if !sourceOK || !destinationOK {
		return facts, sourceName, destinationName, false
	}
	facts.SourceV2ObjectPresent = sourcePresent
	facts.SourceV2ObjectAuthenticated = sourceAuthenticated
	facts.DestinationV3ObjectPresent = destinationPresent
	facts.DestinationV3Authenticated = destinationAuthenticated
	facts.LedgerReferencesDestinationV3 = record.Version == QuarantineKeyIdentityRecordVersion &&
		record.ObjectName == destinationName
	if record.Version == 2 && record.ObjectName != sourceName {
		return facts, sourceName, destinationName, false
	}
	return facts, sourceName, destinationName, true
}

func (e *FileExecutor) preflightObject(name string, metadata quarantineMetadata,
	version int, keyIdentity string,
) (bool, bool, bool) {
	object, stat, missing, err := e.openPinnedMigrationObject(name)
	if object != nil {
		defer func() { _ = object.Close() }()
	}
	if err != nil {
		return false, false, false
	}
	if missing {
		return false, false, true
	}
	return true, e.verifyMigrationObject(object, stat, metadata, version, keyIdentity), true
}

func validPreflightObjectName(requestID, name string) bool {
	if !validUUID(requestID) || !strings.HasPrefix(name, requestID+"-") {
		return false
	}
	extension := ""
	switch {
	case strings.HasSuffix(name, ".sqv1"):
		extension = ".sqv1"
	case strings.HasSuffix(name, ".sqv2"):
		extension = ".sqv2"
	default:
		return false
	}
	digest := strings.TrimSuffix(strings.TrimPrefix(name, requestID+"-"), extension)
	return validSHA256(digest)
}

func (e *FileExecutor) scanMigrationVault(expected map[string]struct{}) (int, int, error) {
	if len(expected) > MaxQuarantineVaultEntries || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return 0, 0, ErrExecutorUnavailable
	}
	fd, err := unix.Openat(e.vaultFD, ".",
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, 0, ErrExecutorUnavailable
	}
	directory := os.NewFile(uintptr(fd), "host-action-migration-preflight")
	if directory == nil {
		_ = unix.Close(fd)
		return 0, 0, ErrExecutorUnavailable
	}
	defer func() { _ = directory.Close() }()
	entries, readErr := directory.ReadDir(MaxQuarantineVaultEntries + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) || len(entries) > MaxQuarantineVaultEntries {
		return 0, 0, ErrExecutorUnavailable
	}
	untracked := 0
	for _, entry := range entries {
		if _, found := expected[entry.Name()]; !found {
			untracked++
		}
	}
	return len(entries), untracked, nil
}

func (l *fileLedger) migrationPreflightSnapshot() (migrationPreflightSnapshot, error) {
	snapshot := migrationPreflightSnapshot{
		quarantines: make(map[string]ledgerRecord),
		migrations:  make(map[string]quarantineMigrationLedgerRecord),
		retentions:  make(map[string]retentionLedgerRecord),
	}
	if l == nil || l.db == nil {
		return migrationPreflightSnapshot{}, ErrExecutorUnavailable
	}
	err := l.db.View(func(tx *bolt.Tx) error {
		if err := scanQuarantinePreflightBucket(tx.Bucket([]byte(ledgerBucketName)),
			MaxQuarantineMigrationRecords, func(requestID string, value []byte) error {
				if len(value) > maxLedgerRecordBytes {
					return ErrExecutorUnavailable
				}
				var record ledgerRecord
				if json.Unmarshal(value, &record) != nil || !validLedgerRecord(record) {
					return ErrExecutorUnavailable
				}
				snapshot.quarantines[requestID] = record
				return nil
			}); err != nil {
			return err
		}
		if err := scanOptionalQuarantinePreflightBucket(tx.Bucket([]byte(migrationBucketName)),
			MaxQuarantineMigrationRecords, func(requestID string, value []byte) error {
				if len(value) > maxMigrationLedgerRecordBytes {
					return ErrExecutorUnavailable
				}
				var record quarantineMigrationLedgerRecord
				if json.Unmarshal(value, &record) != nil || !validMigrationLedgerRecord(requestID, record) {
					return ErrExecutorUnavailable
				}
				snapshot.migrations[requestID] = record
				return nil
			}); err != nil {
			return err
		}
		return scanOptionalQuarantinePreflightBucket(tx.Bucket([]byte(retentionBucketName)),
			MaxQuarantineMigrationRecords, func(requestID string, value []byte) error {
				if len(value) > maxRetentionLedgerRecordBytes {
					return ErrExecutorUnavailable
				}
				var record retentionLedgerRecord
				if json.Unmarshal(value, &record) != nil || !validRetentionLedgerRecord(record) {
					return ErrExecutorUnavailable
				}
				snapshot.retentions[requestID] = record
				return nil
			})
	})
	if err != nil {
		return migrationPreflightSnapshot{}, ErrExecutorUnavailable
	}
	return snapshot, nil
}

func openFileLedgerReadOnly(vaultFD int) (*fileLedger, error) {
	fd, err := unix.Openat(vaultFD, ledgerFileName,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	anchor := os.NewFile(uintptr(fd), "host-action-ledger-read-only-anchor")
	if anchor == nil {
		_ = unix.Close(fd)
		return nil, ErrExecutorUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		stat.Mode&0o077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Size <= 0 ||
		stat.Size > maxMigrationLedgerFileBytes {
		_ = anchor.Close()
		return nil, ErrExecutorUnavailable
	}
	db, err := bolt.Open("/proc/self/fd/"+strconv.Itoa(fd), 0o600, &bolt.Options{
		ReadOnly: true, Timeout: time.Second,
	})
	if err != nil || !db.IsReadOnly() {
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

func scanQuarantinePreflightBucket(bucket *bolt.Bucket, limit int,
	consume func(string, []byte) error,
) error {
	if bucket == nil || limit < 0 || consume == nil {
		return ErrExecutorUnavailable
	}
	count := 0
	return bucket.ForEach(func(key, value []byte) error {
		count++
		if count > limit || value == nil || !validUUID(string(key)) || len(value) == 0 {
			return ErrExecutorUnavailable
		}
		return consume(string(key), value)
	})
}

func scanOptionalQuarantinePreflightBucket(bucket *bolt.Bucket, limit int,
	consume func(string, []byte) error,
) error {
	if bucket == nil {
		return nil
	}
	return scanQuarantinePreflightBucket(bucket, limit, consume)
}
