//go:build linux

package hostaction

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	maxMigrationLedgerRecordBytes = 4096
	maxMigrationAdvanceSteps      = 5
)

// QuarantineMigrationRequest is local-only stopped-Agent input. EvidenceHold
// must be the frozen union of the local YAML and vault registry; this type must
// never be decoded from Center wire, managed config or an API request.
type QuarantineMigrationRequest struct {
	QuarantineRequestID string
	EvidenceHold        bool
}

type quarantineMigrationLedgerRecord struct {
	Version                    int    `json:"version"`
	Fingerprint                string `json:"fingerprint"`
	State                      string `json:"state"`
	QuarantineFingerprint      string `json:"quarantine_fingerprint"`
	SourceObjectName           string `json:"source_object_name"`
	DestinationObjectName      string `json:"destination_object_name"`
	KeyIdentity                string `json:"key_identity"`
	OriginalUpdatedUnix        int64  `json:"original_updated_unix"`
	SourceDevice               uint64 `json:"source_device"`
	SourceInode                uint64 `json:"source_inode"`
	SourceCiphertextBytes      int64  `json:"source_ciphertext_bytes"`
	DestinationDevice          uint64 `json:"destination_device,omitempty"`
	DestinationInode           uint64 `json:"destination_inode,omitempty"`
	DestinationCiphertextBytes int64  `json:"destination_ciphertext_bytes,omitempty"`
	UpdatedUnix                int64  `json:"updated_unix"`
}

// MigrationDryRun authenticates a fresh V2 candidate without mutating the
// vault or any bucket. Existing migration tombstones must be resumed through
// MigrateQuarantineV2, which revalidates every durable stage.
func (e *FileExecutor) MigrationDryRun(
	policy QuarantineMigrationPolicy, req QuarantineMigrationRequest,
) FileResult {
	return e.migrationDryRun(policy, req)
}

func (e *FileExecutor) migrationDryRun(
	policy QuarantineMigrationPolicy, req QuarantineMigrationRequest,
) (result FileResult) {
	result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || !validUUID(req.QuarantineRequestID) || !validMigrationExecutorPolicy(policy, e) {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}
	if _, found, err := e.ledger.getMigration(req.QuarantineRequestID); err != nil {
		result.Outcome = OutcomeFailed
		return result
	} else if found {
		result.Outcome = OutcomeRejected
		result.Replayed = true
		return result
	}
	quarantineRecord, found, err := e.ledger.get(req.QuarantineRequestID)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	if !found {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	if quarantineRecord.Version == QuarantineKeyIdentityRecordVersion {
		if e.authenticatedCurrentV3(req.QuarantineRequestID, quarantineRecord) {
			result.Outcome, result.Replayed = OutcomeSucceeded, true
			return result
		}
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	metadata, source, sourceStat, retentionState, outcome := e.loadFreshV2MigrationSource(
		req.QuarantineRequestID, quarantineRecord,
	)
	if source != nil {
		_ = source.Close()
	}
	if outcome != OutcomeReady {
		result.Outcome = outcome
		return result
	}
	activeIdentity, _ := e.keySet.ActiveIdentity()
	if !e.freshMigrationDestinationAbsent(metadata) {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	facts := freshMigrationFacts(req, quarantineRecord, sourceStat, retentionState, activeIdentity)
	decision := PlanQuarantineV2Migration(policy, facts)
	if decision.Action != QuarantineMigrationActionPrepare {
		result.Outcome = migrationDecisionOutcome(decision)
		return result
	}
	result.Outcome = OutcomeReady
	return result
}

// MigrateQuarantineV2 rewrites exactly one authenticated legacy V2 object.
// It is intentionally not wired to Agent startup, config, a scheduler, CLI,
// Center or API. The caller must stop the Agent and prove exclusive access.
func (e *FileExecutor) MigrateQuarantineV2(
	policy QuarantineMigrationPolicy, req QuarantineMigrationRequest,
) FileResult {
	return e.migrateQuarantineV2(policy, req)
}

func (e *FileExecutor) migrateQuarantineV2(
	policy QuarantineMigrationPolicy, req QuarantineMigrationRequest,
) (result FileResult) {
	result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.QuarantineRequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || !validUUID(req.QuarantineRequestID) || !validMigrationExecutorPolicy(policy, e) {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}

	migrationRecord, found, err := e.ledger.getMigration(req.QuarantineRequestID)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	result.Replayed = found
	if !found {
		prepared, outcome := e.prepareQuarantineMigration(policy, req)
		if outcome != OutcomeReady {
			result.Outcome = outcome
			return result
		}
		migrationRecord = prepared
	}

	for step := 0; step < maxMigrationAdvanceSteps; step++ {
		if req.EvidenceHold && migrationRecord.State != QuarantineMigrationSucceeded {
			result.Outcome = OutcomeRejected
			return result
		}
		switch migrationRecord.State {
		case QuarantineMigrationPrepared:
			migrationRecord, result.Outcome = e.commitMigrationV3Object(req.QuarantineRequestID, migrationRecord)
		case QuarantineMigrationObjectCommitted:
			migrationRecord, result.Outcome = e.commitMigrationLedgerSwitch(req.QuarantineRequestID, migrationRecord)
		case QuarantineMigrationLedgerCommitted:
			migrationRecord, result.Outcome = e.deleteMigrationV2Object(req.QuarantineRequestID, migrationRecord)
		case QuarantineMigrationSucceeded:
			if e.verifyCompletedMigration(req.QuarantineRequestID, migrationRecord) {
				result.Outcome = OutcomeSucceeded
				return result
			}
			result.Outcome = OutcomeStaleOrUnsafe
			return result
		case QuarantineMigrationStale:
			result.Outcome = OutcomeStaleOrUnsafe
			return result
		default:
			result.Outcome = OutcomeFailed
			return result
		}
		if result.Outcome != OutcomeReady {
			return result
		}
	}
	result.Outcome = OutcomeExecutionUnknown
	return result
}

func (e *FileExecutor) prepareQuarantineMigration(
	policy QuarantineMigrationPolicy, req QuarantineMigrationRequest,
) (quarantineMigrationLedgerRecord, string) {
	quarantineRecord, found, err := e.ledger.get(req.QuarantineRequestID)
	if err != nil {
		return quarantineMigrationLedgerRecord{}, OutcomeFailed
	}
	if !found {
		return quarantineMigrationLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	if quarantineRecord.Version == QuarantineKeyIdentityRecordVersion {
		if e.authenticatedCurrentV3(req.QuarantineRequestID, quarantineRecord) {
			return quarantineMigrationLedgerRecord{}, OutcomeSucceeded
		}
		return quarantineMigrationLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	metadata, source, sourceStat, retentionState, outcome := e.loadFreshV2MigrationSource(
		req.QuarantineRequestID, quarantineRecord,
	)
	if source != nil {
		defer func() { _ = source.Close() }()
	}
	if outcome != OutcomeReady {
		return quarantineMigrationLedgerRecord{}, outcome
	}
	activeIdentity, ok := e.keySet.ActiveIdentity()
	if !ok {
		return quarantineMigrationLedgerRecord{}, OutcomeFailed
	}
	if !e.freshMigrationDestinationAbsent(metadata) {
		return quarantineMigrationLedgerRecord{}, OutcomeStaleOrUnsafe
	}
	decision := PlanQuarantineV2Migration(
		policy, freshMigrationFacts(req, quarantineRecord, sourceStat, retentionState, activeIdentity),
	)
	if decision.Action != QuarantineMigrationActionPrepare {
		return quarantineMigrationLedgerRecord{}, migrationDecisionOutcome(decision)
	}
	record := quarantineMigrationLedgerRecord{
		Version: 1, State: QuarantineMigrationPrepared,
		QuarantineFingerprint: quarantineRecord.Fingerprint,
		SourceObjectName:      metadata.ObjectName,
		DestinationObjectName: objectNameForVersion(
			req.QuarantineRequestID, metadata.ExpectedSHA256, QuarantineKeyIdentityRecordVersion,
		),
		KeyIdentity: activeIdentity, OriginalUpdatedUnix: quarantineRecord.UpdatedUnix,
		SourceDevice: uint64(sourceStat.Dev), SourceInode: sourceStat.Ino,
		SourceCiphertextBytes: sourceStat.Size, UpdatedUnix: time.Now().Unix(),
	}
	record.Fingerprint = migrationRecordFingerprint(req.QuarantineRequestID, record)
	if e.ledger.putMigration(req.QuarantineRequestID, record) != nil {
		return quarantineMigrationLedgerRecord{}, OutcomeFailed
	}
	return record, OutcomeReady
}

func (e *FileExecutor) loadFreshV2MigrationSource(
	requestID string, quarantineRecord ledgerRecord,
) (quarantineMetadata, *os.File, unix.Stat_t, string, string) {
	var empty unix.Stat_t
	if quarantineRecord.Version != 2 || quarantineRecord.State != ledgerSucceeded ||
		quarantineRecord.KeyIdentity != "" {
		return quarantineMetadata{}, nil, empty, "", OutcomeStaleOrUnsafe
	}
	retentionRecord, retentionFound, err := e.ledger.getRetention(requestID)
	if err != nil {
		return quarantineMetadata{}, nil, empty, "", OutcomeFailed
	}
	retentionState := ""
	if retentionFound {
		retentionState = retentionRecord.State
		if retentionState == retentionSucceeded {
			if vaultEntryMissing(e.vaultFD, quarantineRecord.ObjectName) {
				return quarantineMetadata{}, nil, empty, retentionState, OutcomeSucceeded
			}
			return quarantineMetadata{}, nil, empty, retentionState, OutcomeStaleOrUnsafe
		}
		if retentionState == retentionPrepared || retentionState == retentionStale {
			return quarantineMetadata{}, nil, empty, retentionState, OutcomeRejected
		}
	}
	metadata, err := e.openQuarantineMetadata(requestID, quarantineRecord)
	if err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return quarantineMetadata{}, nil, empty, retentionState, OutcomeStaleOrUnsafe
		}
		return quarantineMetadata{}, nil, empty, retentionState, OutcomeFailed
	}
	source, sourceStat, missing, err := e.openPinnedMigrationObject(metadata.ObjectName)
	if err != nil || missing {
		if err != nil && !errors.Is(err, ErrUnsafeTarget) {
			return quarantineMetadata{}, nil, empty, retentionState, OutcomeFailed
		}
		return quarantineMetadata{}, nil, empty, retentionState, OutcomeStaleOrUnsafe
	}
	if !e.verifyMigrationObject(source, sourceStat, metadata, 2, "") {
		_ = source.Close()
		return quarantineMetadata{}, nil, empty, retentionState, OutcomeStaleOrUnsafe
	}
	return metadata, source, sourceStat, retentionState, OutcomeReady
}

func freshMigrationFacts(req QuarantineMigrationRequest, quarantineRecord ledgerRecord,
	sourceStat unix.Stat_t, retentionState, activeIdentity string,
) QuarantineMigrationFacts {
	return QuarantineMigrationFacts{
		QuarantineRequestID: req.QuarantineRequestID,
		LedgerVersion:       quarantineRecord.Version, LedgerState: quarantineRecord.State,
		LedgerKeyIdentity: quarantineRecord.KeyIdentity, ActiveKeyIdentity: activeIdentity,
		MetadataAuthenticated: true, SourceV2ObjectPresent: sourceStat.Size > 0,
		SourceV2ObjectAuthenticated: sourceStat.Size > 0,
		EvidenceHold:                req.EvidenceHold, RetentionState: retentionState,
		MigrationState: QuarantineMigrationAbsent,
	}
}

func (e *FileExecutor) freshMigrationDestinationAbsent(metadata quarantineMetadata) bool {
	name := objectNameForVersion(
		metadata.QuarantineRequestID, metadata.ExpectedSHA256, QuarantineKeyIdentityRecordVersion,
	)
	object, _, missing, err := e.openPinnedMigrationObject(name)
	if object != nil {
		_ = object.Close()
	}
	return err == nil && missing
}

func (e *FileExecutor) commitMigrationV3Object(requestID string,
	record quarantineMigrationLedgerRecord,
) (quarantineMigrationLedgerRecord, string) {
	quarantineRecord, found, err := e.ledger.get(requestID)
	if err != nil || !found {
		return record, OutcomeFailed
	}
	if !migrationRecordMatchesV2(requestID, record, quarantineRecord) {
		return e.finishMigrationStale(requestID, record)
	}
	metadata, err := e.openQuarantineMetadata(requestID, quarantineRecord)
	if err != nil || metadata.ObjectName != record.SourceObjectName ||
		objectNameForVersion(requestID, metadata.ExpectedSHA256, QuarantineKeyIdentityRecordVersion) !=
			record.DestinationObjectName {
		return e.finishMigrationStale(requestID, record)
	}
	source, sourceStat, missing, err := e.openPinnedMigrationObject(record.SourceObjectName)
	if err != nil || missing {
		return e.finishMigrationStale(requestID, record)
	}
	defer func() { _ = source.Close() }()
	if !migrationStatMatchesSource(record, sourceStat) ||
		!e.verifyMigrationObject(source, sourceStat, metadata, 2, "") {
		return e.finishMigrationStale(requestID, record)
	}

	destination, destinationStat, destinationMissing, openErr := e.openPinnedMigrationObject(
		record.DestinationObjectName,
	)
	if destination != nil {
		defer func() { _ = destination.Close() }()
	}
	if openErr != nil {
		return e.finishMigrationStale(requestID, record)
	}
	if destinationMissing {
		if outcome := e.writeMigrationV3Object(source, sourceStat, metadata, record); outcome != OutcomeSucceeded {
			if outcome == OutcomeStaleOrUnsafe {
				return e.finishMigrationStale(requestID, record)
			}
			return record, outcome
		}
		destination, destinationStat, destinationMissing, openErr = e.openPinnedMigrationObject(
			record.DestinationObjectName,
		)
		if destination != nil {
			defer func() { _ = destination.Close() }()
		}
		if openErr != nil || destinationMissing {
			return record, OutcomeExecutionUnknown
		}
	}
	if !e.verifyMigrationObject(
		destination, destinationStat, metadata, QuarantineKeyIdentityRecordVersion, record.KeyIdentity,
	) {
		return e.finishMigrationStale(requestID, record)
	}
	record.DestinationDevice = uint64(destinationStat.Dev)
	record.DestinationInode = destinationStat.Ino
	record.DestinationCiphertextBytes = destinationStat.Size
	record.State = QuarantineMigrationObjectCommitted
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putMigration(requestID, record) != nil {
		return record, OutcomeExecutionUnknown
	}
	return record, OutcomeReady
}

func (e *FileExecutor) writeMigrationV3Object(source *os.File, sourceStat unix.Stat_t,
	metadata quarantineMetadata, record quarantineMigrationLedgerRecord,
) string {
	if _, err := source.Seek(0, io.SeekStart); err != nil ||
		!directoryUnchanged(e.vaultPath, e.vaultFD) {
		return OutcomeStaleOrUnsafe
	}
	tempName, temp, err := createVaultTemp(e.vaultFD)
	if err != nil {
		return OutcomeFailed
	}
	keepTemp := true
	defer func() {
		_ = temp.Close()
		if keepTemp {
			_ = unix.Unlinkat(e.vaultFD, tempName, 0)
		}
	}()
	if err := rewriteV2ObjectToV3(source, temp, metadata, record.KeyIdentity, e.key[:]); err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return OutcomeStaleOrUnsafe
		}
		return OutcomeFailed
	}
	var after unix.Stat_t
	if unix.Fstat(int(source.Fd()), &after) != nil || !sameMigrationStat(sourceStat, after) ||
		temp.Sync() != nil || temp.Close() != nil {
		return OutcomeStaleOrUnsafe
	}
	if err := unix.Linkat(e.vaultFD, tempName, e.vaultFD, record.DestinationObjectName, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return OutcomeFailed
		}
	} else if unix.Fsync(e.vaultFD) != nil {
		return OutcomeExecutionUnknown
	}
	if err := unix.Unlinkat(e.vaultFD, tempName, 0); err != nil {
		return OutcomeFailed
	}
	keepTemp = false
	if unix.Fsync(e.vaultFD) != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return OutcomeExecutionUnknown
	}
	return OutcomeSucceeded
}

func rewriteV2ObjectToV3(source, destination *os.File, metadata quarantineMetadata,
	keyIdentity string, key []byte,
) error {
	if metadata.Version != 2 || !validQuarantineMetadata(metadata, metadata.QuarantineRequestID) ||
		!validQuarantineKeyIdentity(keyIdentity) || DeriveQuarantineKeyIdentity(key) != keyIdentity {
		return ErrUnsafeTarget
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ErrExecutorUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ErrExecutorUnavailable
	}
	_, sourcePrefix, ok := readVaultHeader(source, 2, "", metadata.ExpectedSize)
	if !ok {
		return ErrUnsafeTarget
	}
	var destinationPrefix [8]byte
	if _, err := io.ReadFull(rand.Reader, destinationPrefix[:]); err != nil {
		return ErrExecutorUnavailable
	}
	identityBytes, err := hex.DecodeString(keyIdentity)
	if err != nil || len(identityBytes) != 32 {
		return ErrUnsafeTarget
	}
	header := make([]byte, vaultHeaderV2Bytes)
	copy(header[:8], []byte(vaultMagicV2))
	binary.BigEndian.PutUint32(header[8:12], vaultChunkBytes)
	binary.BigEndian.PutUint64(header[12:20], uint64(metadata.ExpectedSize))
	copy(header[20:52], identityBytes)
	copy(header[52:60], destinationPrefix[:])
	if _, err := destination.Write(header); err != nil {
		return ErrExecutorUnavailable
	}
	hasher := sha256.New()
	remaining := metadata.ExpectedSize
	for counter := uint32(0); remaining > 0; counter++ {
		plainSize := int64(vaultChunkBytes)
		if plainSize > remaining {
			plainSize = remaining
		}
		var frame [4]byte
		if _, err := io.ReadFull(source, frame[:]); err != nil {
			return ErrUnsafeTarget
		}
		sealedSize := binary.BigEndian.Uint32(frame[:])
		if sealedSize != uint32(plainSize)+uint32(aead.Overhead()) {
			return ErrUnsafeTarget
		}
		sealed := make([]byte, sealedSize)
		if _, err := io.ReadFull(source, sealed); err != nil {
			return ErrUnsafeTarget
		}
		plain, err := aead.Open(nil, vaultNonce(sourcePrefix, counter), sealed,
			vaultAAD(metadata.QuarantineFingerprint, counter))
		if err != nil || int64(len(plain)) != plainSize {
			return ErrUnsafeTarget
		}
		_, _ = hasher.Write(plain)
		migrated := aead.Seal(nil, vaultNonce(destinationPrefix, counter), plain,
			vaultAADV2(metadata.QuarantineFingerprint, keyIdentity, counter))
		zeroBytes(plain)
		binary.BigEndian.PutUint32(frame[:], uint32(len(migrated)))
		if _, err := destination.Write(frame[:]); err != nil {
			return ErrExecutorUnavailable
		}
		if _, err := destination.Write(migrated); err != nil {
			return ErrExecutorUnavailable
		}
		remaining -= plainSize
	}
	var extra [1]byte
	if n, err := source.Read(extra[:]); n != 0 || err != io.EOF ||
		hex.EncodeToString(hasher.Sum(nil)) != metadata.ExpectedSHA256 {
		return ErrUnsafeTarget
	}
	return nil
}

func (e *FileExecutor) commitMigrationLedgerSwitch(requestID string,
	record quarantineMigrationLedgerRecord,
) (quarantineMigrationLedgerRecord, string) {
	quarantineRecord, found, err := e.ledger.get(requestID)
	if err != nil || !found || !migrationRecordMatchesV2(requestID, record, quarantineRecord) {
		return e.finishMigrationStale(requestID, record)
	}
	metadata, err := e.openQuarantineMetadata(requestID, quarantineRecord)
	if err != nil || metadata.ObjectName != record.SourceObjectName {
		return e.finishMigrationStale(requestID, record)
	}
	source, sourceStat, sourceMissing, sourceErr := e.openPinnedMigrationObject(record.SourceObjectName)
	if source != nil {
		defer func() { _ = source.Close() }()
	}
	destination, destinationStat, destinationMissing, destinationErr := e.openPinnedMigrationObject(
		record.DestinationObjectName,
	)
	if destination != nil {
		defer func() { _ = destination.Close() }()
	}
	if sourceErr != nil || sourceMissing || destinationErr != nil || destinationMissing ||
		!migrationStatMatchesSource(record, sourceStat) ||
		!migrationStatMatchesDestination(record, destinationStat) ||
		!e.verifyMigrationObject(source, sourceStat, metadata, 2, "") ||
		!e.verifyMigrationObject(destination, destinationStat, metadata,
			QuarantineKeyIdentityRecordVersion, record.KeyIdentity) {
		return e.finishMigrationStale(requestID, record)
	}
	v3Request := FileRequest{
		RequestID: metadata.QuarantineRequestID, RootID: metadata.RootID,
		RelativePath: metadata.RelativePath, ExpectedSize: metadata.ExpectedSize,
		ExpectedSHA256: metadata.ExpectedSHA256,
	}
	nonce, ciphertext, err := sealQuarantineMetadata(
		e.key[:], record.KeyIdentity, v3Request, metadata.QuarantineFingerprint,
	)
	if err != nil {
		return record, OutcomeFailed
	}
	v3Record := ledgerRecord{
		Version: QuarantineKeyIdentityRecordVersion, Fingerprint: record.QuarantineFingerprint,
		State: ledgerSucceeded, ObjectName: record.DestinationObjectName,
		KeyIdentity: record.KeyIdentity, MetadataNonce: nonce, MetadataCiphertext: ciphertext,
		UpdatedUnix: record.OriginalUpdatedUnix,
	}
	next := record
	next.State = QuarantineMigrationLedgerCommitted
	next.UpdatedUnix = time.Now().Unix()
	if e.ledger.commitMigrationSwitch(requestID, quarantineRecord, v3Record, record, next) != nil {
		return record, OutcomeExecutionUnknown
	}
	return next, OutcomeReady
}

func (e *FileExecutor) deleteMigrationV2Object(requestID string,
	record quarantineMigrationLedgerRecord,
) (quarantineMigrationLedgerRecord, string) {
	quarantineRecord, found, err := e.ledger.get(requestID)
	if err != nil || !found || !migrationRecordMatchesV3(record, quarantineRecord) {
		return e.finishMigrationStale(requestID, record)
	}
	metadata, err := e.openQuarantineMetadata(requestID, quarantineRecord)
	if err != nil || metadata.ObjectName != record.DestinationObjectName {
		return e.finishMigrationStale(requestID, record)
	}
	destination, destinationStat, destinationMissing, destinationErr := e.openPinnedMigrationObject(
		record.DestinationObjectName,
	)
	if destination != nil {
		defer func() { _ = destination.Close() }()
	}
	if destinationErr != nil || destinationMissing ||
		!migrationStatMatchesDestination(record, destinationStat) ||
		!e.verifyMigrationObject(destination, destinationStat, metadata,
			QuarantineKeyIdentityRecordVersion, record.KeyIdentity) {
		return e.finishMigrationStale(requestID, record)
	}

	source, sourceStat, sourceMissing, sourceErr := e.openPinnedMigrationObject(record.SourceObjectName)
	if source != nil {
		defer func() { _ = source.Close() }()
	}
	if sourceErr != nil {
		return e.finishMigrationStale(requestID, record)
	}
	if !sourceMissing {
		if !migrationStatMatchesSource(record, sourceStat) ||
			!e.verifyMigrationObject(source, sourceStat, metadata, 2, "") ||
			!migrationDirectoryEntryMatches(e.vaultFD, record.SourceObjectName, sourceStat) {
			return e.finishMigrationStale(requestID, record)
		}
		if err := unix.Unlinkat(e.vaultFD, record.SourceObjectName, 0); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return record, OutcomeFailed
			}
		}
	}
	if unix.Fsync(e.vaultFD) != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!vaultEntryMissing(e.vaultFD, record.SourceObjectName) {
		return record, OutcomeExecutionUnknown
	}
	record.State = QuarantineMigrationSucceeded
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putMigration(requestID, record) != nil {
		return record, OutcomeExecutionUnknown
	}
	return record, OutcomeReady
}

func (e *FileExecutor) verifyCompletedMigration(requestID string,
	record quarantineMigrationLedgerRecord,
) bool {
	quarantineRecord, found, err := e.ledger.get(requestID)
	if err != nil || !found || !migrationRecordMatchesV3(record, quarantineRecord) ||
		!vaultEntryMissing(e.vaultFD, record.SourceObjectName) {
		return false
	}
	metadata, err := e.openQuarantineMetadata(requestID, quarantineRecord)
	if err != nil {
		return false
	}
	destination, stat, missing, err := e.openPinnedMigrationObject(record.DestinationObjectName)
	if destination != nil {
		defer func() { _ = destination.Close() }()
	}
	return err == nil && !missing && migrationStatMatchesDestination(record, stat) &&
		e.verifyMigrationObject(destination, stat, metadata,
			QuarantineKeyIdentityRecordVersion, record.KeyIdentity)
}

func (e *FileExecutor) authenticatedCurrentV3(requestID string, record ledgerRecord) bool {
	activeIdentity, ok := e.keySet.ActiveIdentity()
	if !ok || record.Version != QuarantineKeyIdentityRecordVersion ||
		record.KeyIdentity != activeIdentity || record.State != ledgerSucceeded {
		return false
	}
	metadata, err := e.openQuarantineMetadata(requestID, record)
	if err != nil {
		return false
	}
	object, stat, missing, err := e.openPinnedMigrationObject(record.ObjectName)
	if object != nil {
		defer func() { _ = object.Close() }()
	}
	return err == nil && !missing && e.verifyMigrationObject(
		object, stat, metadata, QuarantineKeyIdentityRecordVersion, activeIdentity,
	)
}

func (e *FileExecutor) openPinnedMigrationObject(name string) (*os.File, unix.Stat_t, bool, error) {
	var empty unix.Stat_t
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return nil, empty, false, ErrExecutorUnavailable
	}
	fd, err := unix.Openat(e.vaultFD, name,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, empty, true, nil
	}
	if err != nil {
		return nil, empty, false, ErrUnsafeTarget
	}
	file := os.NewFile(uintptr(fd), "host-action-migration-object")
	if file == nil {
		_ = unix.Close(fd)
		return nil, empty, false, ErrExecutorUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !validRetentionObjectStat(&stat) {
		_ = file.Close()
		return nil, empty, false, ErrUnsafeTarget
	}
	return file, stat, false, nil
}

func (e *FileExecutor) verifyMigrationObject(file *os.File, stat unix.Stat_t,
	metadata quarantineMetadata, version int, keyIdentity string,
) bool {
	if file == nil || !validRetentionObjectStat(&stat) {
		return false
	}
	request := FileRequest{ExpectedSize: metadata.ExpectedSize, ExpectedSHA256: metadata.ExpectedSHA256}
	name := objectNameForVersion(metadata.QuarantineRequestID, metadata.ExpectedSHA256, version)
	return e.verifyVaultObject(name, request, metadata.QuarantineFingerprint, version, keyIdentity) &&
		retentionObjectStillPinned(e, file, stat, name)
}

func (e *FileExecutor) finishMigrationStale(requestID string,
	record quarantineMigrationLedgerRecord,
) (quarantineMigrationLedgerRecord, string) {
	record.State = QuarantineMigrationStale
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putMigration(requestID, record) != nil {
		return record, OutcomeFailed
	}
	return record, OutcomeStaleOrUnsafe
}

func validMigrationExecutorPolicy(policy QuarantineMigrationPolicy, e *FileExecutor) bool {
	return policy.Enabled && policy.ExclusiveAccess && policy.SingleKeyMode &&
		e != nil && !e.keySet.HasPrevious()
}

func migrationDecisionOutcome(decision QuarantineMigrationDecision) string {
	switch decision.Reason {
	case QuarantineMigrationRetired, QuarantineMigrationAlreadyV3:
		return OutcomeSucceeded
	case QuarantineMigrationAuthenticationFailed, QuarantineMigrationConflict,
		QuarantineMigrationLegacyV1, QuarantineMigrationNonterminal,
		QuarantineMigrationRetentionInFlight:
		return OutcomeStaleOrUnsafe
	default:
		return OutcomeRejected
	}
}

func migrationRecordMatchesV2(requestID string, migration quarantineMigrationLedgerRecord,
	record ledgerRecord,
) bool {
	return migration.Fingerprint == migrationRecordFingerprint(requestID, migration) &&
		record.Version == 2 && record.State == ledgerSucceeded && record.KeyIdentity == "" &&
		record.Fingerprint == migration.QuarantineFingerprint &&
		record.ObjectName == migration.SourceObjectName &&
		record.UpdatedUnix == migration.OriginalUpdatedUnix
}

func migrationRecordMatchesV3(migration quarantineMigrationLedgerRecord, record ledgerRecord) bool {
	return record.Version == QuarantineKeyIdentityRecordVersion && record.State == ledgerSucceeded &&
		record.Fingerprint == migration.QuarantineFingerprint &&
		record.ObjectName == migration.DestinationObjectName &&
		record.KeyIdentity == migration.KeyIdentity &&
		record.UpdatedUnix == migration.OriginalUpdatedUnix
}

func migrationRecordFingerprint(requestID string, record quarantineMigrationLedgerRecord) string {
	hasher := sha256.New()
	for _, value := range []string{
		"sentineledr-quarantine-key-migration-v1", requestID,
		record.QuarantineFingerprint, record.SourceObjectName, record.DestinationObjectName,
		record.KeyIdentity, fmt.Sprint(record.OriginalUpdatedUnix), fmt.Sprint(record.SourceDevice),
		fmt.Sprint(record.SourceInode), fmt.Sprint(record.SourceCiphertextBytes),
	} {
		writeHashField(hasher, value)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func migrationStatMatchesSource(record quarantineMigrationLedgerRecord, stat unix.Stat_t) bool {
	return uint64(stat.Dev) == record.SourceDevice && stat.Ino == record.SourceInode &&
		stat.Size == record.SourceCiphertextBytes && validRetentionObjectStat(&stat)
}

func migrationStatMatchesDestination(record quarantineMigrationLedgerRecord, stat unix.Stat_t) bool {
	return uint64(stat.Dev) == record.DestinationDevice && stat.Ino == record.DestinationInode &&
		stat.Size == record.DestinationCiphertextBytes && validRetentionObjectStat(&stat)
}

func sameMigrationStat(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino && left.Size == right.Size &&
		left.Mode == right.Mode && left.Nlink == right.Nlink && left.Uid == right.Uid
}

func migrationDirectoryEntryMatches(vaultFD int, name string, pinned unix.Stat_t) bool {
	var current unix.Stat_t
	return unix.Fstatat(vaultFD, name, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		validRetentionObjectStat(&current) && sameMigrationStat(pinned, current)
}

func vaultEntryMissing(vaultFD int, name string) bool {
	var stat unix.Stat_t
	return errors.Is(unix.Fstatat(vaultFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}

func validMigrationObjectNames(requestID, source, destination string) bool {
	if !validUUID(requestID) || !strings.HasPrefix(source, requestID+"-") ||
		!strings.HasSuffix(source, ".sqv1") || !strings.HasPrefix(destination, requestID+"-") ||
		!strings.HasSuffix(destination, ".sqv2") {
		return false
	}
	sourceDigest := strings.TrimSuffix(strings.TrimPrefix(source, requestID+"-"), ".sqv1")
	destinationDigest := strings.TrimSuffix(strings.TrimPrefix(destination, requestID+"-"), ".sqv2")
	return sourceDigest == destinationDigest && validSHA256(sourceDigest)
}

func validMigrationLedgerRecord(requestID string, record quarantineMigrationLedgerRecord) bool {
	if record.Version != 1 || !validSHA256(record.Fingerprint) ||
		record.Fingerprint != migrationRecordFingerprint(requestID, record) ||
		!validSHA256(record.QuarantineFingerprint) ||
		!validMigrationObjectNames(requestID, record.SourceObjectName, record.DestinationObjectName) ||
		!validQuarantineKeyIdentity(record.KeyIdentity) || record.OriginalUpdatedUnix <= 0 ||
		record.SourceDevice == 0 || record.SourceInode == 0 || record.SourceCiphertextBytes <= 0 ||
		record.UpdatedUnix <= 0 {
		return false
	}
	switch record.State {
	case QuarantineMigrationPrepared:
		return record.DestinationDevice == 0 && record.DestinationInode == 0 &&
			record.DestinationCiphertextBytes == 0
	case QuarantineMigrationObjectCommitted, QuarantineMigrationLedgerCommitted,
		QuarantineMigrationSucceeded:
		return record.DestinationDevice != 0 && record.DestinationInode != 0 &&
			record.DestinationCiphertextBytes > 0
	case QuarantineMigrationStale:
		missingDestination := record.DestinationDevice == 0 && record.DestinationInode == 0 &&
			record.DestinationCiphertextBytes == 0
		completeDestination := record.DestinationDevice != 0 && record.DestinationInode != 0 &&
			record.DestinationCiphertextBytes > 0
		return missingDestination || completeDestination
	default:
		return false
	}
}

func (l *fileLedger) getMigration(requestID string) (quarantineMigrationLedgerRecord, bool, error) {
	var record quarantineMigrationLedgerRecord
	var found bool
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(migrationBucketName))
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
	if err != nil || found && !validMigrationLedgerRecord(requestID, record) {
		return quarantineMigrationLedgerRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putMigration(requestID string, record quarantineMigrationLedgerRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxMigrationLedgerRecordBytes ||
		!validMigrationLedgerRecord(requestID, record) {
		return ErrExecutorUnavailable
	}
	err = l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(migrationBucketName))
		if bucket == nil {
			return ErrExecutorUnavailable
		}
		if bucket.Get([]byte(requestID)) == nil && bucket.Stats().KeyN >= MaxQuarantineMigrationRecords {
			return ErrExecutorUnavailable
		}
		return bucket.Put([]byte(requestID), encoded)
	})
	if err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func (l *fileLedger) commitMigrationSwitch(requestID string, oldRecord, newRecord ledgerRecord,
	oldMigration, newMigration quarantineMigrationLedgerRecord,
) error {
	oldEncoded, err := json.Marshal(oldRecord)
	if err != nil || !validLedgerRecord(oldRecord) || !validLedgerRecord(newRecord) ||
		!validMigrationLedgerRecord(requestID, oldMigration) ||
		!validMigrationLedgerRecord(requestID, newMigration) {
		return ErrExecutorUnavailable
	}
	newEncoded, err := json.Marshal(newRecord)
	if err != nil || len(newEncoded) > maxLedgerRecordBytes {
		return ErrExecutorUnavailable
	}
	oldMigrationEncoded, err := json.Marshal(oldMigration)
	if err != nil {
		return ErrExecutorUnavailable
	}
	newMigrationEncoded, err := json.Marshal(newMigration)
	if err != nil || len(newMigrationEncoded) > maxMigrationLedgerRecordBytes {
		return ErrExecutorUnavailable
	}
	err = l.db.Update(func(tx *bolt.Tx) error {
		ledgerBucket := tx.Bucket([]byte(ledgerBucketName))
		migrationBucket := tx.Bucket([]byte(migrationBucketName))
		if ledgerBucket == nil || migrationBucket == nil ||
			!bytes.Equal(ledgerBucket.Get([]byte(requestID)), oldEncoded) ||
			!bytes.Equal(migrationBucket.Get([]byte(requestID)), oldMigrationEncoded) {
			return ErrExecutorUnavailable
		}
		if err := ledgerBucket.Put([]byte(requestID), newEncoded); err != nil {
			return ErrExecutorUnavailable
		}
		return migrationBucket.Put([]byte(requestID), newMigrationEncoded)
	})
	if err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}
