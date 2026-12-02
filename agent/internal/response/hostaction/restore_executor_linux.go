//go:build linux

package hostaction

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	quarantineMetadataVersion   = QuarantineKeyIdentityRecordVersion
	maxMetadataPlaintextBytes   = 8 << 10
	maxRestoreLedgerRecordBytes = 2048

	restorePrepared  = "prepared"
	restoreSucceeded = "succeeded"
	restoreStale     = "stale_or_unsafe"
)

type quarantineMetadata struct {
	Version               int    `json:"version"`
	KeyIdentity           string `json:"key_identity,omitempty"`
	QuarantineRequestID   string `json:"quarantine_request_id"`
	QuarantineFingerprint string `json:"quarantine_fingerprint"`
	RootID                string `json:"root_id"`
	RelativePath          string `json:"relative_path"`
	ExpectedSize          int64  `json:"expected_size"`
	ExpectedSHA256        string `json:"expected_sha256"`
	ObjectName            string `json:"object_name"`
}

type restoreLedgerRecord struct {
	Version             int    `json:"version"`
	Fingerprint         string `json:"fingerprint"`
	State               string `json:"state"`
	QuarantineRequestID string `json:"quarantine_request_id,omitempty"`
	RootID              string `json:"root_id,omitempty"`
	UpdatedUnix         int64  `json:"updated_unix"`
}

func sealQuarantineMetadata(
	key []byte, keyIdentity string, req FileRequest, fingerprint string,
) ([]byte, []byte, error) {
	metadata := quarantineMetadata{
		Version: quarantineMetadataVersion, KeyIdentity: keyIdentity, QuarantineRequestID: req.RequestID,
		QuarantineFingerprint: fingerprint, RootID: req.RootID, RelativePath: req.RelativePath,
		ExpectedSize: req.ExpectedSize, ExpectedSHA256: req.ExpectedSHA256, ObjectName: objectName(req),
	}
	if !validQuarantineMetadata(metadata, req.RequestID) {
		return nil, nil, ErrExecutorUnavailable
	}
	plain, err := json.Marshal(metadata)
	if err != nil || len(plain) == 0 || len(plain) > maxMetadataPlaintextBytes {
		return nil, nil, ErrExecutorUnavailable
	}
	aead, derived, err := metadataAEAD(key, quarantineMetadataVersion)
	if err != nil {
		return nil, nil, ErrExecutorUnavailable
	}
	defer zeroBytes(derived)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, ErrExecutorUnavailable
	}
	sealed := aead.Seal(nil, nonce, plain, quarantineMetadataAAD(
		quarantineMetadataVersion, req.RequestID, keyIdentity,
	))
	if len(sealed) > maxLedgerRecordBytes {
		return nil, nil, ErrExecutorUnavailable
	}
	return nonce, sealed, nil
}

func (e *FileExecutor) openQuarantineMetadata(requestID string, record ledgerRecord) (quarantineMetadata, error) {
	if record.Version != 2 && record.Version != quarantineMetadataVersion || record.State != ledgerSucceeded ||
		len(record.MetadataNonce) != 12 || len(record.MetadataCiphertext) == 0 ||
		len(record.MetadataCiphertext) > maxLedgerRecordBytes {
		return quarantineMetadata{}, ErrUnsafeTarget
	}
	key, ok := e.keyForRecord(record.Version, record.KeyIdentity)
	if !ok {
		return quarantineMetadata{}, ErrUnsafeTarget
	}
	aead, derived, err := metadataAEAD(key, record.Version)
	if err != nil {
		return quarantineMetadata{}, ErrExecutorUnavailable
	}
	defer zeroBytes(derived)
	plain, err := aead.Open(nil, record.MetadataNonce, record.MetadataCiphertext,
		quarantineMetadataAAD(record.Version, requestID, record.KeyIdentity))
	if err != nil || len(plain) == 0 || len(plain) > maxMetadataPlaintextBytes {
		return quarantineMetadata{}, ErrUnsafeTarget
	}
	var metadata quarantineMetadata
	if err := json.Unmarshal(plain, &metadata); err != nil || !validQuarantineMetadata(metadata, requestID) ||
		metadata.Version != record.Version || metadata.KeyIdentity != record.KeyIdentity ||
		metadata.QuarantineFingerprint != record.Fingerprint || metadata.ObjectName != record.ObjectName {
		return quarantineMetadata{}, ErrUnsafeTarget
	}
	return metadata, nil
}

func metadataAEAD(key []byte, version int) (cipher.AEAD, []byte, error) {
	if len(key) != 32 {
		return nil, nil, ErrExecutorUnavailable
	}
	mac := hmac.New(sha256.New, key)
	domain := "sentineledr-quarantine-metadata-key-v2"
	if version == QuarantineKeyIdentityRecordVersion {
		domain = "sentineledr-quarantine-metadata-key-v3"
	} else if version != 2 {
		return nil, nil, ErrExecutorUnavailable
	}
	_, _ = mac.Write([]byte(domain))
	derived := mac.Sum(nil)
	block, err := aes.NewCipher(derived)
	if err != nil {
		zeroBytes(derived)
		return nil, nil, ErrExecutorUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		zeroBytes(derived)
		return nil, nil, ErrExecutorUnavailable
	}
	return aead, derived, nil
}

func quarantineMetadataAAD(version int, requestID, keyIdentity string) []byte {
	if version == QuarantineKeyIdentityRecordVersion {
		return []byte("sentineledr-quarantine-metadata-v3\x00" + requestID + "\x00" + keyIdentity)
	}
	return []byte("sentineledr-quarantine-metadata-v2\x00" + requestID)
}

func validQuarantineMetadata(metadata quarantineMetadata, requestID string) bool {
	if metadata.Version != 2 && metadata.Version != quarantineMetadataVersion ||
		metadata.QuarantineRequestID != requestID ||
		metadata.Version == 2 && metadata.KeyIdentity != "" ||
		metadata.Version == quarantineMetadataVersion && !validQuarantineKeyIdentity(metadata.KeyIdentity) {
		return false
	}
	return validUUID(metadata.QuarantineRequestID) && validSHA256(metadata.QuarantineFingerprint) &&
		validRootID(metadata.RootID) && validRelativePath(metadata.RelativePath) &&
		metadata.ExpectedSize >= 0 && metadata.ExpectedSize <= HardMaxFileBytes &&
		validSHA256(metadata.ExpectedSHA256) && metadata.ObjectName == objectNameForVersion(
		metadata.QuarantineRequestID, metadata.ExpectedSHA256, metadata.Version,
	)
}

// RestoreDryRun proves that one supported quarantine object is authentic and its
// locally recorded destination is currently absent. It has no filesystem or
// ledger mutation.
func (e *FileExecutor) RestoreDryRun(req RestoreFileRequest) FileResult {
	return e.restoreDryRun(req)
}

func (e *FileExecutor) restoreDryRun(req RestoreFileRequest) (result FileResult) {
	result = FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.RequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || ValidateRestoreFileRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}
	metadata, root, outcome := e.loadRestoreSource(req)
	if outcome != OutcomeReady {
		result.Outcome = outcome
		return result
	}
	parent, name, err := openRestoreParent(root, metadata.RelativePath)
	if err != nil {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	defer func() { _ = unix.Close(parent) }()
	if !restoreParentUnchanged(root, metadata.RelativePath, parent) || !destinationMissing(parent, name) {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	result.Outcome = OutcomeReady
	return result
}

// Restore creates the locally recorded destination exactly once. It never
// accepts a destination path from the request and never overwrites an existing
// directory entry.
func (e *FileExecutor) Restore(req RestoreFileRequest) FileResult {
	return e.restore(req)
}

func (e *FileExecutor) restore(req RestoreFileRequest) (result FileResult) {
	result = FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.RequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || ValidateRestoreFileRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil || !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}

	fingerprint := restoreRequestFingerprint(req)
	record, found, err := e.ledger.getRestore(req.RequestID)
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
		case restoreSucceeded:
			result.Outcome = OutcomeSucceeded
			return result
		case restoreStale:
			result.Outcome = OutcomeStaleOrUnsafe
			return result
		case restorePrepared:
		default:
			result.Outcome = OutcomeFailed
			return result
		}
	}

	metadata, root, outcome := e.loadRestoreSource(req)
	if outcome != OutcomeReady {
		if outcome == OutcomeStaleOrUnsafe {
			if !found {
				record = restoreLedgerRecord{
					Version: 2, Fingerprint: fingerprint,
					QuarantineRequestID: req.QuarantineRequestID, RootID: req.RootID,
				}
			}
			record.State = restoreStale
			record.UpdatedUnix = time.Now().Unix()
			if e.ledger.putRestore(req.RequestID, record) != nil {
				result.Outcome = OutcomeFailed
				return result
			}
		}
		result.Outcome = outcome
		return result
	}
	if !found {
		record = restoreLedgerRecord{
			Version: 2, Fingerprint: fingerprint, State: restorePrepared,
			QuarantineRequestID: req.QuarantineRequestID, RootID: req.RootID, UpdatedUnix: time.Now().Unix(),
		}
		if e.ledger.putRestore(req.RequestID, record) != nil {
			result.Outcome = OutcomeFailed
			return result
		}
	}

	outcome = e.finishRestore(root, metadata, found)
	switch outcome {
	case OutcomeSucceeded:
		record.State = restoreSucceeded
	case OutcomeStaleOrUnsafe:
		record.State = restoreStale
	case OutcomeExecutionUnknown:
		result.Outcome = outcome
		return result
	default:
		result.Outcome = outcome
		return result
	}
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.putRestore(req.RequestID, record) != nil {
		if outcome == OutcomeSucceeded {
			result.Outcome = OutcomeExecutionUnknown
		} else {
			result.Outcome = OutcomeFailed
		}
		return result
	}
	result.Outcome = outcome
	return result
}

func (e *FileExecutor) loadRestoreSource(req RestoreFileRequest) (quarantineMetadata, pinnedRoot, string) {
	record, found, err := e.ledger.get(req.QuarantineRequestID)
	if err != nil {
		return quarantineMetadata{}, pinnedRoot{}, OutcomeFailed
	}
	if !found {
		return quarantineMetadata{}, pinnedRoot{}, OutcomeStaleOrUnsafe
	}
	metadata, err := e.openQuarantineMetadata(req.QuarantineRequestID, record)
	if err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return quarantineMetadata{}, pinnedRoot{}, OutcomeStaleOrUnsafe
		}
		return quarantineMetadata{}, pinnedRoot{}, OutcomeFailed
	}
	if metadata.RootID != req.RootID {
		return quarantineMetadata{}, pinnedRoot{}, OutcomeStaleOrUnsafe
	}
	root, ok := e.roots[req.RootID]
	if !ok || !rootUnchanged(root) {
		return quarantineMetadata{}, pinnedRoot{}, OutcomeStaleOrUnsafe
	}
	objectRequest := FileRequest{ExpectedSize: metadata.ExpectedSize, ExpectedSHA256: metadata.ExpectedSHA256}
	if !e.verifyVaultObject(
		metadata.ObjectName, objectRequest, metadata.QuarantineFingerprint,
		metadata.Version, metadata.KeyIdentity,
	) {
		return quarantineMetadata{}, pinnedRoot{}, OutcomeStaleOrUnsafe
	}
	return metadata, root, OutcomeReady
}

func (e *FileExecutor) finishRestore(root pinnedRoot, metadata quarantineMetadata, reconcilePrepared bool) string {
	parent, name, err := openRestoreParent(root, metadata.RelativePath)
	if err != nil {
		return OutcomeStaleOrUnsafe
	}
	defer func() { _ = unix.Close(parent) }()
	if !restoreParentUnchanged(root, metadata.RelativePath, parent) {
		return OutcomeStaleOrUnsafe
	}
	if !destinationMissing(parent, name) {
		if reconcilePrepared && verifyRestoredTarget(parent, name, metadata) {
			return OutcomeSucceeded
		}
		return OutcomeStaleOrUnsafe
	}

	tempName, temp, err := createRestoreTemp(parent)
	if err != nil {
		return OutcomeFailed
	}
	keepTemp := true
	defer func() {
		_ = temp.Close()
		if keepTemp {
			_ = unix.Unlinkat(parent, tempName, 0)
		}
	}()
	if err := e.decryptVaultObjectTo(metadata, temp); err != nil {
		if errors.Is(err, ErrUnsafeTarget) {
			return OutcomeStaleOrUnsafe
		}
		return OutcomeFailed
	}
	if unix.Fchmod(int(temp.Fd()), 0o600) != nil || temp.Sync() != nil || temp.Close() != nil {
		return OutcomeFailed
	}
	if !rootUnchanged(root) || !restoreParentUnchanged(root, metadata.RelativePath, parent) ||
		!destinationMissing(parent, name) {
		return OutcomeStaleOrUnsafe
	}
	if err := unix.Renameat2(parent, tempName, parent, name, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return OutcomeStaleOrUnsafe
		}
		return OutcomeFailed
	}
	keepTemp = false
	if unix.Fsync(parent) != nil {
		return OutcomeExecutionUnknown
	}
	if !rootUnchanged(root) || !restoreParentUnchanged(root, metadata.RelativePath, parent) ||
		!verifyRestoredTarget(parent, name, metadata) {
		return OutcomeExecutionUnknown
	}
	return OutcomeSucceeded
}

func (e *FileExecutor) decryptVaultObjectTo(metadata quarantineMetadata, destination *os.File) error {
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return ErrExecutorUnavailable
	}
	fd, err := unix.Openat(e.vaultFD, metadata.ObjectName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrUnsafeTarget
	}
	file := os.NewFile(uintptr(fd), "host-action-restore-object")
	if file == nil {
		_ = unix.Close(fd)
		return ErrExecutorUnavailable
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 ||
		stat.Uid != uint32(os.Geteuid()) {
		return ErrUnsafeTarget
	}
	key, ok := e.keyForRecord(metadata.Version, metadata.KeyIdentity)
	if !ok {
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
	_, prefix, ok := readVaultHeader(file, metadata.Version, metadata.KeyIdentity, metadata.ExpectedSize)
	if !ok {
		return ErrUnsafeTarget
	}
	hasher := sha256.New()
	remaining := metadata.ExpectedSize
	for counter := uint32(0); remaining > 0; counter++ {
		plainSize := int64(vaultChunkBytes)
		if plainSize > remaining {
			plainSize = remaining
		}
		var frame [4]byte
		if _, err := io.ReadFull(file, frame[:]); err != nil {
			return ErrUnsafeTarget
		}
		sealedSize := binary.BigEndian.Uint32(frame[:])
		if sealedSize != uint32(plainSize)+uint32(aead.Overhead()) {
			return ErrUnsafeTarget
		}
		sealed := make([]byte, sealedSize)
		if _, err := io.ReadFull(file, sealed); err != nil {
			return ErrUnsafeTarget
		}
		plain, err := aead.Open(nil, vaultNonce(prefix, counter), sealed,
			vaultAADForVersion(metadata.Version, metadata.QuarantineFingerprint, metadata.KeyIdentity, counter))
		if err != nil || int64(len(plain)) != plainSize {
			return ErrUnsafeTarget
		}
		if err := writeAll(destination, plain); err != nil {
			return ErrExecutorUnavailable
		}
		_, _ = hasher.Write(plain)
		remaining -= plainSize
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF ||
		hex.EncodeToString(hasher.Sum(nil)) != metadata.ExpectedSHA256 {
		return ErrUnsafeTarget
	}
	var destinationStat unix.Stat_t
	if unix.Fstat(int(destination.Fd()), &destinationStat) != nil ||
		destinationStat.Mode&unix.S_IFMT != unix.S_IFREG || destinationStat.Nlink != 1 ||
		destinationStat.Size != metadata.ExpectedSize {
		return ErrExecutorUnavailable
	}
	return nil
}

func openRestoreParent(root pinnedRoot, relative string) (int, string, error) {
	parts := strings.Split(relative, "/")
	current, err := unix.Dup(root.fd)
	if err != nil {
		return -1, "", ErrUnsafeTarget
	}
	unix.CloseOnExec(current)
	for _, part := range parts[:len(parts)-1] {
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return -1, "", ErrUnsafeTarget
		}
		current = next
	}
	return current, parts[len(parts)-1], nil
}

func restoreParentUnchanged(root pinnedRoot, relative string, pinnedFD int) bool {
	current, _, err := openRestoreParent(root, relative)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(current) }()
	var expected, actual unix.Stat_t
	return unix.Fstat(pinnedFD, &expected) == nil && unix.Fstat(current, &actual) == nil &&
		expected.Dev == actual.Dev && expected.Ino == actual.Ino
}

func destinationMissing(parent int, name string) bool {
	var stat unix.Stat_t
	err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	return errors.Is(err, unix.ENOENT)
}

func createRestoreTemp(parent int) (string, *os.File, error) {
	var random [16]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return "", nil, ErrExecutorUnavailable
	}
	name := ".sentineledr-restore-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", nil, ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "host-action-restore-temp")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(parent, name, 0)
		return "", nil, ErrExecutorUnavailable
	}
	return name, file, nil
}

func verifyRestoredTarget(parent int, name string, metadata quarantineMetadata) bool {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), "host-action-restored-target")
	if file == nil {
		_ = unix.Close(fd)
		return false
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Nlink == 1 &&
		stat.Uid == uint32(os.Geteuid()) && stat.Mode&0o7777 == 0o600 && stat.Size == metadata.ExpectedSize &&
		hashExact(file, metadata.ExpectedSize) == metadata.ExpectedSHA256
}

func restoreRequestFingerprint(req RestoreFileRequest) string {
	hasher := sha256.New()
	for _, value := range []string{
		"sentineledr-host-file-restore-request-v1", req.RequestID, req.QuarantineRequestID, req.Action, req.RootID,
	} {
		writeHashField(hasher, value)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func (l *fileLedger) getRestore(requestID string) (restoreLedgerRecord, bool, error) {
	var record restoreLedgerRecord
	var found bool
	err := l.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(restoreBucketName))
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
	if err != nil || found && !validRestoreLedgerRecord(record) {
		return restoreLedgerRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) putRestore(requestID string, record restoreLedgerRecord) error {
	if !validUUID(requestID) || !validRestoreLedgerRecord(record) {
		return ErrExecutorUnavailable
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxRestoreLedgerRecordBytes {
		return ErrExecutorUnavailable
	}
	return l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(restoreBucketName))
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

func validRestoreLedgerRecord(record restoreLedgerRecord) bool {
	if !validSHA256(record.Fingerprint) || record.UpdatedUnix <= 0 {
		return false
	}
	switch record.Version {
	case 1:
		if record.QuarantineRequestID != "" || record.RootID != "" {
			return false
		}
	case 2:
		if !validUUID(record.QuarantineRequestID) || !validRootID(record.RootID) {
			return false
		}
	default:
		return false
	}
	switch record.State {
	case restorePrepared, restoreSucceeded, restoreStale:
		return true
	default:
		return false
	}
}

func writeAll(destination *os.File, value []byte) error {
	for len(value) > 0 {
		written, err := destination.Write(value)
		if err != nil || written <= 0 {
			return ErrExecutorUnavailable
		}
		value = value[written:]
	}
	return nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
