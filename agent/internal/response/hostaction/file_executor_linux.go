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
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	vaultMagicV1         = "SEDQV1\x00\x00"
	vaultMagicV2         = "SEDQV2\x00\x00"
	vaultHeaderV1Bytes   = 28
	vaultHeaderV2Bytes   = 60
	vaultChunkBytes      = 64 << 10
	maxLedgerEntries     = 16384
	ledgerFileName       = ".hostaction-ledger.db"
	ledgerBucketName     = "file_requests_v1"
	restoreBucketName    = "file_restore_requests_v1"
	retentionBucketName  = "file_retention_requests_v1"
	migrationBucketName  = "file_key_migrations_v1"
	maxLedgerRecordBytes = 12 << 10

	ledgerCopied    = "copied"
	ledgerSucceeded = "succeeded"
	ledgerStale     = "stale_or_unsafe"
)

type pinnedRoot struct {
	path string
	fd   int
}

type ledgerRecord struct {
	Version            int    `json:"version"`
	Fingerprint        string `json:"fingerprint"`
	State              string `json:"state"`
	ObjectName         string `json:"object_name,omitempty"`
	KeyIdentity        string `json:"key_identity,omitempty"`
	MetadataNonce      []byte `json:"metadata_nonce,omitempty"`
	MetadataCiphertext []byte `json:"metadata_ciphertext,omitempty"`
	UpdatedUnix        int64  `json:"updated_unix"`
}

type fileLedger struct {
	db     *bolt.DB
	anchor *os.File
}

type FileExecutor struct {
	mu        sync.Mutex
	policy    Policy
	roots     map[string]pinnedRoot
	vaultPath string
	vaultFD   int
	key       [32]byte
	previous  [32]byte
	keySet    QuarantineKeySet
	ledger    *fileLedger
	closed    bool
}

func OpenFileExecutor(cfg FileExecutorConfig) (*FileExecutor, error) {
	if len(cfg.MasterKey) != QuarantineMasterKeyBytes ||
		(len(cfg.PreviousMasterKey) != 0 && len(cfg.PreviousMasterKey) != QuarantineMasterKeyBytes) ||
		cfg.VaultDir == "" || len(cfg.Roots) == 0 ||
		len(cfg.Roots) != len(cfg.Policy.AllowedRootIDs) {
		return nil, ErrExecutorUnavailable
	}
	vaultPath, ok := canonicalDirectory(cfg.VaultDir)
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

	activeKeySet, err := NewQuarantineKeySet(cfg.MasterKey, nil)
	if err != nil {
		_ = unix.Close(vaultFD)
		return nil, ErrExecutorUnavailable
	}
	dualKeySet := activeKeySet
	if len(cfg.PreviousMasterKey) != 0 {
		dualKeySet, err = NewQuarantineKeySet(cfg.MasterKey, cfg.PreviousMasterKey)
		if err != nil {
			_ = unix.Close(vaultFD)
			return nil, ErrExecutorUnavailable
		}
	}
	executor := &FileExecutor{
		policy: clonePolicy(cfg.Policy), roots: make(map[string]pinnedRoot, len(cfg.Roots)),
		vaultPath: vaultPath, vaultFD: vaultFD, keySet: activeKeySet,
	}
	copy(executor.key[:], cfg.MasterKey)
	fail := func() (*FileExecutor, error) {
		_ = executor.Close()
		return nil, ErrExecutorUnavailable
	}
	for rootID, rootPath := range cfg.Roots {
		if !validRootID(rootID) {
			return fail()
		}
		if _, allowed := executor.policy.AllowedRootIDs[rootID]; !allowed {
			return fail()
		}
		canonical, valid := canonicalDirectory(rootPath)
		if !valid || pathsOverlap(canonical, vaultPath) {
			return fail()
		}
		fd, openErr := openPinnedDirectory(canonical)
		if openErr != nil {
			return fail()
		}
		executor.roots[rootID] = pinnedRoot{path: canonical, fd: fd}
	}
	if !directoryUnchanged(vaultPath, vaultFD) {
		return fail()
	}
	if len(cfg.PreviousMasterKey) == 0 {
		ledger, openErr := openFileLedger(vaultFD)
		if openErr != nil {
			return fail()
		}
		executor.ledger = ledger
		_, switchFound, switchErr := ledger.getActiveSwitch()
		_, rollbackFound, rollbackErr := ledger.getActiveRollback()
		_, retirementFound, retirementErr := ledger.getPreviousKeyRetirement()
		if switchErr != nil || rollbackErr != nil || retirementErr != nil {
			return fail()
		}
		if switchFound || rollbackFound || retirementFound {
			if !retirementFound || executor.admitRetiredSingleKeyStartup(cfg.EvidenceHoldIDs) != nil {
				return fail()
			}
		}
		return executor, nil
	}
	ledger, err := openExistingFileLedgerExclusive(vaultFD)
	if err != nil {
		return fail()
	}
	executor.ledger = ledger
	if executor.admitDualKeyStartup(cfg.PreviousMasterKey, dualKeySet, cfg.EvidenceHoldIDs) != nil {
		return fail()
	}
	if err := ensureFileLedgerBuckets(ledger); err != nil {
		return fail()
	}
	return executor, nil
}

func (e *FileExecutor) DryRun(req FileRequest) FileResult {
	return e.dryRun(req)
}

func (e *FileExecutor) dryRun(req FileRequest) (result FileResult) {
	result = FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.RequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || ValidateFileRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return result
	}
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}
	root, ok := e.roots[req.RootID]
	if !ok {
		return result
	}
	if verifyExactSource(root, req) != nil {
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	result.Outcome = OutcomeReady
	return result
}

func (e *FileExecutor) Execute(req FileRequest) FileResult {
	return e.execute(req)
}

func (e *FileExecutor) execute(req FileRequest) (result FileResult) {
	result = FileResult{RequestID: req.RequestID, Outcome: OutcomeRejected}
	defer func() {
		if recover() != nil {
			result = FileResult{RequestID: req.RequestID, Outcome: OutcomeFailed}
		}
	}()
	if e == nil || ValidateFileRequest(req, e.policy) != nil {
		return result
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.ledger == nil {
		result.Outcome = OutcomeFailed
		return result
	}
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		result.Outcome = OutcomeFailed
		return result
	}
	root, ok := e.roots[req.RootID]
	if !ok {
		return result
	}

	fingerprint := requestFingerprint(req)
	record, found, err := e.ledger.get(req.RequestID)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	if found {
		if record.Fingerprint != fingerprint {
			return result
		}
		switch record.State {
		case ledgerSucceeded:
			result.Outcome, result.Replayed = OutcomeSucceeded, true
			return result
		case ledgerStale:
			result.Outcome, result.Replayed = OutcomeStaleOrUnsafe, true
			return result
		case ledgerCopied:
			if record.ObjectName != objectNameForVersion(req.RequestID, req.ExpectedSHA256, record.Version) ||
				!e.verifyVaultObject(record.ObjectName, req, fingerprint, record.Version, record.KeyIdentity) {
				result.Outcome = OutcomeFailed
				return result
			}
			return e.finishCopied(req, root, fingerprint, record, true)
		default:
			result.Outcome = OutcomeFailed
			return result
		}
	}

	keyIdentity, ok := e.keySet.ActiveIdentity()
	if !ok {
		result.Outcome = OutcomeFailed
		return result
	}
	record = ledgerRecord{
		Version: quarantineMetadataVersion, Fingerprint: fingerprint, State: ledgerCopied,
		ObjectName: objectName(req), KeyIdentity: keyIdentity, UpdatedUnix: time.Now().Unix(),
	}
	copyState := e.copyToVault(req, root, fingerprint, record)
	if copyState == OutcomeStaleOrUnsafe {
		if e.ledger.put(req.RequestID, ledgerRecord{
			Version: 1, Fingerprint: fingerprint, State: ledgerStale, UpdatedUnix: time.Now().Unix(),
		}) != nil {
			result.Outcome = OutcomeFailed
			return result
		}
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	if copyState != OutcomeSucceeded {
		result.Outcome = OutcomeFailed
		return result
	}
	metadataNonce, metadataCiphertext, err := sealQuarantineMetadata(
		e.key[:], record.KeyIdentity, req, fingerprint,
	)
	if err != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	record.MetadataNonce = metadataNonce
	record.MetadataCiphertext = metadataCiphertext
	if e.ledger.put(req.RequestID, record) != nil {
		result.Outcome = OutcomeFailed
		return result
	}
	return e.finishCopied(req, root, fingerprint, record, false)
}

func (e *FileExecutor) finishCopied(req FileRequest, root pinnedRoot, fingerprint string, record ledgerRecord, replay bool) FileResult {
	result := FileResult{RequestID: req.RequestID, Outcome: OutcomeFailed, Replayed: replay}
	removed, missing, stale := removeExactSource(root, req)
	if stale {
		record.State = ledgerStale
		record.UpdatedUnix = time.Now().Unix()
		if e.ledger.put(req.RequestID, record) != nil {
			return result
		}
		result.Outcome = OutcomeStaleOrUnsafe
		return result
	}
	if !removed && !missing {
		return result
	}
	record.State = ledgerSucceeded
	record.Fingerprint = fingerprint
	record.UpdatedUnix = time.Now().Unix()
	if e.ledger.put(req.RequestID, record) != nil {
		return result
	}
	result.Outcome = OutcomeSucceeded
	return result
}

func (e *FileExecutor) Close() error {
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
	for id, root := range e.roots {
		if unix.Close(root.fd) != nil {
			failed = true
		}
		delete(e.roots, id)
	}
	if e.vaultFD >= 0 && unix.Close(e.vaultFD) != nil {
		failed = true
	}
	e.vaultFD = -1
	for i := range e.key {
		e.key[i] = 0
	}
	for i := range e.previous {
		e.previous[i] = 0
	}
	e.keySet = QuarantineKeySet{}
	if failed {
		return ErrExecutorUnavailable
	}
	return nil
}

func (e *FileExecutor) copyToVault(req FileRequest, root pinnedRoot, fingerprint string, record ledgerRecord) string {
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return OutcomeFailed
	}
	source, parent, _, err := openExactSource(root, req)
	if err != nil {
		return OutcomeStaleOrUnsafe
	}
	defer func() { _ = source.Close() }()
	defer func() { _ = unix.Close(parent) }()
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
	if !rootUnchanged(root) {
		return OutcomeStaleOrUnsafe
	}
	if encryptErr := encryptVerifiedSource(
		source, temp, req, fingerprint, record.KeyIdentity, e.key[:],
	); encryptErr != nil {
		if errors.Is(encryptErr, ErrUnsafeTarget) {
			return OutcomeStaleOrUnsafe
		}
		return OutcomeFailed
	}
	if err := temp.Sync(); err != nil || temp.Close() != nil {
		return OutcomeFailed
	}
	finalName := record.ObjectName
	if err := unix.Linkat(e.vaultFD, tempName, e.vaultFD, finalName, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) ||
			!e.verifyVaultObject(finalName, req, fingerprint, record.Version, record.KeyIdentity) {
			return OutcomeFailed
		}
	} else if err := unix.Fsync(e.vaultFD); err != nil {
		return OutcomeFailed
	}
	if err := unix.Unlinkat(e.vaultFD, tempName, 0); err != nil {
		return OutcomeFailed
	}
	keepTemp = false
	if err := unix.Fsync(e.vaultFD); err != nil || !directoryUnchanged(e.vaultPath, e.vaultFD) ||
		!e.verifyVaultObject(finalName, req, fingerprint, record.Version, record.KeyIdentity) {
		return OutcomeFailed
	}
	return OutcomeSucceeded
}

func verifyExactSource(root pinnedRoot, req FileRequest) error {
	file, parent, _, err := openExactSource(root, req)
	if err != nil {
		return ErrUnsafeTarget
	}
	defer func() { _ = file.Close() }()
	defer func() { _ = unix.Close(parent) }()
	if !rootUnchanged(root) || hashExact(file, req.ExpectedSize) != req.ExpectedSHA256 {
		return ErrUnsafeTarget
	}
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil || !statMatchesRequest(&stat, req) || !rootUnchanged(root) {
		return ErrUnsafeTarget
	}
	return nil
}

func openExactSource(root pinnedRoot, req FileRequest) (*os.File, int, string, error) {
	parts := strings.Split(req.RelativePath, "/")
	current, err := unix.Dup(root.fd)
	if err != nil {
		return nil, -1, "", ErrUnsafeTarget
	}
	unix.CloseOnExec(current)
	for _, part := range parts[:len(parts)-1] {
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return nil, -1, "", ErrUnsafeTarget
		}
		current = next
	}
	name := parts[len(parts)-1]
	fd, err := unix.Openat(current, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Close(current)
		return nil, -1, "", ErrUnsafeTarget
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || !statMatchesRequest(&stat, req) {
		_ = unix.Close(fd)
		_ = unix.Close(current)
		return nil, -1, "", ErrUnsafeTarget
	}
	file := os.NewFile(uintptr(fd), "host-action-source")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Close(current)
		return nil, -1, "", ErrUnsafeTarget
	}
	return file, current, name, nil
}

func removeExactSource(root pinnedRoot, req FileRequest) (removed, missing, stale bool) {
	file, parent, name, err := openExactSource(root, req)
	if err != nil {
		if sourcePathMissing(root, req.RelativePath) {
			return false, true, false
		}
		return false, false, true
	}
	defer func() { _ = file.Close() }()
	defer func() { _ = unix.Close(parent) }()
	if !rootUnchanged(root) || hashExact(file, req.ExpectedSize) != req.ExpectedSHA256 {
		return false, false, true
	}
	var stat unix.Stat_t
	if unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW) != nil || !statMatchesRequest(&stat, req) ||
		!rootUnchanged(root) {
		return false, false, true
	}
	if unix.Unlinkat(parent, name, 0) != nil {
		return false, false, false
	}
	if unix.Fsync(parent) != nil {
		return false, false, false
	}
	return true, false, false
}

func sourcePathMissing(root pinnedRoot, relative string) bool {
	parts := strings.Split(relative, "/")
	current, err := unix.Dup(root.fd)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(current) }()
	for _, part := range parts[:len(parts)-1] {
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			return errors.Is(openErr, unix.ENOENT)
		}
		_ = unix.Close(current)
		current = next
	}
	var stat unix.Stat_t
	err = unix.Fstatat(current, parts[len(parts)-1], &stat, unix.AT_SYMLINK_NOFOLLOW)
	return errors.Is(err, unix.ENOENT)
}

func encryptVerifiedSource(source, destination *os.File, req FileRequest, fingerprint, keyIdentity string, key []byte) error {
	if !validQuarantineKeyIdentity(keyIdentity) ||
		DeriveQuarantineKeyIdentity(key) != keyIdentity {
		return ErrUnsafeTarget
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ErrUnsafeTarget
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ErrUnsafeTarget
	}
	var noncePrefix [8]byte
	if _, err := io.ReadFull(rand.Reader, noncePrefix[:]); err != nil {
		return ErrExecutorUnavailable
	}
	header := make([]byte, vaultHeaderV2Bytes)
	copy(header[:8], []byte(vaultMagicV2))
	binary.BigEndian.PutUint32(header[8:12], vaultChunkBytes)
	binary.BigEndian.PutUint64(header[12:20], uint64(req.ExpectedSize))
	identityBytes, err := hex.DecodeString(keyIdentity)
	if err != nil || len(identityBytes) != 32 {
		return ErrUnsafeTarget
	}
	copy(header[20:52], identityBytes)
	copy(header[52:60], noncePrefix[:])
	if _, err := destination.Write(header); err != nil {
		return ErrExecutorUnavailable
	}
	hasher := sha256.New()
	plain := make([]byte, vaultChunkBytes)
	remaining := req.ExpectedSize
	for counter := uint32(0); remaining > 0; counter++ {
		want := int64(len(plain))
		if want > remaining {
			want = remaining
		}
		if _, err := io.ReadFull(source, plain[:want]); err != nil {
			return ErrUnsafeTarget
		}
		_, _ = hasher.Write(plain[:want])
		nonce := vaultNonce(noncePrefix, counter)
		sealed := aead.Seal(nil, nonce, plain[:want], vaultAADV2(fingerprint, keyIdentity, counter))
		var frame [4]byte
		binary.BigEndian.PutUint32(frame[:], uint32(len(sealed)))
		if _, err := destination.Write(frame[:]); err != nil {
			return ErrExecutorUnavailable
		}
		if _, err := destination.Write(sealed); err != nil {
			return ErrExecutorUnavailable
		}
		remaining -= want
	}
	var extra [1]byte
	if n, err := source.Read(extra[:]); n != 0 || err != io.EOF {
		return ErrUnsafeTarget
	}
	var stat unix.Stat_t
	if unix.Fstat(int(source.Fd()), &stat) != nil || !statMatchesRequest(&stat, req) ||
		hex.EncodeToString(hasher.Sum(nil)) != req.ExpectedSHA256 {
		return ErrUnsafeTarget
	}
	return nil
}

func (e *FileExecutor) verifyVaultObject(
	name string, req FileRequest, fingerprint string, recordVersion int, keyIdentity string,
) bool {
	if !directoryUnchanged(e.vaultPath, e.vaultFD) {
		return false
	}
	fd, err := unix.Openat(e.vaultFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), "host-action-vault-object")
	if file == nil {
		_ = unix.Close(fd)
		return false
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 ||
		stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	key, ok := e.keyForRecord(recordVersion, keyIdentity)
	if !ok {
		return false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	_, prefix, ok := readVaultHeader(file, recordVersion, keyIdentity, req.ExpectedSize)
	if !ok {
		return false
	}
	hasher := sha256.New()
	remaining := req.ExpectedSize
	for counter := uint32(0); remaining > 0; counter++ {
		plainSize := int64(vaultChunkBytes)
		if plainSize > remaining {
			plainSize = remaining
		}
		var frame [4]byte
		if _, err := io.ReadFull(file, frame[:]); err != nil {
			return false
		}
		sealedSize := binary.BigEndian.Uint32(frame[:])
		if sealedSize != uint32(plainSize)+uint32(aead.Overhead()) {
			return false
		}
		sealed := make([]byte, sealedSize)
		if _, err := io.ReadFull(file, sealed); err != nil {
			return false
		}
		plain, err := aead.Open(nil, vaultNonce(prefix, counter), sealed,
			vaultAADForVersion(recordVersion, fingerprint, keyIdentity, counter))
		if err != nil || int64(len(plain)) != plainSize {
			return false
		}
		_, _ = hasher.Write(plain)
		remaining -= plainSize
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		return false
	}
	return hex.EncodeToString(hasher.Sum(nil)) == req.ExpectedSHA256
}

func (e *FileExecutor) keyForRecord(recordVersion int, keyIdentity string) ([]byte, bool) {
	decision := SelectQuarantineReadKey(recordVersion, keyIdentity, e.keySet)
	switch decision.Slot {
	case QuarantineKeySlotActive:
		return e.key[:], true
	case QuarantineKeySlotPrevious:
		return e.previous[:], true
	default:
		return nil, false
	}
}

func readVaultHeader(
	file *os.File, recordVersion int, keyIdentity string, expectedSize int64,
) ([]byte, [8]byte, bool) {
	var prefix [8]byte
	headerBytes := vaultHeaderV1Bytes
	magic := vaultMagicV1
	if recordVersion == QuarantineKeyIdentityRecordVersion {
		headerBytes = vaultHeaderV2Bytes
		magic = vaultMagicV2
	} else if recordVersion != 1 && recordVersion != 2 {
		return nil, prefix, false
	}
	header := make([]byte, headerBytes)
	if _, err := io.ReadFull(file, header); err != nil || string(header[:8]) != magic ||
		binary.BigEndian.Uint32(header[8:12]) != vaultChunkBytes ||
		binary.BigEndian.Uint64(header[12:20]) != uint64(expectedSize) {
		return nil, prefix, false
	}
	if recordVersion == QuarantineKeyIdentityRecordVersion {
		identityBytes, err := hex.DecodeString(keyIdentity)
		if err != nil || len(identityBytes) != 32 || !hmac.Equal(header[20:52], identityBytes) {
			return nil, prefix, false
		}
		copy(prefix[:], header[52:60])
	} else {
		copy(prefix[:], header[20:28])
	}
	return header, prefix, true
}

func vaultNonce(prefix [8]byte, counter uint32) []byte {
	nonce := make([]byte, 12)
	copy(nonce[:8], prefix[:])
	binary.BigEndian.PutUint32(nonce[8:], counter)
	return nonce
}

func vaultAAD(fingerprint string, counter uint32) []byte {
	aad := make([]byte, 36)
	decoded, err := hex.DecodeString(fingerprint)
	if err == nil && len(decoded) == 32 {
		copy(aad[:32], decoded)
	}
	binary.BigEndian.PutUint32(aad[32:], counter)
	return aad
}

func vaultAADV2(fingerprint, keyIdentity string, counter uint32) []byte {
	aad := make([]byte, 68)
	fingerprintBytes, fingerprintErr := hex.DecodeString(fingerprint)
	identityBytes, identityErr := hex.DecodeString(keyIdentity)
	if fingerprintErr == nil && len(fingerprintBytes) == 32 {
		copy(aad[:32], fingerprintBytes)
	}
	if identityErr == nil && len(identityBytes) == 32 {
		copy(aad[32:64], identityBytes)
	}
	binary.BigEndian.PutUint32(aad[64:], counter)
	return aad
}

func vaultAADForVersion(recordVersion int, fingerprint, keyIdentity string, counter uint32) []byte {
	if recordVersion == QuarantineKeyIdentityRecordVersion {
		return vaultAADV2(fingerprint, keyIdentity, counter)
	}
	return vaultAAD(fingerprint, counter)
}

func hashExact(file *os.File, expected int64) string {
	if expected < 0 {
		return ""
	}
	hasher := sha256.New()
	read, err := io.Copy(hasher, io.LimitReader(file, expected+1))
	if err != nil || read != expected {
		return ""
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF {
		return ""
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func statMatchesRequest(stat *unix.Stat_t, req FileRequest) bool {
	return stat != nil && stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Nlink == 1 &&
		stat.Dev == req.ExpectedDevice && stat.Ino == req.ExpectedInode && stat.Size == req.ExpectedSize
}

func requestFingerprint(req FileRequest) string {
	hasher := sha256.New()
	for _, value := range []string{
		"sentineledr-host-file-request-v1", req.RequestID, req.SourceEventID, req.Action,
		req.RootID, req.RelativePath, fmt.Sprint(req.ExpectedDevice), fmt.Sprint(req.ExpectedInode),
		fmt.Sprint(req.ExpectedNlink), fmt.Sprint(req.ExpectedSize), req.ExpectedSHA256,
	} {
		writeHashField(hasher, value)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func writeHashField(hasher hash.Hash, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = hasher.Write(size[:])
	_, _ = hasher.Write([]byte(value))
}

func objectName(req FileRequest) string {
	return objectNameForVersion(req.RequestID, req.ExpectedSHA256, quarantineMetadataVersion)
}

func objectNameForVersion(requestID, expectedSHA256 string, version int) string {
	extension := ".sqv1"
	if version == QuarantineKeyIdentityRecordVersion {
		extension = ".sqv2"
	}
	return requestID + "-" + expectedSHA256 + extension
}

func createVaultTemp(vaultFD int) (string, *os.File, error) {
	var random [16]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return "", nil, ErrExecutorUnavailable
	}
	name := ".tmp-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(vaultFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", nil, ErrExecutorUnavailable
	}
	file := os.NewFile(uintptr(fd), "host-action-vault-temp")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(vaultFD, name, 0)
		return "", nil, ErrExecutorUnavailable
	}
	return name, file, nil
}

func openFileLedger(vaultFD int) (*fileLedger, error) {
	fd, err := unix.Openat(vaultFD, ledgerFileName, unix.O_RDWR|unix.O_CREAT|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, ErrExecutorUnavailable
	}
	anchor := os.NewFile(uintptr(fd), "host-action-ledger-anchor")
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
	ledger := &fileLedger{db: db, anchor: anchor}
	if err := ensureFileLedgerBuckets(ledger); err != nil {
		_ = ledger.close()
		return nil, ErrExecutorUnavailable
	}
	return ledger, nil
}

func ensureFileLedgerBuckets(ledger *fileLedger) error {
	if ledger == nil || ledger.db == nil || ledger.db.IsReadOnly() {
		return ErrExecutorUnavailable
	}
	if err := ledger.db.Update(func(tx *bolt.Tx) error {
		if _, createErr := tx.CreateBucketIfNotExists([]byte(ledgerBucketName)); createErr != nil {
			return createErr
		}
		if _, createErr := tx.CreateBucketIfNotExists([]byte(restoreBucketName)); createErr != nil {
			return createErr
		}
		if _, createErr := tx.CreateBucketIfNotExists([]byte(retentionBucketName)); createErr != nil {
			return createErr
		}
		_, createErr := tx.CreateBucketIfNotExists([]byte(migrationBucketName))
		return createErr
	}); err != nil {
		return ErrExecutorUnavailable
	}
	return nil
}

func (l *fileLedger) get(requestID string) (ledgerRecord, bool, error) {
	var record ledgerRecord
	var found bool
	err := l.db.View(func(tx *bolt.Tx) error {
		value := tx.Bucket([]byte(ledgerBucketName)).Get([]byte(requestID))
		if value == nil {
			return nil
		}
		found = true
		return json.Unmarshal(value, &record)
	})
	if err != nil || found && !validLedgerRecord(record) {
		return ledgerRecord{}, false, ErrExecutorUnavailable
	}
	return record, found, nil
}

func (l *fileLedger) put(requestID string, record ledgerRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxLedgerRecordBytes || !validLedgerRecord(record) {
		return ErrExecutorUnavailable
	}
	err = l.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(ledgerBucketName))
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

func validLedgerRecord(record ledgerRecord) bool {
	if !validSHA256(record.Fingerprint) {
		return false
	}
	switch record.State {
	case ledgerCopied, ledgerSucceeded:
		if record.ObjectName == "" {
			return false
		}
	case ledgerStale:
	default:
		return false
	}
	if record.Version == 1 {
		return record.KeyIdentity == "" && len(record.MetadataNonce) == 0 && len(record.MetadataCiphertext) == 0
	}
	if record.Version == 2 {
		return record.KeyIdentity == "" && len(record.MetadataNonce) == 12 &&
			len(record.MetadataCiphertext) > 0 && len(record.MetadataCiphertext) <= maxLedgerRecordBytes
	}
	return record.Version == QuarantineKeyIdentityRecordVersion &&
		validQuarantineKeyIdentity(record.KeyIdentity) && len(record.MetadataNonce) == 12 &&
		len(record.MetadataCiphertext) > 0 && len(record.MetadataCiphertext) <= maxLedgerRecordBytes
}

func (l *fileLedger) close() error {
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

func canonicalDirectory(value string) (string, bool) {
	if value == "" || !filepath.IsAbs(value) || filepath.Clean(value) != value || value == string(filepath.Separator) {
		return "", false
	}
	return value, true
}

func openPinnedDirectory(value string) (int, error) {
	parts := strings.Split(strings.TrimPrefix(value, string(filepath.Separator)), string(filepath.Separator))
	current, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, ErrExecutorUnavailable
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return -1, ErrExecutorUnavailable
		}
		current = next
	}
	return current, nil
}

func privateOwnedDirectory(fd int) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR &&
		stat.Uid == uint32(os.Geteuid()) && stat.Mode&0o077 == 0
}

func rootUnchanged(root pinnedRoot) bool {
	return directoryUnchanged(root.path, root.fd)
}

func directoryUnchanged(path string, pinnedFD int) bool {
	current, err := openPinnedDirectory(path)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(current) }()
	var expected, actual unix.Stat_t
	return unix.Fstat(pinnedFD, &expected) == nil && unix.Fstat(current, &actual) == nil &&
		expected.Dev == actual.Dev && expected.Ino == actual.Ino
}

func clonePolicy(policy Policy) Policy {
	cloned := policy
	cloned.AllowedRootIDs = make(map[string]struct{}, len(policy.AllowedRootIDs))
	for rootID := range policy.AllowedRootIDs {
		cloned.AllowedRootIDs[rootID] = struct{}{}
	}
	cloned.ProtectedPIDs = make(map[int]struct{}, len(policy.ProtectedPIDs))
	for pid := range policy.ProtectedPIDs {
		cloned.ProtectedPIDs[pid] = struct{}{}
	}
	return cloned
}

func pathsOverlap(left, right string) bool {
	return pathWithin(left, right) || pathWithin(right, left)
}

func pathWithin(candidate, root string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}
