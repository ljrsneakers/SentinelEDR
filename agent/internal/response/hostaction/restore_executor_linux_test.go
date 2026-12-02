//go:build linux

package hostaction

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const alternateQuarantineRequestID = "55555555-5555-4555-8555-555555555555"

func prepareRestorableFixture(t *testing.T, content []byte) (fileFixture, *FileExecutor, RestoreFileRequest) {
	t.Helper()
	fixture := newFileFixture(t, content)
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || result.Replayed {
		_ = executor.Close()
		t.Fatalf("quarantine Execute() = %#v", result)
	}
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID
	return fixture, executor, restore
}

func TestFileRestoreCreatesSafeTargetAndPersistsReplay(t *testing.T) {
	content := []byte("restorable quarantine fixture")
	fixture := newFileFixture(t, content)
	if err := os.Chmod(fixture.filePath, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID

	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("quarantine Execute() = %#v", result)
	}
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("RestoreDryRun() = %#v", result)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("Restore() = %#v", result)
	}
	got, err := os.ReadFile(fixture.filePath)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("restored content mismatch")
	}
	info, err := os.Lstat(fixture.filePath)
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("restored mode/type = %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
		t.Fatalf("restore removed quarantine object: %v", err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}

	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Restore() = %#v", result)
	}
}

func TestFileRestoreMetadataIsEncryptedAndBound(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("metadata secrecy fixture"))
	defer func() { _ = executor.Close() }()
	record, found, err := executor.ledger.get(fixture.req.RequestID)
	if err != nil || !found || record.Version != quarantineMetadataVersion ||
		len(record.MetadataNonce) != 12 || len(record.MetadataCiphertext) == 0 {
		t.Fatalf("v3 quarantine record = %#v, %v", record, err)
	}
	ledgerBytes, err := os.ReadFile(filepath.Join(fixture.vault, ledgerFileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ledgerBytes, []byte(fixture.req.RelativePath)) {
		t.Fatalf("ledger exposes restore path")
	}
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeReady {
		t.Fatalf("RestoreDryRun() = %#v", result)
	}

	tampered := record
	tampered.MetadataCiphertext = append([]byte(nil), record.MetadataCiphertext...)
	tampered.MetadataCiphertext[0] ^= 0xff
	if err := executor.ledger.put(fixture.req.RequestID, tampered); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("tampered metadata Restore() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatalf("tampered metadata created destination")
	}
}

func TestFileRestoreRejectsUnknownLedgerKeyIdentityWithoutTrialDecrypt(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("ledger identity fixture"))
	defer func() { _ = executor.Close() }()
	record, found, err := executor.ledger.get(fixture.req.RequestID)
	if err != nil || !found {
		t.Fatalf("get record: %v", err)
	}
	record.KeyIdentity = strings.Repeat("0", 64)
	if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
		t.Fatalf("put syntactically valid unknown identity: %v", err)
	}
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("unknown identity RestoreDryRun() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatal("unknown identity created a restore target")
	}
}

func TestFileRestoreRejectsVaultHeaderKeyIdentityTamper(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("header identity fixture"))
	defer func() { _ = executor.Close() }()
	objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
	object, err := os.OpenFile(objectPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	identityByte := make([]byte, 1)
	if _, err := object.ReadAt(identityByte, 20); err != nil {
		_ = object.Close()
		t.Fatal(err)
	}
	identityByte[0] ^= 0xff
	if _, err := object.WriteAt(identityByte, 20); err != nil {
		_ = object.Close()
		t.Fatal(err)
	}
	if err := object.Close(); err != nil {
		t.Fatal(err)
	}
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("tampered header RestoreDryRun() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatal("tampered header created a restore target")
	}
}

func TestFileRestoreReadsLegacyV2InSingleKeyMode(t *testing.T) {
	content := []byte("legacy v2 single-key compatibility fixture")
	fixture := newFileFixture(t, content)
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	installLegacyV2Quarantine(t, fixture, executor, content)
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID
	if result := executor.RestoreDryRun(restore); result.Outcome != OutcomeReady {
		t.Fatalf("legacy RestoreDryRun() = %#v", result)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded {
		t.Fatalf("legacy Restore() = %#v", result)
	}
	got, err := os.ReadFile(fixture.filePath)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("legacy restored content = %q, %v", got, err)
	}
	legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
	if _, err := os.Stat(filepath.Join(fixture.vault, legacyName)); err != nil {
		t.Fatalf("legacy restore removed object: %v", err)
	}
}

func installLegacyV2Quarantine(t *testing.T, fixture fileFixture, executor *FileExecutor, content []byte) {
	t.Helper()
	fingerprint := requestFingerprint(fixture.req)
	legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
	block, err := aes.NewCipher(executor.key[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	prefix := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	var object bytes.Buffer
	header := make([]byte, vaultHeaderV1Bytes)
	copy(header[:8], []byte(vaultMagicV1))
	binary.BigEndian.PutUint32(header[8:12], vaultChunkBytes)
	binary.BigEndian.PutUint64(header[12:20], uint64(len(content)))
	copy(header[20:28], prefix[:])
	_, _ = object.Write(header)
	for counter, offset := uint32(0), 0; offset < len(content); counter++ {
		end := offset + vaultChunkBytes
		if end > len(content) {
			end = len(content)
		}
		sealed := aead.Seal(nil, vaultNonce(prefix, counter), content[offset:end], vaultAAD(fingerprint, counter))
		var frame [4]byte
		binary.BigEndian.PutUint32(frame[:], uint32(len(sealed)))
		_, _ = object.Write(frame[:])
		_, _ = object.Write(sealed)
		offset = end
	}
	if err := os.WriteFile(filepath.Join(fixture.vault, legacyName), object.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := quarantineMetadata{
		Version: 2, QuarantineRequestID: fixture.req.RequestID, QuarantineFingerprint: fingerprint,
		RootID: fixture.req.RootID, RelativePath: fixture.req.RelativePath,
		ExpectedSize: fixture.req.ExpectedSize, ExpectedSHA256: fixture.req.ExpectedSHA256,
		ObjectName: legacyName,
	}
	plain, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	metadataCipher, derived, err := metadataAEAD(executor.key[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(derived)
	nonce := bytes.Repeat([]byte{0x4b}, metadataCipher.NonceSize())
	record := ledgerRecord{
		Version: 2, Fingerprint: fingerprint, State: ledgerSucceeded, ObjectName: legacyName,
		MetadataNonce: nonce, MetadataCiphertext: metadataCipher.Seal(
			nil, nonce, plain, quarantineMetadataAAD(2, fixture.req.RequestID, ""),
		),
		UpdatedUnix: 1,
	}
	if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fixture.filePath); err != nil {
		t.Fatal(err)
	}
}

func TestFileRestoreRejectsLegacyV1Object(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("legacy fixture"))
	defer func() { _ = executor.Close() }()
	record, found, err := executor.ledger.get(fixture.req.RequestID)
	if err != nil || !found {
		t.Fatalf("get record: %v", err)
	}
	record.Version = 1
	record.KeyIdentity = ""
	record.MetadataNonce = nil
	record.MetadataCiphertext = nil
	if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe || result.Replayed {
		t.Fatalf("legacy Restore() = %#v", result)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe || !result.Replayed {
		t.Fatalf("legacy replay Restore() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatalf("legacy object created destination")
	}
}

func TestFileRestoreRejectsDamagedVaultObject(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("ciphertext integrity fixture"))
	defer func() { _ = executor.Close() }()
	objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
	object, err := os.OpenFile(objectPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, err := object.Stat()
	if err != nil || info.Size() < 1 {
		_ = object.Close()
		t.Fatalf("object stat: %v", err)
	}
	last := make([]byte, 1)
	if _, err := object.ReadAt(last, info.Size()-1); err != nil {
		_ = object.Close()
		t.Fatal(err)
	}
	last[0] ^= 0xff
	if _, err := object.WriteAt(last, info.Size()-1); err != nil {
		_ = object.Close()
		t.Fatal(err)
	}
	if err := object.Close(); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("damaged object Restore() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatalf("damaged object created destination")
	}
}

func TestFileRestoreNeverOverwritesExistingTarget(t *testing.T) {
	tests := []struct {
		name  string
		plant func(t *testing.T, fixture fileFixture) string
	}{
		{
			name: "regular file",
			plant: func(t *testing.T, fixture fileFixture) string {
				t.Helper()
				if err := os.WriteFile(fixture.filePath, []byte("do not overwrite"), 0o600); err != nil {
					t.Fatal(err)
				}
				return fixture.filePath
			},
		},
		{
			name: "matching regular file",
			plant: func(t *testing.T, fixture fileFixture) string {
				t.Helper()
				if err := os.WriteFile(fixture.filePath, []byte("quarantined content"), 0o600); err != nil {
					t.Fatal(err)
				}
				return fixture.filePath
			},
		},
		{
			name: "symlink",
			plant: func(t *testing.T, fixture fileFixture) string {
				t.Helper()
				outside := filepath.Join(filepath.Dir(fixture.root), "outside-restore-target")
				if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, fixture.filePath); err != nil {
					t.Fatal(err)
				}
				return outside
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, executor, restore := prepareRestorableFixture(t, []byte("quarantined content"))
			defer func() { _ = executor.Close() }()
			preservedPath := tc.plant(t, fixture)
			before, err := os.ReadFile(preservedPath)
			if err != nil {
				t.Fatal(err)
			}
			if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe {
				t.Fatalf("Restore() = %#v", result)
			}
			after, err := os.ReadFile(preservedPath)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("existing target changed")
			}
		})
	}
}

func TestFileRestoreRejectsParentReplacement(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("parent replacement fixture"))
	defer func() { _ = executor.Close() }()
	parent := filepath.Dir(fixture.filePath)
	movedParent := parent + "-moved"
	outside := filepath.Join(filepath.Dir(fixture.root), "outside-parent")
	if err := os.Rename(parent, movedParent); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, parent); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("Restore() = %#v", result)
	}
	if _, err := os.Lstat(filepath.Join(outside, filepath.Base(fixture.filePath))); !os.IsNotExist(err) {
		t.Fatalf("restore escaped through replaced parent")
	}
	if entries, err := os.ReadDir(movedParent); err != nil || len(entries) != 0 {
		t.Fatalf("moved parent changed: %v, %v", entries, err)
	}
}

func TestFileRestoreReconcilesPreparedStateAndRejectsCollision(t *testing.T) {
	content := []byte("prepared restore fixture")
	fixture, executor, restore := prepareRestorableFixture(t, content)
	defer func() { _ = executor.Close() }()
	fingerprint := restoreRequestFingerprint(restore)
	if err := executor.ledger.putRestore(restore.RequestID, restoreLedgerRecord{
		Version: 1, Fingerprint: fingerprint, State: restorePrepared, UpdatedUnix: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.filePath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("prepared reconciliation Restore() = %#v", result)
	}

	collision := restore
	collision.QuarantineRequestID = alternateQuarantineRequestID
	if result := executor.Restore(collision); result.Outcome != OutcomeRejected {
		t.Fatalf("collision Restore() = %#v", result)
	}
	got, err := os.ReadFile(fixture.filePath)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("collision changed restored target")
	}
}

func TestFileRestorePreparedMissingTargetCompletesWithoutOverwrite(t *testing.T) {
	fixture, executor, restore := prepareRestorableFixture(t, []byte("prepared missing target fixture"))
	defer func() { _ = executor.Close() }()
	if err := executor.ledger.putRestore(restore.RequestID, restoreLedgerRecord{
		Version: 1, Fingerprint: restoreRequestFingerprint(restore), State: restorePrepared, UpdatedUnix: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("prepared missing Restore() = %#v", result)
	}
	entries, err := os.ReadDir(filepath.Dir(fixture.filePath))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".sentineledr-restore-") {
			t.Fatalf("restore temp left behind")
		}
	}
}

func TestFileRestoreDisabledHasNoSideEffects(t *testing.T) {
	fixture := newFileFixture(t, []byte("disabled restore fixture"))
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID
	if result := executor.Restore(restore); result.Outcome != OutcomeRejected {
		t.Fatalf("Restore() = %#v", result)
	}
	if _, err := os.Stat(fixture.filePath); err != nil {
		t.Fatalf("disabled restore changed source: %v", err)
	}
	if _, found, err := executor.ledger.getRestore(restore.RequestID); err != nil || found {
		t.Fatalf("disabled restore wrote ledger: found=%v err=%v", found, err)
	}
}
