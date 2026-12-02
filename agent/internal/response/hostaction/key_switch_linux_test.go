//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

func TestActiveKeySwitchExchangesSlotsAndAdmitsRestart(t *testing.T) {
	fixture := newFileFixture(t, []byte("active switch fixture"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	oldRecord := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}

	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil)
	if result.Outcome != OutcomeSucceeded || result.Reason != QuarantineActiveSwitchCompleted ||
		result.State != QuarantineActiveSwitchActivated || result.Replayed ||
		result.Summary.TotalRecords != 1 || result.Summary.ActiveV3 != 0 ||
		result.Summary.PreviousV3 != 1 {
		t.Fatalf("SwitchActiveMasterKeyFiles() = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, newKey, oldKey)
	switcher, err = OpenQuarantineActiveKeySwitcher(fixture.vault, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	replay := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil)
	if replay.Outcome != OutcomeSucceeded || replay.Reason != QuarantineActiveSwitchReplayed ||
		!replay.Replayed || replay.State != QuarantineActiveSwitchActivated {
		t.Fatalf("activated replay = %#v", replay)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, newKey, oldKey)

	fixture.cfg.MasterKey = newKey
	fixture.cfg.PreviousMasterKey = oldKey
	executor, err = OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("post-switch OpenFileExecutor() = %v", err)
	}
	defer func() { _ = executor.Close() }()
	record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if record.KeyIdentity != oldRecord.KeyIdentity {
		t.Fatal("restart rewrote an old object identity")
	}
	selected, ok := executor.keyForRecord(record.Version, record.KeyIdentity)
	if !ok || !bytes.Equal(selected, oldKey) {
		t.Fatal("post-switch restart did not route the old object to previous")
	}
	newContent := []byte("post-switch active write")
	if err := os.WriteFile(fixture.filePath, newContent, 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(fixture.filePath, &stat); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(newContent)
	newRequest := fixture.req
	newRequest.RequestID = alternateQuarantineRequestID
	newRequest.ExpectedDevice = stat.Dev
	newRequest.ExpectedInode = stat.Ino
	newRequest.ExpectedSize = int64(len(newContent))
	newRequest.ExpectedSHA256 = hex.EncodeToString(digest[:])
	if result := executor.Execute(newRequest); result.Outcome != OutcomeSucceeded {
		t.Fatalf("post-switch Execute() = %#v", result)
	}
	newRecord := mustQuarantineRecord(t, executor, newRequest.RequestID)
	newActiveIdentity, activeOK := executor.keySet.ActiveIdentity()
	if !activeOK || newRecord.KeyIdentity != newActiveIdentity ||
		newRecord.KeyIdentity == oldRecord.KeyIdentity {
		t.Fatal("post-switch write did not use only the new active key")
	}
	marker, found, err := executor.ledger.getActiveSwitch()
	if err != nil || !found || marker.State != QuarantineActiveSwitchActivated {
		t.Fatalf("active switch marker = %#v, %v, %v", marker, found, err)
	}
}

func TestPreparedSwitchRecoveryActivatesWithoutSwappingBack(t *testing.T) {
	fixture := newFileFixture(t, []byte("prepared recovery fixture"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x71}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	oldIdentity, _ := switcher.keySet.ActiveIdentity()
	newIdentity, _ := switcher.keySet.PreviousIdentity()
	record := newActiveSwitchRecord(oldIdentity, newIdentity, 1)
	if err := switcher.ledger.putPreparedActiveSwitch(record); err != nil {
		t.Fatal(err)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	if swapped, err := swapPrivateMasterKeyFiles(
		activePath, previousPath, oldIdentity, newIdentity,
	); err != nil || !swapped {
		t.Fatalf("manual exchange = %v, %v", swapped, err)
	}

	fixture.cfg.MasterKey = newKey
	fixture.cfg.PreviousMasterKey = oldKey
	executor, err = OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("recovery OpenFileExecutor() = %v", err)
	}
	marker, found, err := executor.ledger.getActiveSwitch()
	if err != nil || !found || marker.State != QuarantineActiveSwitchActivated {
		t.Fatalf("recovered marker = %#v, %v, %v", marker, found, err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, newKey, oldKey)

	fixture.cfg.PreviousMasterKey = nil
	if activeOnly, openErr := OpenFileExecutor(fixture.cfg); openErr == nil || activeOnly != nil {
		if activeOnly != nil {
			_ = activeOnly.Close()
		}
		t.Fatal("active-only startup bypassed an activated switch marker")
	}
}

func TestActiveKeySwitchBlocksBeforeMarkerOrFileMutation(t *testing.T) {
	fixture := newFileFixture(t, []byte("blocked switch fixture"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.vault, ".untracked"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x72}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantineActiveSwitchBlocked {
		t.Fatalf("blocked switch = %#v", result)
	}
	if _, found, markerErr := switcher.ledger.getActiveSwitch(); markerErr != nil || found {
		t.Fatalf("blocked switch persisted marker: found=%v err=%v", found, markerErr)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, oldKey, newKey)
}

func TestActiveKeySwitchRejectsUnsafeKeyFileBeforeMarker(t *testing.T) {
	fixture := newFileFixture(t, []byte("unsafe key file fixture"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x75}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	if err := os.Chmod(previousPath, 0o400); err != nil {
		t.Fatal(err)
	}
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantineActiveSwitchBlocked {
		t.Fatalf("unsafe key file switch = %#v", result)
	}
	if _, found, markerErr := switcher.ledger.getActiveSwitch(); markerErr != nil || found {
		t.Fatalf("unsafe key file persisted marker: found=%v err=%v", found, markerErr)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestActiveSwitchMalformedMarkerFailsClosed(t *testing.T) {
	fixture := newFileFixture(t, []byte("malformed marker fixture"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.ledger.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte(keySwitchBucketName))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenFileExecutor(fixture.cfg); err == nil || reopened != nil {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatal("active-only startup accepted an empty switch marker bucket")
	}
	if migrator, err := OpenQuarantineMigrationExecutor(
		fixture.vault, fixture.cfg.MasterKey,
	); err == nil || migrator != nil {
		if migrator != nil {
			_ = migrator.Close()
		}
		t.Fatal("migration executor accepted an empty switch marker bucket")
	}
}

func TestActiveSwitchUnknownMarkerFieldFailsClosed(t *testing.T) {
	fixture := newFileFixture(t, []byte("unknown marker field fixture"))
	executor := openFixtureExecutor(t, fixture)
	activeIdentity, _ := executor.keySet.ActiveIdentity()
	newKey := bytes.Repeat([]byte{0x76}, QuarantineMasterKeyBytes)
	record := newActiveSwitchRecord(
		activeIdentity, DeriveQuarantineKeyIdentity(newKey), 1,
	)
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded[:len(encoded)-1], []byte(`,"extra":true}`)...)
	if err := executor.ledger.db.Update(func(tx *bolt.Tx) error {
		bucket, createErr := tx.CreateBucket([]byte(keySwitchBucketName))
		if createErr != nil {
			return createErr
		}
		return bucket.Put([]byte(keySwitchRecordKey), encoded)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := executor.ledger.getActiveSwitch(); err == nil {
		t.Fatal("switch marker with an unknown JSON field was accepted")
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.PreviousMasterKey = newKey
	if reopened, err := OpenFileExecutor(fixture.cfg); err == nil || reopened != nil {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatal("dual-key startup accepted an unknown switch marker field")
	}
}

func TestActiveKeySwitchPostExchangeFailureDoesNotRollback(t *testing.T) {
	fixture := newFileFixture(t, []byte("no rollback fixture"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x73}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	oldIdentity, _ := switcher.keySet.ActiveIdentity()
	newIdentity, _ := switcher.keySet.PreviousIdentity()
	prepared := newActiveSwitchRecord(oldIdentity, newIdentity, 1)
	if err := switcher.ledger.putPreparedActiveSwitch(prepared); err != nil {
		t.Fatal(err)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	if swapped, swapErr := swapPrivateMasterKeyFiles(
		activePath, previousPath, oldIdentity, newIdentity,
	); swapErr != nil || !swapped {
		t.Fatalf("manual exchange = %v, %v", swapped, swapErr)
	}
	objectPath := filepath.Join(fixture.vault, record.ObjectName)
	if err := os.WriteFile(objectPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}

	switcher, err = OpenQuarantineActiveKeySwitcher(fixture.vault, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil)
	if result.Outcome != OutcomeExecutionUnknown ||
		result.Reason != QuarantineActiveSwitchExecutionUnknown {
		t.Fatalf("post-exchange failure = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, newKey, oldKey)
}

func TestActiveKeySwitcherRequiresStoppedAgentWriterLock(t *testing.T) {
	fixture := newFileFixture(t, []byte("writer lock fixture"))
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x74}, QuarantineMasterKeyBytes)
	if switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey); err == nil || switcher != nil {
		if switcher != nil {
			_ = switcher.Close()
		}
		t.Fatal("switcher bypassed the running Agent writer lock")
	}
}

func writeSwitchKeyFiles(t *testing.T, active, previous []byte) (string, string) {
	t.Helper()
	root, err := os.MkdirTemp("/opt", "sentineledr-switch-test-")
	if err != nil {
		t.Skip("test needs a private directory beneath /opt")
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	activePath := filepath.Join(root, "active.key")
	previousPath := filepath.Join(root, "previous.key")
	if err := os.WriteFile(activePath, active, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previousPath, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	return activePath, previousPath
}

func assertSwitchKeyFiles(t *testing.T, activePath, previousPath string,
	wantActive, wantPrevious []byte,
) {
	t.Helper()
	active, err := LoadPrivateMasterKey(activePath)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(active)
	previous, err := LoadPrivateMasterKey(previousPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(previous)
	if !bytes.Equal(active, wantActive) || !bytes.Equal(previous, wantPrevious) {
		t.Fatal("key file slots do not match the expected orientation")
	}
}
