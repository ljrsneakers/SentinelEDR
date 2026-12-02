//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const postRollbackRequestID = "77777777-7777-4777-8777-777777777777"

type activatedRollbackFixture struct {
	fixture                  fileFixture
	oldKey, newKey           []byte
	activePath, previousPath string
	oldRecord, newRecord     ledgerRecord
}

func TestActiveKeyRollbackRestoresOldActiveAndAdmitsRestart(t *testing.T) {
	state := prepareActivatedRollbackFixture(t)
	rollbacker, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.newKey, state.oldKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	result := rollbacker.RollbackActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	)
	if result.Outcome != OutcomeSucceeded || result.Reason != QuarantineActiveRollbackCompleted ||
		result.State != QuarantineActiveRolledBack || result.Replayed ||
		result.Summary.TotalRecords != 2 || result.Summary.ActiveV3 != 1 ||
		result.Summary.PreviousV3 != 1 {
		t.Fatalf("RollbackActiveMasterKeyFiles() = %#v", result)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.oldKey, state.newKey)

	rollbacker, err = OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.oldKey, state.newKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	replay := rollbacker.RollbackActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	)
	if replay.Outcome != OutcomeSucceeded || replay.Reason != QuarantineActiveRollbackReplayed ||
		replay.State != QuarantineActiveRolledBack || !replay.Replayed {
		t.Fatalf("rollback replay = %#v", replay)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.oldKey, state.newKey)

	state.fixture.cfg.MasterKey = state.oldKey
	state.fixture.cfg.PreviousMasterKey = state.newKey
	executor, err := OpenFileExecutor(state.fixture.cfg)
	if err != nil {
		t.Fatalf("post-rollback OpenFileExecutor() = %v", err)
	}
	activeIdentity, _ := executor.keySet.ActiveIdentity()
	previousIdentity, _ := executor.keySet.PreviousIdentity()
	if state.oldRecord.KeyIdentity != activeIdentity ||
		state.newRecord.KeyIdentity != previousIdentity {
		t.Fatal("post-rollback identities are not routed to old-active/new-previous")
	}
	newRequest := writeRollbackSource(
		t, state.fixture, postRollbackRequestID, []byte("post-rollback active write"),
	)
	if writeResult := executor.Execute(newRequest); writeResult.Outcome != OutcomeSucceeded {
		t.Fatalf("post-rollback Execute() = %#v", writeResult)
	}
	if record := mustQuarantineRecord(t, executor, newRequest.RequestID); record.KeyIdentity != activeIdentity {
		t.Fatal("post-rollback write did not use the restored old active key")
	}
	rollback, found, err := executor.ledger.getActiveRollback()
	if err != nil || !found || rollback.State != QuarantineActiveRolledBack {
		t.Fatalf("rollback marker = %#v, %v, %v", rollback, found, err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	state.fixture.cfg.PreviousMasterKey = nil
	if activeOnly, openErr := OpenFileExecutor(state.fixture.cfg); openErr == nil || activeOnly != nil {
		if activeOnly != nil {
			_ = activeOnly.Close()
		}
		t.Fatal("active-only startup bypassed a completed rollback marker")
	}
	switcher, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.oldKey, state.newKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	switchResult := switcher.SwitchActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	)
	if switchResult.Outcome != OutcomeRejected ||
		switchResult.Reason != QuarantineActiveSwitchBlocked {
		t.Fatalf("forward switch after rollback = %#v", switchResult)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.oldKey, state.newKey)
}

func TestPreparedRollbackRecoveryCompletesWithoutSwappingForward(t *testing.T) {
	state := prepareActivatedRollbackFixture(t)
	rollbacker, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.newKey, state.oldKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	switchRecord, found, err := rollbacker.ledger.getActiveSwitch()
	if err != nil || !found {
		t.Fatal("activated switch marker unavailable")
	}
	prepared := newActiveRollbackRecord(switchRecord, 1)
	if err := rollbacker.ledger.putPreparedActiveRollback(prepared); err != nil {
		t.Fatal(err)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	if swapped, swapErr := swapPrivateMasterKeyFiles(
		state.activePath, state.previousPath,
		DeriveQuarantineKeyIdentity(state.newKey), DeriveQuarantineKeyIdentity(state.oldKey),
	); swapErr != nil || !swapped {
		t.Fatalf("manual rollback exchange = %v, %v", swapped, swapErr)
	}

	state.fixture.cfg.MasterKey = state.oldKey
	state.fixture.cfg.PreviousMasterKey = state.newKey
	executor, err := OpenFileExecutor(state.fixture.cfg)
	if err != nil {
		t.Fatalf("rollback recovery startup = %v", err)
	}
	rollback, found, err := executor.ledger.getActiveRollback()
	if err != nil || !found || rollback.State != QuarantineActiveRolledBack {
		t.Fatalf("recovered rollback marker = %#v, %v, %v", rollback, found, err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.oldKey, state.newKey)
}

func TestActiveKeyRollbackBlocksBeforeMarkerOrFileMutation(t *testing.T) {
	state := prepareActivatedRollbackFixture(t)
	if err := os.WriteFile(filepath.Join(state.fixture.vault, ".rollback-untracked"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rollbacker, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.newKey, state.oldKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	result := rollbacker.RollbackActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantineActiveRollbackBlocked {
		t.Fatalf("blocked rollback = %#v", result)
	}
	if _, found, markerErr := rollbacker.ledger.getActiveRollback(); markerErr != nil || found {
		t.Fatalf("blocked rollback persisted marker: found=%v err=%v", found, markerErr)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.newKey, state.oldKey)
}

func TestActiveKeyRollbackPostExchangeFailureDoesNotSwapAgain(t *testing.T) {
	state := prepareActivatedRollbackFixture(t)
	rollbacker, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.newKey, state.oldKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	switchRecord, found, err := rollbacker.ledger.getActiveSwitch()
	if err != nil || !found {
		t.Fatal("activated switch marker unavailable")
	}
	prepared := newActiveRollbackRecord(switchRecord, 1)
	if err := rollbacker.ledger.putPreparedActiveRollback(prepared); err != nil {
		t.Fatal(err)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	if swapped, swapErr := swapPrivateMasterKeyFiles(
		state.activePath, state.previousPath,
		DeriveQuarantineKeyIdentity(state.newKey), DeriveQuarantineKeyIdentity(state.oldKey),
	); swapErr != nil || !swapped {
		t.Fatalf("manual rollback exchange = %v, %v", swapped, swapErr)
	}
	if err := os.WriteFile(
		filepath.Join(state.fixture.vault, state.newRecord.ObjectName), []byte("tampered"), 0o600,
	); err != nil {
		t.Fatal(err)
	}

	rollbacker, err = OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.oldKey, state.newKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	result := rollbacker.RollbackActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	)
	if result.Outcome != OutcomeExecutionUnknown ||
		result.Reason != QuarantineActiveRollbackExecutionUnknown {
		t.Fatalf("post-exchange rollback failure = %#v", result)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, state.activePath, state.previousPath, state.oldKey, state.newKey)
}

func TestActiveKeyRollbackRequiresActivatedSwitchAndStoppedWriter(t *testing.T) {
	fixture := newFileFixture(t, []byte("rollback prerequisites fixture"))
	executor := openFixtureExecutor(t, fixture)
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x79}, QuarantineMasterKeyBytes)
	if rollbacker, err := OpenQuarantineActiveKeySwitcher(
		fixture.vault, oldKey, newKey,
	); err == nil || rollbacker != nil {
		if rollbacker != nil {
			_ = rollbacker.Close()
		}
		t.Fatal("rollbacker bypassed the running Agent writer lock")
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	rollbacker, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	result := rollbacker.RollbackActiveMasterKeyFiles(activePath, previousPath, nil)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantineActiveRollbackBlocked {
		t.Fatalf("rollback without activated switch = %#v", result)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestActiveKeyRollbackMalformedMarkerFailsClosed(t *testing.T) {
	state := prepareActivatedRollbackFixture(t)
	rollbacker, err := OpenQuarantineActiveKeySwitcher(
		state.fixture.vault, state.newKey, state.oldKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := rollbacker.ledger.db.Update(func(tx *bolt.Tx) error {
		_, createErr := tx.CreateBucket([]byte(keyRollbackBucketName))
		return createErr
	}); err != nil {
		t.Fatal(err)
	}
	if result := rollbacker.RollbackActiveMasterKeyFiles(
		state.activePath, state.previousPath, nil,
	); result.Outcome != OutcomeFailed || result.Reason != QuarantineActiveRollbackFailed {
		t.Fatalf("rollback with malformed marker = %#v", result)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	if executor, openErr := OpenFileExecutor(state.fixture.cfg); openErr == nil || executor != nil {
		if executor != nil {
			_ = executor.Close()
		}
		t.Fatal("Agent startup accepted a malformed rollback marker")
	}
}

func prepareActivatedRollbackFixture(t *testing.T) activatedRollbackFixture {
	t.Helper()
	fixture := newFileFixture(t, []byte("pre-switch old active object"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("old active Execute() = %#v", result)
	}
	oldRecord := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x78}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil); result.Outcome != OutcomeSucceeded {
		t.Fatalf("fixture switch = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}

	fixture.cfg.MasterKey = newKey
	fixture.cfg.PreviousMasterKey = oldKey
	executor, err = OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	newRequest := writeRollbackSource(
		t, fixture, alternateQuarantineRequestID, []byte("post-switch new active object"),
	)
	if result := executor.Execute(newRequest); result.Outcome != OutcomeSucceeded {
		t.Fatalf("new active Execute() = %#v", result)
	}
	newRecord := mustQuarantineRecord(t, executor, newRequest.RequestID)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	return activatedRollbackFixture{
		fixture: fixture, oldKey: oldKey, newKey: newKey,
		activePath: activePath, previousPath: previousPath,
		oldRecord: oldRecord, newRecord: newRecord,
	}
}

func writeRollbackSource(t *testing.T, fixture fileFixture, requestID string,
	content []byte,
) FileRequest {
	t.Helper()
	if err := os.WriteFile(fixture.filePath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(fixture.filePath, &stat); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	req := fixture.req
	req.RequestID = requestID
	req.ExpectedDevice = stat.Dev
	req.ExpectedInode = stat.Ino
	req.ExpectedSize = int64(len(content))
	req.ExpectedSHA256 = hex.EncodeToString(digest[:])
	return req
}
