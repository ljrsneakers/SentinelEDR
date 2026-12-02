//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"os"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestPreviousKeyRetirementAdmitsActiveOnlyAndPreservesKeyFiles(t *testing.T) {
	fixture := newFileFixture(t, []byte("retirement active-only fixture"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x51}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil); result.Outcome != OutcomeSucceeded {
		t.Fatalf("switch = %#v", result)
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
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("new active write = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	activeBefore := mustReadKeyFile(t, activePath)
	previousBefore := mustReadKeyFile(t, previousPath)
	activeDigest := sha256.Sum256(activeBefore)
	previousDigest := sha256.Sum256(previousBefore)

	retirer, err := OpenQuarantineActiveKeySwitcher(fixture.vault, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	result := retirer.RetirePreviousMasterKey(activePath, previousPath, nil)
	if result.Outcome != OutcomeSucceeded ||
		result.Reason != QuarantinePreviousKeyRetirementCompleted ||
		result.State != QuarantinePreviousKeyRetired || result.Replayed ||
		result.Summary.ActiveV3 != 1 || result.Summary.PreviousV3 != 0 {
		t.Fatalf("retirement = %#v", result)
	}
	replay := retirer.RetirePreviousMasterKey(activePath, previousPath, nil)
	if replay.Outcome != OutcomeSucceeded ||
		replay.Reason != QuarantinePreviousKeyRetirementReplayed || !replay.Replayed {
		t.Fatalf("retirement replay = %#v", replay)
	}
	if err := retirer.Close(); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(mustReadKeyFile(t, activePath)) != activeDigest ||
		sha256.Sum256(mustReadKeyFile(t, previousPath)) != previousDigest {
		t.Fatal("retirement mutated a key file")
	}

	if dual, openErr := OpenFileExecutor(fixture.cfg); openErr == nil || dual != nil {
		if dual != nil {
			_ = dual.Close()
		}
		t.Fatal("dual-key startup bypassed retired marker")
	}
	fixture.cfg.PreviousMasterKey = nil
	activeOnly, err := OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("active-only startup after retirement = %v", err)
	}
	if err := activeOnly.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPreviousKeyRetirementBlocksPreviousDependencyWithoutMarker(t *testing.T) {
	fixture := newFileFixture(t, []byte("retirement previous dependency"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("old active write = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x52}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil); result.Outcome != OutcomeSucceeded {
		t.Fatalf("switch = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	retirer, err := OpenQuarantineActiveKeySwitcher(fixture.vault, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	result := retirer.RetirePreviousMasterKey(activePath, previousPath, nil)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantinePreviousKeyRetirementBlocked {
		t.Fatalf("blocked retirement = %#v", result)
	}
	if _, found, markerErr := retirer.ledger.getPreviousKeyRetirement(); markerErr != nil || found {
		t.Fatalf("blocked retirement marker found=%v err=%v", found, markerErr)
	}
	if err := retirer.Close(); err != nil {
		t.Fatal(err)
	}
	assertSwitchKeyFiles(t, activePath, previousPath, newKey, oldKey)
}

func TestPreviousKeyRetirementAcceptsCompletedRollbackWithoutDependencies(t *testing.T) {
	fixture := newFileFixture(t, []byte("retirement rollback terminal"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x54}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if result := switcher.SwitchActiveMasterKeyFiles(activePath, previousPath, nil); result.Outcome != OutcomeSucceeded {
		t.Fatalf("switch = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}
	rollbacker, err := OpenQuarantineActiveKeySwitcher(fixture.vault, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if result := rollbacker.RollbackActiveMasterKeyFiles(activePath, previousPath, nil); result.Outcome != OutcomeSucceeded {
		t.Fatalf("rollback = %#v", result)
	}
	if err := rollbacker.Close(); err != nil {
		t.Fatal(err)
	}
	retirer, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	result := retirer.RetirePreviousMasterKey(activePath, previousPath, nil)
	if result.Outcome != OutcomeSucceeded ||
		result.Reason != QuarantinePreviousKeyRetirementCompleted ||
		result.Summary.PreviousV3 != 0 {
		t.Fatalf("rollback retirement = %#v", result)
	}
	if err := retirer.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.MasterKey = oldKey
	fixture.cfg.PreviousMasterKey = nil
	activeOnly, err := OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("post-rollback active-only startup = %v", err)
	}
	if err := activeOnly.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPreviousKeyRetirementRejectsPreparedAndTamperedMarker(t *testing.T) {
	fixture := newFileFixture(t, []byte("retirement marker rejection"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	oldKey := append([]byte(nil), fixture.cfg.MasterKey...)
	newKey := bytes.Repeat([]byte{0x53}, QuarantineMasterKeyBytes)
	activePath, previousPath := writeSwitchKeyFiles(t, oldKey, newKey)
	switcher, err := OpenQuarantineActiveKeySwitcher(fixture.vault, oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	oldIdentity, _ := switcher.keySet.ActiveIdentity()
	newIdentity, _ := switcher.keySet.PreviousIdentity()
	if err := switcher.ledger.putPreparedActiveSwitch(newActiveSwitchRecord(oldIdentity, newIdentity, 1)); err != nil {
		t.Fatal(err)
	}
	if result := switcher.RetirePreviousMasterKey(activePath, previousPath, nil); result.Outcome != OutcomeRejected {
		t.Fatalf("prepared retirement = %#v", result)
	}
	if err := switcher.Close(); err != nil {
		t.Fatal(err)
	}

	ledger := openRawLedgerForRetirementTest(t, fixture.vault)
	err = ledger.db.Update(func(tx *bolt.Tx) error {
		bucket, createErr := tx.CreateBucketIfNotExists([]byte(keyRetirementBucketName))
		if createErr != nil {
			return createErr
		}
		return bucket.Put([]byte(keyRetirementRecordKey), []byte(`{"version":1}`))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.close(); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.PreviousMasterKey = nil
	if opened, openErr := OpenFileExecutor(fixture.cfg); openErr == nil || opened != nil {
		if opened != nil {
			_ = opened.Close()
		}
		t.Fatal("single-key startup accepted malformed retirement marker")
	}
}

func mustReadKeyFile(t *testing.T, path string) []byte {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func openRawLedgerForRetirementTest(t *testing.T, vault string) *fileLedger {
	t.Helper()
	vaultFD, err := openPinnedDirectory(vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.NewFile(uintptr(vaultFD), "vault").Close() })
	ledger, err := openExistingFileLedgerExclusive(vaultFD)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}
