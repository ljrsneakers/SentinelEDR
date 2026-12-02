//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenFileExecutorLoadsPreviousOnlyAfterReadyInventory(t *testing.T) {
	fixture := newFileFixture(t, []byte("ready dual-key startup"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}

	previous := bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
	fixture.cfg.PreviousMasterKey = previous
	executor, err := OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("OpenFileExecutor() dual-key error = %v", err)
	}
	if !executor.keySet.HasPrevious() {
		t.Fatal("dual-key executor did not retain previous identity")
	}
	previousIdentity := DeriveQuarantineKeyIdentity(previous)
	selected, ok := executor.keyForRecord(QuarantineKeyIdentityRecordVersion, previousIdentity)
	if !ok || !bytes.Equal(selected, previous) {
		t.Fatal("previous identity did not select the exact previous key")
	}
	if record := mustQuarantineRecord(t, executor, fixture.req.RequestID); record.KeyIdentity == previousIdentity {
		t.Fatal("startup changed an active record to the previous identity")
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(executor.key[:], make([]byte, QuarantineMasterKeyBytes)) ||
		!bytes.Equal(executor.previous[:], make([]byte, QuarantineMasterKeyBytes)) ||
		executor.keySet.HasPrevious() {
		t.Fatal("Close() retained key authority")
	}
	if !bytes.Equal(previous, fixture.cfg.PreviousMasterKey) {
		t.Fatal("executor modified caller previous key")
	}
}

func TestDualKeyExecutorReadsPreviousV3AndKeepsActiveOnlyWrites(t *testing.T) {
	previousKey := bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
	previousFixture := newFileFixture(t, []byte("previous-key v3 object"))
	previousFixture.req.RequestID = alternateQuarantineRequestID
	previousFixture.cfg.MasterKey = previousKey
	previousExecutor := openFixtureExecutor(t, previousFixture)
	if result := previousExecutor.Execute(previousFixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("previous Execute() = %#v", result)
	}
	previousRecord := mustQuarantineRecord(t, previousExecutor, previousFixture.req.RequestID)
	previousObject, err := os.ReadFile(filepath.Join(previousFixture.vault, previousRecord.ObjectName))
	if err != nil {
		t.Fatal(err)
	}
	if err := previousExecutor.Close(); err != nil {
		t.Fatal(err)
	}

	fixture := newFileFixture(t, []byte("active startup placeholder"))
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fixture.filePath); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.PreviousMasterKey = previousKey
	executor, err = OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = executor.Close() }()
	if err := os.WriteFile(filepath.Join(fixture.vault, previousRecord.ObjectName), previousObject, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executor.ledger.put(previousFixture.req.RequestID, previousRecord); err != nil {
		t.Fatal(err)
	}
	restore := validRestoreFileRequest()
	restore.QuarantineRequestID = previousFixture.req.RequestID
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded {
		t.Fatalf("previous-key Restore() = %#v", result)
	}
	if got, err := os.ReadFile(fixture.filePath); err != nil || !bytes.Equal(got, []byte("previous-key v3 object")) {
		t.Fatalf("previous-key restore mismatch: %v", err)
	}

	fixture.req.ExpectedSize = int64(len("previous-key v3 object"))
	digest := sha256.Sum256([]byte("previous-key v3 object"))
	fixture.req.ExpectedSHA256 = hex.EncodeToString(digest[:])
	var stat unix.Stat_t
	if err := unix.Stat(fixture.filePath, &stat); err != nil {
		t.Fatal(err)
	}
	fixture.req.ExpectedDevice = stat.Dev
	fixture.req.ExpectedInode = stat.Ino
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("dual-key active Execute() = %#v", result)
	}
	activeRecord := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	activeIdentity, ok := executor.keySet.ActiveIdentity()
	if !ok || activeRecord.KeyIdentity != activeIdentity || activeRecord.KeyIdentity == previousRecord.KeyIdentity {
		t.Fatal("dual-key write did not use only the active identity")
	}
}

func TestOpenFileExecutorDualKeyStartupRequiresExistingUnlockedLedger(t *testing.T) {
	t.Run("missing ledger", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("missing ledger"))
		fixture.cfg.PreviousMasterKey = bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
		ledgerPath := filepath.Join(fixture.vault, ledgerFileName)
		if executor, err := OpenFileExecutor(fixture.cfg); err == nil || executor != nil {
			if executor != nil {
				_ = executor.Close()
			}
			t.Fatal("dual-key startup created a missing ledger")
		}
		if _, err := os.Lstat(ledgerPath); !os.IsNotExist(err) {
			t.Fatalf("dual-key startup changed missing ledger: %v", err)
		}
	})

	t.Run("running writer", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("running writer"))
		writer := openFixtureExecutor(t, fixture)
		defer func() { _ = writer.Close() }()
		fixture.cfg.PreviousMasterKey = bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
		if executor, err := OpenFileExecutor(fixture.cfg); err == nil || executor != nil {
			if executor != nil {
				_ = executor.Close()
			}
			t.Fatal("dual-key startup bypassed the existing writer lock")
		}
	})
}

func TestOpenFileExecutorDualKeyStartupBlocksUnsafeInventoryWithoutMutation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T) fileFixture
	}{
		{name: "legacy v2", prepare: func(t *testing.T) fileFixture {
			fixture, executor, _, _ := prepareLegacyMigrationFixture(t, []byte("legacy blocker"))
			if err := executor.Close(); err != nil {
				t.Fatal(err)
			}
			return fixture
		}},
		{name: "unknown identity", prepare: func(t *testing.T) fileFixture {
			fixture := newFileFixture(t, []byte("identity blocker"))
			executor := openFixtureExecutor(t, fixture)
			if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
				t.Fatalf("Execute() = %#v", result)
			}
			record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
			record.KeyIdentity = strings.Repeat("b", 64)
			if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
				t.Fatal(err)
			}
			if err := executor.Close(); err != nil {
				t.Fatal(err)
			}
			return fixture
		}},
		{name: "untracked vault entry", prepare: func(t *testing.T) fileFixture {
			fixture := newFileFixture(t, []byte("untracked blocker"))
			executor := openFixtureExecutor(t, fixture)
			if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
				t.Fatalf("Execute() = %#v", result)
			}
			if err := executor.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture.vault, ".tmp-untracked"), []byte("ciphertext"), 0o600); err != nil {
				t.Fatal(err)
			}
			return fixture
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := tc.prepare(t)
			beforeLedger, err := os.ReadFile(filepath.Join(fixture.vault, ledgerFileName))
			if err != nil {
				t.Fatal(err)
			}
			beforeNames := migrationPreflightVaultNames(t, fixture.vault)
			fixture.cfg.PreviousMasterKey = bytes.Repeat([]byte{0x6b}, QuarantineMasterKeyBytes)
			if executor, openErr := OpenFileExecutor(fixture.cfg); openErr == nil || executor != nil {
				if executor != nil {
					_ = executor.Close()
				}
				t.Fatal("unsafe inventory entered a dual-key window")
			}
			afterLedger, err := os.ReadFile(filepath.Join(fixture.vault, ledgerFileName))
			if err != nil || !bytes.Equal(afterLedger, beforeLedger) {
				t.Fatal("blocked dual-key startup changed ledger bytes")
			}
			if afterNames := migrationPreflightVaultNames(t, fixture.vault); !reflect.DeepEqual(afterNames, beforeNames) {
				t.Fatalf("blocked dual-key startup changed vault: before=%v after=%v", beforeNames, afterNames)
			}
		})
	}
}

func TestOpenFileExecutorDualKeyStartupRejectsDuplicateKeys(t *testing.T) {
	fixture := newFileFixture(t, []byte("duplicate key"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.cfg.PreviousMasterKey = append([]byte(nil), fixture.cfg.MasterKey...)
	if executor, err := OpenFileExecutor(fixture.cfg); err == nil || executor != nil {
		if executor != nil {
			_ = executor.Close()
		}
		t.Fatal("duplicate active and previous keys were accepted")
	}
}
