//go:build linux

package hostaction

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

const orphanMigrationRequestID = "66666666-6666-4666-8666-666666666666"

func TestMigrationPreflightAuthenticatesActiveV3WithoutMutation(t *testing.T) {
	fixture := newFileFixture(t, []byte("active v3 preflight"))
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	beforeNames := migrationPreflightVaultNames(t, fixture.vault)
	beforeRecord := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	result, err := executor.MigrationPreflight(migrationPreflightPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wantSummary := QuarantineDualKeyPreflightSummary{
		ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 1, ActiveV3: 1,
	}
	if result.Summary != wantSummary || !result.Decision.Ready ||
		result.Decision.Reason != QuarantineDualKeyReady || result.UntrackedVaultEntries != 0 ||
		result.UntrackedLedgerRecords != 0 {
		t.Fatalf("MigrationPreflight() = %#v", result)
	}
	if afterRecord := mustQuarantineRecord(t, executor, fixture.req.RequestID); !reflect.DeepEqual(afterRecord, beforeRecord) {
		t.Fatalf("preflight changed ledger: before=%#v after=%#v", beforeRecord, afterRecord)
	}
	if afterNames := migrationPreflightVaultNames(t, fixture.vault); !reflect.DeepEqual(afterNames, beforeNames) {
		t.Fatalf("preflight changed vault: before=%v after=%v", beforeNames, afterNames)
	}
	if _, found, getErr := executor.ledger.getMigration(fixture.req.RequestID); getErr != nil || found {
		t.Fatalf("preflight wrote migration tombstone: found=%v err=%v", found, getErr)
	}
}

func TestOpenMigrationPreflightInspectorIsReadOnlyAndRequiresStoppedAgent(t *testing.T) {
	fixture := newFileFixture(t, []byte("read-only inspector"))
	executor := openFixtureExecutor(t, fixture)
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if inspector, err := OpenMigrationPreflightInspector(fixture.vault, fixture.cfg.MasterKey); err == nil ||
		inspector != nil {
		if inspector != nil {
			_ = inspector.Close()
		}
		t.Fatal("read-only inspector opened while writer owned the ledger")
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(fixture.vault, ledgerFileName)
	beforeLedger, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeNames := migrationPreflightVaultNames(t, fixture.vault)
	keyCopy := append([]byte(nil), fixture.cfg.MasterKey...)
	inspector, err := OpenMigrationPreflightInspector(fixture.vault, fixture.cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	if inspector.ledger == nil || inspector.ledger.db == nil || !inspector.ledger.db.IsReadOnly() {
		t.Fatal("inspector ledger is not read-only")
	}
	result, err := inspector.MigrationPreflight(migrationPreflightPolicy(), nil)
	if err != nil || !result.Decision.Ready {
		t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
	}
	if err := inspector.Close(); err != nil {
		t.Fatal(err)
	}
	afterLedger, err := os.ReadFile(ledgerPath)
	if err != nil || !bytes.Equal(afterLedger, beforeLedger) {
		t.Fatal("read-only inspector changed ledger bytes")
	}
	if afterNames := migrationPreflightVaultNames(t, fixture.vault); !reflect.DeepEqual(afterNames, beforeNames) {
		t.Fatalf("read-only inspector changed vault: before=%v after=%v", beforeNames, afterNames)
	}
	if !bytes.Equal(fixture.cfg.MasterKey, keyCopy) {
		t.Fatal("read-only inspector modified caller key")
	}
}

func TestMigrationPreflightClassifiesV2HoldAndDurableMigration(t *testing.T) {
	t.Run("v2 blocked", func(t *testing.T) {
		_, executor, policy, _ := prepareLegacyMigrationFixture(t, []byte("blocked v2"))
		defer func() { _ = executor.Close() }()
		result, err := executor.MigrationPreflight(policy, nil)
		if err != nil || result.Summary.BlockedV2 != 1 ||
			result.Decision.Reason != QuarantineDualKeyV2Blocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})

	t.Run("local evidence hold", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("held v2"))
		if err := executor.Close(); err != nil {
			t.Fatal(err)
		}
		if count, err := SetRetentionEvidenceHold(fixture.vault, request.QuarantineRequestID, true); err != nil || count != 1 {
			t.Fatalf("SetRetentionEvidenceHold() = %d, %v", count, err)
		}
		executor = openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		result, err := executor.MigrationPreflight(policy, nil)
		if err != nil || result.Summary.BlockedHeldV2 != 1 ||
			result.Decision.Reason != QuarantineDualKeyHoldBlocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})

	t.Run("object committed", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("durable migration"))
		defer func() { _ = executor.Close() }()
		stageMigrationObjectCommitted(t, fixture, executor, policy, request)
		result, err := executor.MigrationPreflight(policy, nil)
		if err != nil || result.Summary.MigrationInProgress != 1 ||
			result.Decision.Reason != QuarantineDualKeyMigrationBlocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})
}

func TestMigrationPreflightAllowsRetiredAndBlocksUnknownIdentity(t *testing.T) {
	t.Run("retired without object", func(t *testing.T) {
		fixture, executor, policy, _ := prepareLegacyMigrationFixture(t, []byte("retired v2"))
		defer func() { _ = executor.Close() }()
		if err := executor.ledger.putRetention(fixture.req.RequestID, retentionLedgerRecord{
			Version: 1, Fingerprint: strings.Repeat("a", 64), State: retentionSucceeded, UpdatedUnix: 1,
		}); err != nil {
			t.Fatal(err)
		}
		legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
		if err := os.Remove(filepath.Join(fixture.vault, legacyName)); err != nil {
			t.Fatal(err)
		}
		result, err := executor.MigrationPreflight(policy, nil)
		if err != nil || result.Summary.RetiredWithoutObject != 1 || !result.Decision.Ready ||
			result.Decision.Reason != QuarantineDualKeyReady {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})

	t.Run("unknown v3 identity", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("unknown identity"))
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
			t.Fatalf("Execute() = %#v", result)
		}
		record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
		record.KeyIdentity = strings.Repeat("b", 64)
		if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
			t.Fatal(err)
		}
		result, err := executor.MigrationPreflight(migrationPreflightPolicy(), nil)
		if err != nil || result.Summary.UnknownIdentityV3 != 1 || result.Decision.Ready ||
			result.Decision.Reason != QuarantineDualKeyIdentityBlocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})
}

func TestMigrationPreflightRejectsUntrackedVaultAndLedgerFacts(t *testing.T) {
	t.Run("vault entry", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("orphan vault"))
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
			t.Fatalf("Execute() = %#v", result)
		}
		if err := os.WriteFile(filepath.Join(fixture.vault, ".tmp-interrupted"), []byte("ciphertext"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := executor.MigrationPreflight(migrationPreflightPolicy(), nil)
		if err != nil || result.UntrackedVaultEntries != 1 || result.Decision.Ready ||
			result.Decision.Reason != QuarantineDualKeyConflictBlocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})

	t.Run("orphan migration tombstone", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("orphan ledger"))
		defer func() { _ = executor.Close() }()
		record := prepareMigrationRecordForTest(t, executor, policy, request)
		record.SourceObjectName = objectNameForVersion(
			orphanMigrationRequestID, fixture.req.ExpectedSHA256, 2,
		)
		record.DestinationObjectName = objectNameForVersion(
			orphanMigrationRequestID, fixture.req.ExpectedSHA256, QuarantineKeyIdentityRecordVersion,
		)
		record.Fingerprint = migrationRecordFingerprint(orphanMigrationRequestID, record)
		if err := executor.ledger.putMigration(orphanMigrationRequestID, record); err != nil {
			t.Fatal(err)
		}
		result, err := executor.MigrationPreflight(policy, nil)
		if err != nil || result.UntrackedLedgerRecords != 1 || result.Decision.Ready ||
			result.Decision.Reason != QuarantineDualKeyConflictBlocked {
			t.Fatalf("MigrationPreflight() = %#v, %v", result, err)
		}
	})
}

func TestMigrationPreflightFailsClosedOnMalformedOrOverLimitInventory(t *testing.T) {
	fixture := newFileFixture(t, []byte("malformed inventory"))
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	if err := executor.ledger.db.View(func(tx *bolt.Tx) error {
		return scanQuarantinePreflightBucket(tx.Bucket([]byte(ledgerBucketName)), 0,
			func(string, []byte) error { return nil })
	}); err == nil {
		t.Fatal("over-limit bucket scan succeeded")
	}
	if err := executor.ledger.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(ledgerBucketName)).Put([]byte(orphanMigrationRequestID), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	if result, err := executor.MigrationPreflight(migrationPreflightPolicy(), nil); err == nil ||
		result != (QuarantineMigrationPreflightResult{}) {
		t.Fatalf("malformed preflight = %#v, %v", result, err)
	}
}

func migrationPreflightPolicy() QuarantineMigrationPolicy {
	return QuarantineMigrationPolicy{Enabled: true, ExclusiveAccess: true, SingleKeyMode: true}
}

func migrationPreflightVaultNames(t *testing.T, vault string) []string {
	t.Helper()
	entries, err := os.ReadDir(vault)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}
