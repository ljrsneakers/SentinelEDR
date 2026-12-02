//go:build linux

package hostaction

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func prepareLegacyMigrationFixture(t *testing.T, content []byte) (
	fileFixture, *FileExecutor, QuarantineMigrationPolicy, QuarantineMigrationRequest,
) {
	t.Helper()
	fixture := newFileFixture(t, content)
	fixture.cfg.Policy.FileRestoreEnabled = true
	executor := openFixtureExecutor(t, fixture)
	installLegacyV2Quarantine(t, fixture, executor, content)
	policy := QuarantineMigrationPolicy{Enabled: true, ExclusiveAccess: true, SingleKeyMode: true}
	request := QuarantineMigrationRequest{QuarantineRequestID: fixture.req.RequestID}
	return fixture, executor, policy, request
}

func TestQuarantineMigrationExecutorRewritesV2AndPersistsReplay(t *testing.T) {
	content := []byte("legacy object migrated without plaintext staging")
	fixture, executor, policy, request := prepareLegacyMigrationFixture(t, content)
	legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
	v3Name := objectName(fixture.req)
	legacyCiphertext, err := os.ReadFile(filepath.Join(fixture.vault, legacyName))
	if err != nil {
		t.Fatal(err)
	}
	if result := executor.MigrationDryRun(policy, request); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("MigrationDryRun() = %#v", result)
	}
	if _, found, err := executor.ledger.getMigration(request.QuarantineRequestID); err != nil || found {
		t.Fatalf("dry-run wrote tombstone: found=%v err=%v", found, err)
	}
	if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("MigrateQuarantineV2() = %#v", result)
	}
	if _, err := os.Lstat(filepath.Join(fixture.vault, legacyName)); !os.IsNotExist(err) {
		t.Fatalf("legacy object remains: %v", err)
	}
	v3Ciphertext, err := os.ReadFile(filepath.Join(fixture.vault, v3Name))
	if err != nil || bytes.Equal(v3Ciphertext, legacyCiphertext) || bytes.Contains(v3Ciphertext, content) {
		t.Fatalf("v3 ciphertext invalid: bytes=%d err=%v", len(v3Ciphertext), err)
	}
	quarantineRecord, found, err := executor.ledger.get(request.QuarantineRequestID)
	if err != nil || !found || quarantineRecord.Version != QuarantineKeyIdentityRecordVersion ||
		quarantineRecord.ObjectName != v3Name || quarantineRecord.UpdatedUnix != 1 ||
		quarantineRecord.KeyIdentity != DeriveQuarantineKeyIdentity(fixture.cfg.MasterKey) {
		t.Fatalf("v3 ledger = %#v found=%v err=%v", quarantineRecord, found, err)
	}
	migrationRecord, found, err := executor.ledger.getMigration(request.QuarantineRequestID)
	if err != nil || !found || migrationRecord.State != QuarantineMigrationSucceeded {
		t.Fatalf("migration tombstone = %#v found=%v err=%v", migrationRecord, found, err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed migration = %#v", result)
	}
	restore := validRestoreFileRequest()
	restore.RequestID = testQuarantineRequestID
	restore.QuarantineRequestID = fixture.req.RequestID
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded {
		t.Fatalf("migrated Restore() = %#v", result)
	}
	got, err := os.ReadFile(fixture.filePath)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("migrated restored content = %q, %v", got, err)
	}
}

func TestQuarantineMigrationExecutorRecoversDurableStages(t *testing.T) {
	tests := []struct {
		name  string
		stage func(*testing.T, fileFixture, *FileExecutor, QuarantineMigrationPolicy, QuarantineMigrationRequest)
	}{
		{name: "destination committed before tombstone", stage: stageMigrationDestinationOnly},
		{name: "object committed", stage: stageMigrationObjectCommitted},
		{name: "ledger committed with source", stage: stageMigrationLedgerCommitted},
		{name: "ledger committed after unlink", stage: stageMigrationSourceAlreadyMissing},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("migration crash stage"))
			tc.stage(t, fixture, executor, policy, request)
			if err := executor.Close(); err != nil {
				t.Fatal(err)
			}
			executor = openFixtureExecutor(t, fixture)
			defer func() { _ = executor.Close() }()
			if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeSucceeded || !result.Replayed {
				t.Fatalf("resumed migration = %#v", result)
			}
			assertMigrationCompleted(t, fixture, executor)
		})
	}
}

func TestQuarantineMigrationExecutorFailsClosedOnHoldAndReplacement(t *testing.T) {
	t.Run("evidence hold", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("held migration"))
		defer func() { _ = executor.Close() }()
		request.EvidenceHold = true
		if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeRejected {
			t.Fatalf("held migration = %#v", result)
		}
		assertLegacyMigrationUntouched(t, fixture, executor)
	})

	t.Run("orphan destination", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("orphan destination"))
		defer func() { _ = executor.Close() }()
		if err := os.WriteFile(filepath.Join(fixture.vault, objectName(fixture.req)), []byte("orphan"), 0o600); err != nil {
			t.Fatal(err)
		}
		if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("orphan migration = %#v", result)
		}
		if _, found, err := executor.ledger.getMigration(request.QuarantineRequestID); err != nil || found {
			t.Fatalf("orphan wrote tombstone: found=%v err=%v", found, err)
		}
	})

	t.Run("source replaced after prepare", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("source replacement"))
		defer func() { _ = executor.Close() }()
		record, outcome := executor.prepareQuarantineMigration(policy, request)
		if outcome != OutcomeReady || record.State != QuarantineMigrationPrepared {
			t.Fatalf("prepare = %#v %s", record, outcome)
		}
		sourcePath := filepath.Join(fixture.vault, record.SourceObjectName)
		if err := os.Rename(sourcePath, sourcePath+".preserved"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sourcePath, []byte("replacement"), 0o600); err != nil {
			t.Fatal(err)
		}
		if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeStaleOrUnsafe || !result.Replayed {
			t.Fatalf("replacement migration = %#v", result)
		}
		got, err := os.ReadFile(sourcePath)
		if err != nil || string(got) != "replacement" {
			t.Fatal("replacement source was changed")
		}
		if _, err := os.Lstat(filepath.Join(fixture.vault, record.DestinationObjectName)); !os.IsNotExist(err) {
			t.Fatal("replacement source produced destination")
		}
		tombstone, found, err := executor.ledger.getMigration(request.QuarantineRequestID)
		if err != nil || !found || tombstone.State != QuarantineMigrationStale {
			t.Fatalf("stale tombstone = %#v found=%v err=%v", tombstone, found, err)
		}
	})

	t.Run("destination replaced after object commit", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("destination replacement"))
		defer func() { _ = executor.Close() }()
		record := prepareMigrationRecordForTest(t, executor, policy, request)
		record, outcome := executor.commitMigrationV3Object(request.QuarantineRequestID, record)
		if outcome != OutcomeReady || record.State != QuarantineMigrationObjectCommitted {
			t.Fatalf("commit object = %#v %s", record, outcome)
		}
		destinationPath := filepath.Join(fixture.vault, record.DestinationObjectName)
		if err := os.Rename(destinationPath, destinationPath+".preserved"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(destinationPath, []byte("replacement"), 0o600); err != nil {
			t.Fatal(err)
		}
		if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("replacement migration = %#v", result)
		}
		assertLegacyObjectActive(t, fixture, executor)
		tombstone, found, err := executor.ledger.getMigration(request.QuarantineRequestID)
		if err != nil || !found || tombstone.State != QuarantineMigrationStale {
			t.Fatalf("stale tombstone = %#v found=%v err=%v", tombstone, found, err)
		}
	})

	t.Run("main ledger changed after prepare", func(t *testing.T) {
		fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("ledger replacement"))
		defer func() { _ = executor.Close() }()
		_ = prepareMigrationRecordForTest(t, executor, policy, request)
		ledger := mustQuarantineRecord(t, executor, request.QuarantineRequestID)
		ledger.UpdatedUnix++
		if err := executor.ledger.put(request.QuarantineRequestID, ledger); err != nil {
			t.Fatal(err)
		}
		if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("changed-ledger migration = %#v", result)
		}
		legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
		if _, err := os.Stat(filepath.Join(fixture.vault, legacyName)); err != nil {
			t.Fatalf("legacy object must remain: %v", err)
		}
		tombstone, found, err := executor.ledger.getMigration(request.QuarantineRequestID)
		if err != nil || !found || tombstone.State != QuarantineMigrationStale {
			t.Fatalf("stale tombstone = %#v found=%v err=%v", tombstone, found, err)
		}
	})
}

func TestQuarantineMigrationExecutorRetentionInFlightBlocks(t *testing.T) {
	fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("retention collision"))
	defer func() { _ = executor.Close() }()
	if err := executor.ledger.putRetention(request.QuarantineRequestID, retentionLedgerRecord{
		Version: 1, Fingerprint: strings.Repeat("a", 64), State: retentionPrepared, UpdatedUnix: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if result := executor.MigrateQuarantineV2(policy, request); result.Outcome != OutcomeRejected {
		t.Fatalf("retention collision migration = %#v", result)
	}
	assertLegacyMigrationUntouched(t, fixture, executor)
}

func stageMigrationDestinationOnly(t *testing.T, _ fileFixture, executor *FileExecutor,
	policy QuarantineMigrationPolicy, request QuarantineMigrationRequest,
) {
	t.Helper()
	record := prepareMigrationRecordForTest(t, executor, policy, request)
	metadata, source, sourceStat, _, outcome := executor.loadFreshV2MigrationSource(
		request.QuarantineRequestID, mustQuarantineRecord(t, executor, request.QuarantineRequestID),
	)
	if outcome != OutcomeReady {
		t.Fatalf("load source = %s", outcome)
	}
	defer func() { _ = source.Close() }()
	if outcome := executor.writeMigrationV3Object(source, sourceStat, metadata, record); outcome != OutcomeSucceeded {
		t.Fatalf("write destination = %s", outcome)
	}
}

func stageMigrationObjectCommitted(t *testing.T, _ fileFixture, executor *FileExecutor,
	policy QuarantineMigrationPolicy, request QuarantineMigrationRequest,
) {
	t.Helper()
	record := prepareMigrationRecordForTest(t, executor, policy, request)
	next, outcome := executor.commitMigrationV3Object(request.QuarantineRequestID, record)
	if outcome != OutcomeReady || next.State != QuarantineMigrationObjectCommitted {
		t.Fatalf("commit object = %#v %s", next, outcome)
	}
}

func stageMigrationLedgerCommitted(t *testing.T, _ fileFixture, executor *FileExecutor,
	policy QuarantineMigrationPolicy, request QuarantineMigrationRequest,
) {
	t.Helper()
	record := prepareMigrationRecordForTest(t, executor, policy, request)
	record, outcome := executor.commitMigrationV3Object(request.QuarantineRequestID, record)
	if outcome != OutcomeReady {
		t.Fatalf("commit object = %s", outcome)
	}
	record, outcome = executor.commitMigrationLedgerSwitch(request.QuarantineRequestID, record)
	if outcome != OutcomeReady || record.State != QuarantineMigrationLedgerCommitted {
		t.Fatalf("switch ledger = %#v %s", record, outcome)
	}
}

func stageMigrationSourceAlreadyMissing(t *testing.T, fixture fileFixture, executor *FileExecutor,
	policy QuarantineMigrationPolicy, request QuarantineMigrationRequest,
) {
	t.Helper()
	stageMigrationLedgerCommitted(t, fixture, executor, policy, request)
	record, found, err := executor.ledger.getMigration(request.QuarantineRequestID)
	if err != nil || !found {
		t.Fatalf("get ledger-committed tombstone: %v", err)
	}
	if err := os.Remove(filepath.Join(fixture.vault, record.SourceObjectName)); err != nil {
		t.Fatal(err)
	}
}

func prepareMigrationRecordForTest(t *testing.T, executor *FileExecutor,
	policy QuarantineMigrationPolicy, request QuarantineMigrationRequest,
) quarantineMigrationLedgerRecord {
	t.Helper()
	record, outcome := executor.prepareQuarantineMigration(policy, request)
	if outcome != OutcomeReady || record.State != QuarantineMigrationPrepared {
		t.Fatalf("prepare migration = %#v %s", record, outcome)
	}
	return record
}

func mustQuarantineRecord(t *testing.T, executor *FileExecutor, requestID string) ledgerRecord {
	t.Helper()
	record, found, err := executor.ledger.get(requestID)
	if err != nil || !found {
		t.Fatalf("get quarantine record: found=%v err=%v", found, err)
	}
	return record
}

func assertMigrationCompleted(t *testing.T, fixture fileFixture, executor *FileExecutor) {
	t.Helper()
	record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if record.Version != QuarantineKeyIdentityRecordVersion || record.ObjectName != objectName(fixture.req) {
		t.Fatalf("quarantine record = %#v", record)
	}
	if _, err := os.Lstat(filepath.Join(fixture.vault,
		objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2))); !os.IsNotExist(err) {
		t.Fatalf("legacy object remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
		t.Fatalf("v3 object missing: %v", err)
	}
	migration, found, err := executor.ledger.getMigration(fixture.req.RequestID)
	if err != nil || !found || migration.State != QuarantineMigrationSucceeded {
		t.Fatalf("migration = %#v found=%v err=%v", migration, found, err)
	}
}

func assertLegacyMigrationUntouched(t *testing.T, fixture fileFixture, executor *FileExecutor) {
	t.Helper()
	record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	if record.Version != 2 {
		t.Fatalf("legacy ledger changed = %#v", record)
	}
	legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
	if _, err := os.Stat(filepath.Join(fixture.vault, legacyName)); err != nil {
		t.Fatalf("legacy object changed: %v", err)
	}
	if _, found, err := executor.ledger.getMigration(fixture.req.RequestID); err != nil || found {
		t.Fatalf("unexpected migration tombstone: found=%v err=%v", found, err)
	}
}

func assertLegacyObjectActive(t *testing.T, fixture fileFixture, executor *FileExecutor) {
	t.Helper()
	record := mustQuarantineRecord(t, executor, fixture.req.RequestID)
	legacyName := objectNameForVersion(fixture.req.RequestID, fixture.req.ExpectedSHA256, 2)
	if record.Version != 2 || record.ObjectName != legacyName ||
		record.State != ledgerSucceeded {
		t.Fatalf("legacy ledger changed = %#v", record)
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, legacyName)); err != nil {
		t.Fatalf("legacy object must remain: %v", err)
	}
}
