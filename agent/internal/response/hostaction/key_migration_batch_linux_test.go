//go:build linux

package hostaction

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const secondMigrationRequestID = "88888888-8888-4888-8888-888888888888"

func TestQuarantineMigrationBatchRequiresStoppedAgentAndSerializesHoldChanges(t *testing.T) {
	fixture, executor, _, request := prepareLegacyMigrationFixture(t, []byte("exclusive migration"))
	if migrator, err := OpenQuarantineMigrationExecutor(fixture.vault, fixture.cfg.MasterKey); err == nil || migrator != nil {
		t.Fatalf("running Agent allowed migration executor: %#v %v", migrator, err)
	}
	if _, err := SetRetentionEvidenceHold(fixture.vault, request.QuarantineRequestID, true); err == nil {
		t.Fatal("running Agent allowed evidence-hold mutation")
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	migrator, err := OpenQuarantineMigrationExecutor(fixture.vault, fixture.cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migrator.Close() }()
	if _, err := SetRetentionEvidenceHold(fixture.vault, request.QuarantineRequestID, true); err == nil {
		t.Fatal("migration writer lock allowed evidence-hold mutation")
	}
}

func TestQuarantineMigrationBatchCompletesBoundedDeterministicPrefixes(t *testing.T) {
	first, executor, policy, _ := prepareLegacyMigrationFixture(t, []byte("first legacy object"))
	second := addLegacyMigrationCandidate(t, first, executor, secondMigrationRequestID,
		"public/second.php", []byte("second legacy object"))
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	migrator, err := OpenQuarantineMigrationExecutor(first.vault, first.cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migrator.Close() }()

	result := migrator.MigrateQuarantineV2Batch(policy, nil, 1)
	if result.Outcome != OutcomeReady || result.Reason != QuarantineMigrationBatchLimit ||
		result.Scanned != 2 || result.Eligible != 2 || result.Attempted != 1 ||
		result.Succeeded != 1 || result.Remaining != 1 || result.Complete {
		t.Fatalf("first batch = %#v", result)
	}
	result = migrator.MigrateQuarantineV2Batch(policy, nil, 1)
	if result.Outcome != OutcomeSucceeded || result.Reason != QuarantineMigrationBatchCompleted ||
		result.Scanned != 2 || result.Eligible != 1 || result.Attempted != 1 ||
		result.Succeeded != 1 || result.Remaining != 0 || !result.Complete {
		t.Fatalf("second batch = %#v", result)
	}
	assertMigrationCompleted(t, first, migrator)
	assertMigrationCompleted(t, second, migrator)
	preflight, err := migrator.MigrationPreflight(policy, nil)
	if err != nil || !preflight.Decision.Ready || preflight.Summary.ActiveV3 != 2 {
		t.Fatalf("final preflight = %#v %v", preflight, err)
	}
}

func TestQuarantineMigrationBatchBlocksHeldInventoryWithoutMigration(t *testing.T) {
	fixture, executor, policy, request := prepareLegacyMigrationFixture(t, []byte("held legacy object"))
	if err := executor.ledger.db.Update(func(tx *bolt.Tx) error {
		return tx.DeleteBucket([]byte(migrationBucketName))
	}); err != nil {
		t.Fatal(err)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	migrator, err := OpenQuarantineMigrationExecutor(fixture.vault, fixture.cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migrator.Close() }()
	result := migrator.MigrateQuarantineV2Batch(policy, []string{request.QuarantineRequestID}, 1)
	if result.Outcome != OutcomeRejected || result.Reason != QuarantineMigrationBatchBlocked ||
		result.Scanned != 1 || result.Eligible != 0 || result.Attempted != 0 {
		t.Fatalf("held batch = %#v", result)
	}
	if err := migrator.ledger.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(migrationBucketName)) != nil {
			return ErrExecutorUnavailable
		}
		return nil
	}); err != nil {
		t.Fatal("blocked batch created migration bucket")
	}
	record := mustQuarantineRecord(t, migrator, request.QuarantineRequestID)
	legacyName := objectNameForVersion(request.QuarantineRequestID, fixture.req.ExpectedSHA256, 2)
	if record.Version != 2 || record.ObjectName != legacyName {
		t.Fatalf("blocked batch changed ledger = %#v", record)
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, legacyName)); err != nil {
		t.Fatalf("blocked batch changed legacy object: %v", err)
	}
}

func addLegacyMigrationCandidate(t *testing.T, base fileFixture, executor *FileExecutor,
	requestID, relativePath string, content []byte,
) fileFixture {
	t.Helper()
	fixture := base
	fixture.filePath = filepath.Join(base.root, filepath.FromSlash(relativePath))
	if err := os.MkdirAll(filepath.Dir(fixture.filePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.filePath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(fixture.filePath, &stat); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	fixture.req = FileRequest{
		RequestID: requestID, SourceEventID: "99999999-9999-4999-8999-999999999999",
		Action: ActionQuarantineFile, RootID: base.req.RootID, RelativePath: relativePath,
		ExpectedDevice: stat.Dev, ExpectedInode: stat.Ino, ExpectedNlink: 1,
		ExpectedSize: int64(len(content)), ExpectedSHA256: hex.EncodeToString(digest[:]),
	}
	installLegacyV2Quarantine(t, fixture, executor, content)
	return fixture
}

func TestQuarantineMigrationBatchRejectsInvalidLimits(t *testing.T) {
	_, executor, policy, _ := prepareLegacyMigrationFixture(t, []byte("invalid batch limit"))
	defer func() { _ = executor.Close() }()
	for _, limit := range []int{0, MaxQuarantineMigrationBatch + 1} {
		result := executor.MigrateQuarantineV2Batch(policy, nil, limit)
		if result.Outcome != OutcomeRejected || result.Attempted != 0 {
			t.Fatalf("limit %d = %#v", limit, result)
		}
	}
}
