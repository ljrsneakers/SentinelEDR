//go:build linux

package hostaction

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func prepareRetentionExecutorFixture(t *testing.T, content []byte) (
	fileFixture, *FileExecutor, RestoreFileRequest, QuarantineRetentionPolicy, QuarantineRetentionRequest,
) {
	t.Helper()
	fixture, executor, restore := prepareRestorableFixture(t, content)
	if result := executor.Restore(restore); result.Outcome != OutcomeSucceeded || result.Replayed {
		_ = executor.Close()
		t.Fatalf("Restore() = %#v", result)
	}
	now := time.Now().Unix()
	quarantineRecord, found, err := executor.ledger.get(fixture.req.RequestID)
	if err != nil || !found {
		_ = executor.Close()
		t.Fatalf("get quarantine record: found=%v err=%v", found, err)
	}
	quarantineRecord.UpdatedUnix = now - MinQuarantineRetentionSeconds - 120
	if err := executor.ledger.put(fixture.req.RequestID, quarantineRecord); err != nil {
		_ = executor.Close()
		t.Fatalf("put quarantine record: %v", err)
	}
	restoreRecord, found, err := executor.ledger.getRestore(restore.RequestID)
	if err != nil || !found {
		_ = executor.Close()
		t.Fatalf("get restore record: found=%v err=%v", found, err)
	}
	restoreRecord.UpdatedUnix = now - MinQuarantineRetentionSeconds - 60
	if err := executor.ledger.putRestore(restore.RequestID, restoreRecord); err != nil {
		_ = executor.Close()
		t.Fatalf("put restore record: %v", err)
	}
	policy := QuarantineRetentionPolicy{Enabled: true, RetentionSeconds: MinQuarantineRetentionSeconds}
	request := QuarantineRetentionRequest{
		QuarantineRequestID: fixture.req.RequestID, RestoreRequestID: restore.RequestID,
	}
	return fixture, executor, restore, policy, request
}

func TestRetentionExecutorDryRunPurgeAndPersistentReplay(t *testing.T) {
	content := []byte("retention purge fixture")
	fixture, executor, restore, policy, request := prepareRetentionExecutorFixture(t, content)
	objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
	if result := executor.RetentionDryRun(policy, request); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("RetentionDryRun() = %#v", result)
	}
	if _, err := os.Stat(objectPath); err != nil {
		t.Fatalf("dry-run changed object: %v", err)
	}
	if _, found, err := executor.ledger.getRetention(request.QuarantineRequestID); err != nil || found {
		t.Fatalf("dry-run wrote tombstone: found=%v err=%v", found, err)
	}
	if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("PurgeQuarantine() = %#v", result)
	}
	if _, err := os.Lstat(objectPath); !os.IsNotExist(err) {
		t.Fatalf("purged object still exists: %v", err)
	}
	if got, err := os.ReadFile(fixture.filePath); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("purge changed restored target")
	}
	if _, found, err := executor.ledger.get(fixture.req.RequestID); err != nil || !found {
		t.Fatalf("purge removed quarantine ledger: found=%v err=%v", found, err)
	}
	if _, found, err := executor.ledger.getRestore(restore.RequestID); err != nil || !found {
		t.Fatalf("purge removed restore ledger: found=%v err=%v", found, err)
	}
	ledgerBytes, err := os.ReadFile(filepath.Join(fixture.vault, ledgerFileName))
	if err != nil || bytes.Contains(ledgerBytes, []byte(fixture.req.RelativePath)) ||
		bytes.Contains(ledgerBytes, content) {
		t.Fatalf("retention tombstone exposed path or content: %v", err)
	}
	record, found, err := executor.ledger.getRetention(request.QuarantineRequestID)
	if err != nil || !found || record.State != retentionSucceeded {
		t.Fatalf("retention tombstone = %#v found=%v err=%v", record, found, err)
	}
	alternateRestore := RestoreFileRequest{
		RequestID: testRestoreRequestID, QuarantineRequestID: request.QuarantineRequestID,
		Action: ActionRestoreFile, RootID: restore.RootID,
	}
	if err := executor.ledger.putRestore(alternateRestore.RequestID, restoreLedgerRecord{
		Version: 1, Fingerprint: restoreRequestFingerprint(alternateRestore), State: restoreSucceeded,
		UpdatedUnix: time.Now().Unix() - MinQuarantineRetentionSeconds - 60,
	}); err != nil {
		t.Fatal(err)
	}
	collision := request
	collision.RestoreRequestID = alternateRestore.RequestID
	if result := executor.PurgeQuarantine(policy, collision); result.Outcome != OutcomeRejected || !result.Replayed {
		t.Fatalf("terminal collision PurgeQuarantine() = %#v", result)
	}
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}

	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed PurgeQuarantine() = %#v", result)
	}
}

func TestRetentionExecutorFailsClosedWithoutDeletingObject(t *testing.T) {
	tests := []struct {
		name string
		edit func(t *testing.T, fixture fileFixture, executor *FileExecutor,
			policy *QuarantineRetentionPolicy, request *QuarantineRetentionRequest)
		want string
	}{
		{
			name: "disabled",
			edit: func(_ *testing.T, _ fileFixture, _ *FileExecutor,
				policy *QuarantineRetentionPolicy, _ *QuarantineRetentionRequest) {
				policy.Enabled = false
			},
			want: OutcomeRejected,
		},
		{
			name: "evidence hold",
			edit: func(_ *testing.T, _ fileFixture, _ *FileExecutor,
				_ *QuarantineRetentionPolicy, request *QuarantineRetentionRequest) {
				request.EvidenceHold = true
			},
			want: OutcomeRejected,
		},
		{
			name: "not due",
			edit: func(t *testing.T, _ fileFixture, executor *FileExecutor,
				_ *QuarantineRetentionPolicy, request *QuarantineRetentionRequest) {
				t.Helper()
				record, found, err := executor.ledger.getRestore(request.RestoreRequestID)
				if err != nil || !found {
					t.Fatalf("get restore: found=%v err=%v", found, err)
				}
				record.UpdatedUnix = time.Now().Unix()
				if err := executor.ledger.putRestore(request.RestoreRequestID, record); err != nil {
					t.Fatal(err)
				}
			},
			want: OutcomeRejected,
		},
		{
			name: "restore not successful",
			edit: func(t *testing.T, _ fileFixture, executor *FileExecutor,
				_ *QuarantineRetentionPolicy, request *QuarantineRetentionRequest) {
				t.Helper()
				record, found, err := executor.ledger.getRestore(request.RestoreRequestID)
				if err != nil || !found {
					t.Fatalf("get restore: found=%v err=%v", found, err)
				}
				record.State = restoreStale
				if err := executor.ledger.putRestore(request.RestoreRequestID, record); err != nil {
					t.Fatal(err)
				}
			},
			want: OutcomeStaleOrUnsafe,
		},
		{
			name: "legacy quarantine",
			edit: func(t *testing.T, _ fileFixture, executor *FileExecutor,
				_ *QuarantineRetentionPolicy, request *QuarantineRetentionRequest) {
				t.Helper()
				record, found, err := executor.ledger.get(request.QuarantineRequestID)
				if err != nil || !found {
					t.Fatalf("get quarantine: found=%v err=%v", found, err)
				}
				record.Version, record.KeyIdentity = 1, ""
				record.MetadataNonce, record.MetadataCiphertext = nil, nil
				if err := executor.ledger.put(request.QuarantineRequestID, record); err != nil {
					t.Fatal(err)
				}
			},
			want: OutcomeStaleOrUnsafe,
		},
		{
			name: "damaged object",
			edit: func(t *testing.T, fixture fileFixture, _ *FileExecutor,
				_ *QuarantineRetentionPolicy, _ *QuarantineRetentionRequest) {
				t.Helper()
				path := filepath.Join(fixture.vault, objectName(fixture.req))
				file, err := os.OpenFile(path, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				info, err := file.Stat()
				if err != nil || info.Size() <= 0 {
					_ = file.Close()
					t.Fatalf("stat object: %v", err)
				}
				value := []byte{0}
				if _, err := file.ReadAt(value, info.Size()-1); err != nil {
					_ = file.Close()
					t.Fatal(err)
				}
				value[0] ^= 0xff
				if _, err := file.WriteAt(value, info.Size()-1); err != nil {
					_ = file.Close()
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			},
			want: OutcomeStaleOrUnsafe,
		},
		{
			name: "hard linked object",
			edit: func(t *testing.T, fixture fileFixture, _ *FileExecutor,
				_ *QuarantineRetentionPolicy, _ *QuarantineRetentionRequest) {
				t.Helper()
				path := filepath.Join(fixture.vault, objectName(fixture.req))
				if err := os.Link(path, path+".alias"); err != nil {
					t.Fatal(err)
				}
			},
			want: OutcomeStaleOrUnsafe,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte(tc.name))
			defer func() { _ = executor.Close() }()
			objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
			tc.edit(t, fixture, executor, &policy, &request)
			if result := executor.PurgeQuarantine(policy, request); result.Outcome != tc.want {
				t.Fatalf("PurgeQuarantine() = %#v, want %s", result, tc.want)
			}
			if _, err := os.Lstat(objectPath); err != nil {
				t.Fatalf("failed purge removed object: %v", err)
			}
			if _, found, err := executor.ledger.getRetention(fixture.req.RequestID); err != nil || found {
				t.Fatalf("pre-prepare failure wrote tombstone: found=%v err=%v", found, err)
			}
		})
	}
}

func TestRetentionExecutorRejectsSymlinkAndVaultReplacement(t *testing.T) {
	t.Run("symlink object", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("symlink object"))
		defer func() { _ = executor.Close() }()
		objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
		preserved := objectPath + ".preserved"
		outside := filepath.Join(filepath.Dir(fixture.vault), "outside-object")
		if err := os.Rename(objectPath, preserved); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, objectPath); err != nil {
			t.Fatal(err)
		}
		if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("PurgeQuarantine() = %#v", result)
		}
		if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
			t.Fatalf("outside target changed")
		}
		if _, err := os.Lstat(objectPath); err != nil {
			t.Fatalf("symlink entry changed: %v", err)
		}
	})

	t.Run("vault replacement", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("vault replacement"))
		defer func() { _ = executor.Close() }()
		moved := fixture.vault + "-moved"
		if err := os.Rename(fixture.vault, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(fixture.vault, 0o700); err != nil {
			t.Fatal(err)
		}
		if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeFailed {
			t.Fatalf("PurgeQuarantine() = %#v", result)
		}
		if _, err := os.Stat(filepath.Join(moved, objectName(fixture.req))); err != nil {
			t.Fatalf("pinned vault object changed: %v", err)
		}
	})
}

func TestRetentionExecutorMissingObjectNeedsPreparedTombstone(t *testing.T) {
	fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("missing without tombstone"))
	defer func() { _ = executor.Close() }()
	if err := os.Remove(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
		t.Fatal(err)
	}
	if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeStaleOrUnsafe || result.Replayed {
		t.Fatalf("PurgeQuarantine() = %#v", result)
	}
	if _, found, err := executor.ledger.getRetention(request.QuarantineRequestID); err != nil || found {
		t.Fatalf("missing object wrote tombstone: found=%v err=%v", found, err)
	}
}

func TestRetentionExecutorResumesPreparedAndMissingStates(t *testing.T) {
	t.Run("prepared object present", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("prepared present"))
		defer func() { _ = executor.Close() }()
		metadata, quarantineRecord, _, outcome := executor.loadRetentionSource(request)
		if outcome != OutcomeReady {
			t.Fatalf("loadRetentionSource() = %s", outcome)
		}
		record := retentionLedgerRecord{
			Version: 1, Fingerprint: retentionRequestFingerprint(request, metadata),
			State: retentionPrepared, UpdatedUnix: time.Now().Unix(),
		}
		if err := executor.ledger.putRetention(request.QuarantineRequestID, record); err != nil {
			t.Fatal(err)
		}
		if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeSucceeded || !result.Replayed {
			t.Fatalf("PurgeQuarantine() = %#v", result)
		}
		if _, err := os.Lstat(filepath.Join(fixture.vault, quarantineRecord.ObjectName)); !os.IsNotExist(err) {
			t.Fatalf("prepared object remains: %v", err)
		}
	})

	t.Run("prepared object already missing", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("prepared missing"))
		defer func() { _ = executor.Close() }()
		metadata, _, _, outcome := executor.loadRetentionSource(request)
		if outcome != OutcomeReady {
			t.Fatalf("loadRetentionSource() = %s", outcome)
		}
		record := retentionLedgerRecord{
			Version: 1, Fingerprint: retentionRequestFingerprint(request, metadata),
			State: retentionPrepared, UpdatedUnix: time.Now().Unix(),
		}
		if err := executor.ledger.putRetention(request.QuarantineRequestID, record); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(fixture.vault, metadata.ObjectName)); err != nil {
			t.Fatal(err)
		}
		if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeSucceeded || !result.Replayed {
			t.Fatalf("PurgeQuarantine() = %#v", result)
		}
		tombstone, found, err := executor.ledger.getRetention(request.QuarantineRequestID)
		if err != nil || !found || tombstone.State != retentionSucceeded {
			t.Fatalf("tombstone = %#v found=%v err=%v", tombstone, found, err)
		}
	})
}

func TestRetentionExecutorPreparedReplacementFailsClosed(t *testing.T) {
	fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("prepared replacement"))
	defer func() { _ = executor.Close() }()
	metadata, _, _, outcome := executor.loadRetentionSource(request)
	if outcome != OutcomeReady {
		t.Fatalf("loadRetentionSource() = %s", outcome)
	}
	record := retentionLedgerRecord{
		Version: 1, Fingerprint: retentionRequestFingerprint(request, metadata),
		State: retentionPrepared, UpdatedUnix: time.Now().Unix(),
	}
	if err := executor.ledger.putRetention(request.QuarantineRequestID, record); err != nil {
		t.Fatal(err)
	}
	objectPath := filepath.Join(fixture.vault, metadata.ObjectName)
	if err := os.Rename(objectPath, objectPath+".preserved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(objectPath, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeStaleOrUnsafe || !result.Replayed {
		t.Fatalf("PurgeQuarantine() = %#v", result)
	}
	if got, err := os.ReadFile(objectPath); err != nil || string(got) != "replacement" {
		t.Fatalf("replacement object changed")
	}
	tombstone, found, err := executor.ledger.getRetention(request.QuarantineRequestID)
	if err != nil || !found || tombstone.State != retentionStale {
		t.Fatalf("tombstone = %#v found=%v err=%v", tombstone, found, err)
	}
}

func TestRetentionExecutorRejectsPreparedIdentityCollision(t *testing.T) {
	_, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("retention collision"))
	defer func() { _ = executor.Close() }()
	metadata, _, _, outcome := executor.loadRetentionSource(request)
	if outcome != OutcomeReady {
		t.Fatalf("loadRetentionSource() = %s", outcome)
	}
	if err := executor.ledger.putRetention(request.QuarantineRequestID, retentionLedgerRecord{
		Version: 1, Fingerprint: retentionRequestFingerprint(request, metadata),
		State: retentionPrepared, UpdatedUnix: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	alternateRestore := RestoreFileRequest{
		RequestID: testRestoreRequestID, QuarantineRequestID: request.QuarantineRequestID,
		Action: ActionRestoreFile, RootID: metadata.RootID,
	}
	if err := executor.ledger.putRestore(alternateRestore.RequestID, restoreLedgerRecord{
		Version: 1, Fingerprint: restoreRequestFingerprint(alternateRestore),
		State: restoreSucceeded, UpdatedUnix: time.Now().Unix() - MinQuarantineRetentionSeconds - 60,
	}); err != nil {
		t.Fatal(err)
	}
	request.RestoreRequestID = alternateRestore.RequestID
	if result := executor.PurgeQuarantine(policy, request); result.Outcome != OutcomeRejected || !result.Replayed {
		t.Fatalf("PurgeQuarantine() = %#v", result)
	}
	object, _, missing, err := executor.openAuthenticatedRetentionObject(metadata)
	if object != nil {
		_ = object.Close()
	}
	if err != nil || missing {
		t.Fatalf("collision changed object: missing=%v err=%v", missing, err)
	}
}

func TestRetentionMaintainerFreezesEvidenceHoldsAndPurgesBoundedBatch(t *testing.T) {
	t.Run("local registry hold is startup-only", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("local held candidate"))
		if err := executor.Close(); err != nil {
			t.Fatal(err)
		}
		if count, err := SetRetentionEvidenceHold(fixture.vault, request.QuarantineRequestID, true); err != nil || count != 1 {
			t.Fatalf("SetRetentionEvidenceHold() count=%d err=%v", count, err)
		}
		executor = openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		maintainer, err := OpenRetentionMaintainer(executor, RetentionMaintenanceConfig{
			Policy: policy, BatchSize: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SetRetentionEvidenceHold(fixture.vault, request.QuarantineRequestID, false); err == nil {
			t.Fatal("running Agent ledger lock allowed evidence-hold release")
		}
		if result := maintainer.Sweep(); result != (RetentionSweepResult{Scanned: 1, Retained: 1}) {
			t.Fatalf("startup-frozen Sweep() = %#v", result)
		}
		if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
			t.Fatalf("startup-only local hold did not preserve object: %v", err)
		}
		snapshot, err := ReadRetentionControlSnapshot(fixture.vault)
		if err != nil || snapshot.EvidenceHoldCount != 1 || !snapshot.StatusAvailable ||
			snapshot.Status.Scanned != 1 || snapshot.Status.Retained != 1 || snapshot.Status.Purged != 0 {
			t.Fatalf("aggregate snapshot = %#v err=%v", snapshot, err)
		}
	})

	t.Run("startup hold is immutable", func(t *testing.T) {
		fixture, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("held candidate"))
		defer func() { _ = executor.Close() }()
		holds := []string{request.QuarantineRequestID}
		maintainer, err := OpenRetentionMaintainer(executor, RetentionMaintenanceConfig{
			Policy: policy, EvidenceHoldIDs: holds, BatchSize: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		holds[0] = testRestoreRequestID
		if result := maintainer.Sweep(); result != (RetentionSweepResult{Scanned: 1, Retained: 1}) {
			t.Fatalf("Sweep() = %#v", result)
		}
		if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
			t.Fatalf("startup evidence hold did not preserve object: %v", err)
		}
	})

	t.Run("eligible v2 restore is purged once", func(t *testing.T) {
		fixture, executor, _, policy, _ := prepareRetentionExecutorFixture(t, []byte("maintained candidate"))
		defer func() { _ = executor.Close() }()
		executor.policy.FileRestoreEnabled = false
		maintainer, err := OpenRetentionMaintainer(executor, RetentionMaintenanceConfig{
			Policy: policy, BatchSize: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if result := maintainer.Sweep(); result != (RetentionSweepResult{Scanned: 1, Purged: 1}) {
			t.Fatalf("Sweep() = %#v", result)
		}
		if _, err := os.Lstat(filepath.Join(fixture.vault, objectName(fixture.req))); !os.IsNotExist(err) {
			t.Fatalf("maintenance did not purge object: %v", err)
		}
		if result := maintainer.Sweep(); result != (RetentionSweepResult{}) {
			t.Fatalf("terminal tombstone was rescanned: %#v", result)
		}
	})
}

func TestRetentionControlRejectsUnsafeLocalState(t *testing.T) {
	fixture := newFileFixture(t, []byte("retention local state"))
	executor := openFixtureExecutor(t, fixture)
	if err := executor.Close(); err != nil {
		t.Fatal(err)
	}
	requestID := fixture.req.RequestID
	if count, err := SetRetentionEvidenceHold(fixture.vault, requestID, true); err != nil || count != 1 {
		t.Fatalf("initial hold count=%d err=%v", count, err)
	}
	holdPath := filepath.Join(fixture.vault, retentionHoldFileName)
	if err := os.Chmod(holdPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRetentionControlSnapshot(fixture.vault); err == nil {
		t.Fatal("world-readable hold registry was accepted")
	}
	if err := os.Chmod(holdPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(holdPath, []byte(`{"version":1,"evidence_hold_ids":["invalid"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SetRetentionEvidenceHold(fixture.vault, requestID, false); err == nil {
		t.Fatal("malformed hold registry was accepted")
	}
}

func TestRetentionMaintainerDoesNotEnumerateLegacyRestoreRecords(t *testing.T) {
	fixture, executor, restore, policy, _ := prepareRetentionExecutorFixture(t, []byte("legacy restore record"))
	defer func() { _ = executor.Close() }()
	record, found, err := executor.ledger.getRestore(restore.RequestID)
	if err != nil || !found {
		t.Fatalf("get restore: found=%v err=%v", found, err)
	}
	record.Version, record.QuarantineRequestID, record.RootID = 1, "", ""
	if err := executor.ledger.putRestore(restore.RequestID, record); err != nil {
		t.Fatal(err)
	}
	maintainer, err := OpenRetentionMaintainer(executor, RetentionMaintenanceConfig{
		Policy: policy, BatchSize: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := maintainer.Sweep(); result != (RetentionSweepResult{}) {
		t.Fatalf("legacy Sweep() = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); err != nil {
		t.Fatalf("legacy restore object changed: %v", err)
	}
}

func TestRetentionMaintainerSkipsDuplicateRestoreWithinPage(t *testing.T) {
	// A single quarantine object can accumulate more than one succeeded v2 restore
	// record through a legitimate double-restore: restore the object, delete the
	// restored file on disk, then restore again while the vault object is still
	// inside its retention window. Both records then share one QuarantineRequestID.
	// Before the fix the intra-page duplicate returned ErrExecutorUnavailable, so
	// Sweep reported {Failed:1} without advancing its cursor and rescanned the same
	// page forever, permanently wedging all retention cleanup. A bounded page that
	// holds the duplicate must instead skip it, purge the object exactly once, and
	// make forward progress.
	fixture, executor, restore, policy, _ := prepareRetentionExecutorFixture(t, []byte("duplicate restore progress"))
	defer func() { _ = executor.Close() }()

	// A second, independently-consistent v2/succeeded restore record for the same
	// object under a distinct request ID. Its fingerprint is built the same way
	// loadRetentionSource recomputes it, so purge stays valid no matter which of the
	// two keys the cursor visits first. Both live in one BatchSize=2 page.
	alternateRestore := RestoreFileRequest{
		RequestID: testRestoreRequestID, QuarantineRequestID: fixture.req.RequestID,
		Action: ActionRestoreFile, RootID: restore.RootID,
	}
	if err := executor.ledger.putRestore(alternateRestore.RequestID, restoreLedgerRecord{
		Version: 2, Fingerprint: restoreRequestFingerprint(alternateRestore), State: restoreSucceeded,
		QuarantineRequestID: fixture.req.RequestID, RootID: restore.RootID,
		UpdatedUnix: time.Now().Unix() - MinQuarantineRetentionSeconds - 60,
	}); err != nil {
		t.Fatal(err)
	}

	maintainer, err := OpenRetentionMaintainer(executor, RetentionMaintenanceConfig{
		Policy: policy, BatchSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The duplicate is skipped in-page instead of surfacing as a failure; the object
	// is purged exactly once and the sweep advances.
	if result := maintainer.Sweep(); result != (RetentionSweepResult{Scanned: 1, Purged: 1}) {
		t.Fatalf("duplicate-restore Sweep() = %#v", result)
	}
	if _, err := os.Lstat(filepath.Join(fixture.vault, objectName(fixture.req))); !os.IsNotExist(err) {
		t.Fatalf("duplicate-restore sweep did not purge object: %v", err)
	}
	// A follow-up sweep sees the terminal retention tombstone plus both restore
	// records: no rescan wedge and no double action on the already-purged object.
	if result := maintainer.Sweep(); result != (RetentionSweepResult{}) {
		t.Fatalf("follow-up Sweep() rescanned terminal state: %#v", result)
	}
}

func TestOpenRetentionMaintainerRejectsUnsafeAuthority(t *testing.T) {
	_, executor, _, policy, request := prepareRetentionExecutorFixture(t, []byte("maintainer authority"))
	defer func() { _ = executor.Close() }()
	for _, tc := range []struct {
		name string
		cfg  RetentionMaintenanceConfig
	}{
		{name: "disabled", cfg: RetentionMaintenanceConfig{
			Policy: QuarantineRetentionPolicy{RetentionSeconds: MinQuarantineRetentionSeconds}, BatchSize: 1,
		}},
		{name: "zero batch", cfg: RetentionMaintenanceConfig{Policy: policy}},
		{name: "large batch", cfg: RetentionMaintenanceConfig{Policy: policy, BatchSize: MaxRetentionSweepBatch + 1}},
		{name: "invalid hold", cfg: RetentionMaintenanceConfig{
			Policy: policy, BatchSize: 1, EvidenceHoldIDs: []string{"invalid"},
		}},
		{name: "duplicate hold", cfg: RetentionMaintenanceConfig{
			Policy: policy, BatchSize: 1,
			EvidenceHoldIDs: []string{request.QuarantineRequestID, request.QuarantineRequestID},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if maintainer, err := OpenRetentionMaintainer(executor, tc.cfg); err == nil || maintainer != nil {
				t.Fatalf("OpenRetentionMaintainer() = %#v, %v", maintainer, err)
			}
		})
	}
}
