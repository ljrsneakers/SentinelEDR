package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	coreconfig "github.com/sentineledr/agent/internal/core/config"
	"github.com/sentineledr/agent/internal/response/hostaction"
)

type fakeMigrationPreflighter struct {
	result   hostaction.QuarantineMigrationPreflightResult
	scanErr  error
	closeErr error
	closed   bool
	holds    []string
	policy   hostaction.QuarantineMigrationPolicy
}

type fakeMigrationBatcher struct {
	result   hostaction.QuarantineMigrationBatchResult
	closeErr error
	closed   bool
	holds    []string
	policy   hostaction.QuarantineMigrationPolicy
	limit    int
	panicRun bool
}

type fakeActiveKeySwitcher struct {
	result       hostaction.QuarantineActiveSwitchResult
	closeErr     error
	closed       bool
	panicRun     bool
	activePath   string
	previousPath string
	holds        []string
}

type fakeActiveKeyRollbacker struct {
	result       hostaction.QuarantineActiveRollbackResult
	closeErr     error
	closed       bool
	panicRun     bool
	activePath   string
	previousPath string
	holds        []string
}

type fakePreviousKeyRetirer struct {
	result       hostaction.QuarantinePreviousKeyRetirementResult
	closeErr     error
	closed       bool
	panicRun     bool
	activePath   string
	previousPath string
	holds        []string
}

func (f *fakeActiveKeySwitcher) SwitchActiveMasterKeyFiles(activePath, previousPath string,
	holds []string,
) hostaction.QuarantineActiveSwitchResult {
	if f.panicRun {
		panic("secret switch panic")
	}
	f.activePath = activePath
	f.previousPath = previousPath
	f.holds = append([]string(nil), holds...)
	return f.result
}

func (f *fakeActiveKeySwitcher) Close() error {
	f.closed = true
	return f.closeErr
}

func (f *fakeActiveKeyRollbacker) RollbackActiveMasterKeyFiles(activePath, previousPath string,
	holds []string,
) hostaction.QuarantineActiveRollbackResult {
	if f.panicRun {
		panic("secret rollback panic")
	}
	f.activePath = activePath
	f.previousPath = previousPath
	f.holds = append([]string(nil), holds...)
	return f.result
}

func (f *fakeActiveKeyRollbacker) Close() error {
	f.closed = true
	return f.closeErr
}

func (f *fakePreviousKeyRetirer) RetirePreviousMasterKey(activePath, previousPath string,
	holds []string,
) hostaction.QuarantinePreviousKeyRetirementResult {
	if f.panicRun {
		panic("secret retirement panic")
	}
	f.activePath = activePath
	f.previousPath = previousPath
	f.holds = append([]string(nil), holds...)
	return f.result
}

func (f *fakePreviousKeyRetirer) Close() error {
	f.closed = true
	return f.closeErr
}

func (f *fakeMigrationBatcher) MigrateQuarantineV2Batch(policy hostaction.QuarantineMigrationPolicy,
	holds []string, limit int,
) hostaction.QuarantineMigrationBatchResult {
	if f.panicRun {
		panic("secret migration panic")
	}
	f.policy = policy
	f.holds = append([]string(nil), holds...)
	f.limit = limit
	return f.result
}

func (f *fakeMigrationBatcher) Close() error {
	f.closed = true
	return f.closeErr
}

func (f *fakeMigrationPreflighter) MigrationPreflight(policy hostaction.QuarantineMigrationPolicy,
	holds []string,
) (hostaction.QuarantineMigrationPreflightResult, error) {
	f.policy = policy
	f.holds = append([]string(nil), holds...)
	return f.result, f.scanErr
}

func (f *fakeMigrationPreflighter) Close() error {
	f.closed = true
	return f.closeErr
}

func TestQuarantineKeyctlRequiresBothReadOnlyConfirmations(t *testing.T) {
	var output bytes.Buffer
	if code := runWithDependencies(nil, &output, quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
	output.Reset()
	if code := runWithDependencies([]string{"-approve-read-only-preflight"}, &output,
		quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
}

func TestQuarantineKeyctlSelfTestIsFixedAndSideEffectFree(t *testing.T) {
	var output bytes.Buffer
	deps := quarantineKeyDependencies{
		loadConfig: func(string) (*coreconfig.Config, error) {
			t.Fatal("self-test loaded config")
			return nil, errors.New("unreachable")
		},
		loadMasterKey: func(string) ([]byte, error) {
			t.Fatal("self-test loaded master key")
			return nil, errors.New("unreachable")
		},
	}
	if code := runWithDependencies([]string{"-self-test"}, &output, deps); code != 0 || output.String() != "status=ok\n" {
		t.Fatalf("self-test code=%d output=%q", code, output.String())
	}
	output.Reset()
	if code := runWithDependencies([]string{"-self-test", "-config", "/tmp/other"}, &output, deps); code != 2 ||
		output.String() != "status=configuration_error\n" {
		t.Fatalf("expanded self-test code=%d output=%q", code, output.String())
	}
}

func TestQuarantineKeyctlReportsOnlyAggregateReadyAndBlockedFacts(t *testing.T) {
	const holdID = "123e4567-e89b-42d3-a456-426614174000"
	ready := &fakeMigrationPreflighter{result: hostaction.QuarantineMigrationPreflightResult{
		Summary: hostaction.QuarantineDualKeyPreflightSummary{
			ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 2, ActiveV3: 1,
			RetiredWithoutObject: 1,
		},
		Decision:     hostaction.QuarantineDualKeyPreflightDecision{Ready: true, Reason: hostaction.QuarantineDualKeyReady},
		VaultEntries: 2,
	}}
	key := bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes)
	deps := quarantineKeyTestDependencies(ready, key)
	deps.loadConfig = func(string) (*coreconfig.Config, error) {
		cfg := coreconfig.Default()
		cfg.HostResponse.VaultDir = "/private/vault"
		cfg.HostResponse.MasterKeyFile = "/private/master.key"
		cfg.HostResponse.RetentionEvidenceHoldIDs = []string{holdID}
		return cfg, nil
	}
	var output bytes.Buffer
	args := []string{"-approve-read-only-preflight", "-confirm-agent-stopped"}
	if code := runWithDependencies(args, &output, deps); code != 0 ||
		!strings.HasPrefix(output.String(), "status=ready reason=ready records=2 ") ||
		strings.Contains(output.String(), holdID) || strings.Contains(output.String(), "/private/") {
		t.Fatalf("ready run code=%d output=%q", code, output.String())
	}
	if !ready.closed || !ready.policy.Enabled || !ready.policy.ExclusiveAccess ||
		!ready.policy.SingleKeyMode || len(ready.holds) != 1 || ready.holds[0] != holdID {
		t.Fatalf("preflight call = %#v", ready)
	}
	if !allZeroQuarantineKeyBytes(key) {
		t.Fatal("master key was not cleared")
	}

	blocked := &fakeMigrationPreflighter{result: hostaction.QuarantineMigrationPreflightResult{
		Summary: hostaction.QuarantineDualKeyPreflightSummary{
			ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 1, BlockedV2: 1,
		},
		Decision: hostaction.QuarantineDualKeyPreflightDecision{Reason: hostaction.QuarantineDualKeyV2Blocked},
	}}
	output.Reset()
	if code := runWithDependencies(args, &output, quarantineKeyTestDependencies(blocked,
		bytes.Repeat([]byte{0x6b}, hostaction.QuarantineMasterKeyBytes))); code != 4 ||
		!strings.HasPrefix(output.String(), "status=blocked reason=v2_object_blocked records=1 ") {
		t.Fatalf("blocked run code=%d output=%q", code, output.String())
	}
}

func TestQuarantineKeyctlMigrationRequiresAllConfirmations(t *testing.T) {
	base := []string{"-mode", "migrate-v2", "-approve-v2-to-v3-migration",
		"-confirm-agent-stopped", "-confirm-single-active-key", "-batch-size", "1"}
	for _, args := range [][]string{
		base,
		append(append([]string(nil), base...), "-confirm-operation", "wrong"),
		{"-mode", "migrate-v2", "-confirm-operation", "MIGRATE-QUARANTINE-V2-TO-V3"},
	} {
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlRunsOnlyAggregateBoundedMigration(t *testing.T) {
	const holdID = "123e4567-e89b-42d3-a456-426614174000"
	inspector := &fakeMigrationPreflighter{result: hostaction.QuarantineMigrationPreflightResult{
		Summary: hostaction.QuarantineDualKeyPreflightSummary{
			ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 1, BlockedV2: 1,
		},
		Decision:     hostaction.QuarantineDualKeyPreflightDecision{Reason: hostaction.QuarantineDualKeyV2Blocked},
		VaultEntries: 2,
	}}
	batcher := &fakeMigrationBatcher{result: hostaction.QuarantineMigrationBatchResult{
		Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineMigrationBatchCompleted,
		Scanned: 1, Eligible: 1, Attempted: 1, Succeeded: 1, Complete: true,
	}}
	key := bytes.Repeat([]byte{0x7a}, hostaction.QuarantineMasterKeyBytes)
	deps := quarantineKeyTestDependencies(inspector, key)
	deps.loadConfig = func(string) (*coreconfig.Config, error) {
		cfg := coreconfig.Default()
		cfg.HostResponse.VaultDir = "/private/vault"
		cfg.HostResponse.MasterKeyFile = "/private/master.key"
		cfg.HostResponse.RetentionEvidenceHoldIDs = []string{holdID}
		return cfg, nil
	}
	deps.openMigrator = func(string, []byte) (migrationBatcher, error) { return batcher, nil }
	args := []string{"-mode", "migrate-v2", "-approve-v2-to-v3-migration",
		"-confirm-agent-stopped", "-confirm-single-active-key",
		"-confirm-operation", "MIGRATE-QUARANTINE-V2-TO-V3", "-batch-size", "1"}
	var output bytes.Buffer
	if code := runWithDependencies(args, &output, deps); code != 0 ||
		output.String() != "status=succeeded reason=completed scanned=1 eligible=1 attempted=1 succeeded=1 replayed=0 remaining=0 complete=1\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
	if !inspector.closed || !batcher.closed || batcher.limit != 1 ||
		!batcher.policy.Enabled || len(batcher.holds) != 1 || batcher.holds[0] != holdID {
		t.Fatalf("migration calls inspector=%#v batcher=%#v", inspector, batcher)
	}
	if !allZeroQuarantineKeyBytes(key) || strings.Contains(output.String(), holdID) ||
		strings.Contains(output.String(), "/private/") {
		t.Fatal("migration output or key handling leaked local authority")
	}
}

func TestQuarantineKeyctlMigrationBlocksUnsafeInventoryBeforeWriter(t *testing.T) {
	inspector := &fakeMigrationPreflighter{result: hostaction.QuarantineMigrationPreflightResult{
		Summary: hostaction.QuarantineDualKeyPreflightSummary{
			ExclusiveAccess: true, SingleKeyMode: true, TotalRecords: 1, BlockedHeldV2: 1,
		},
		Decision: hostaction.QuarantineDualKeyPreflightDecision{Reason: hostaction.QuarantineDualKeyHoldBlocked},
	}}
	deps := quarantineKeyTestDependencies(inspector,
		bytes.Repeat([]byte{0x4a}, hostaction.QuarantineMasterKeyBytes))
	opened := false
	deps.openMigrator = func(string, []byte) (migrationBatcher, error) {
		opened = true
		return nil, errors.New("must not open")
	}
	args := []string{"-mode", "migrate-v2", "-approve-v2-to-v3-migration",
		"-confirm-agent-stopped", "-confirm-single-active-key",
		"-confirm-operation", "MIGRATE-QUARANTINE-V2-TO-V3", "-batch-size", "1"}
	var output bytes.Buffer
	if code := runWithDependencies(args, &output, deps); code != 4 ||
		!strings.HasPrefix(output.String(), "status=blocked reason=evidence_hold_blocked ") || opened {
		t.Fatalf("run() code=%d opened=%v output=%q", code, opened, output.String())
	}
}

func TestQuarantineKeyctlMigrationSynthesizesBadBatchAndPanic(t *testing.T) {
	ready := &fakeMigrationPreflighter{result: hostaction.QuarantineMigrationPreflightResult{
		Summary:  hostaction.QuarantineDualKeyPreflightSummary{ExclusiveAccess: true, SingleKeyMode: true},
		Decision: hostaction.QuarantineDualKeyPreflightDecision{Ready: true, Reason: hostaction.QuarantineDualKeyReady},
	}}
	args := []string{"-mode", "migrate-v2", "-approve-v2-to-v3-migration",
		"-confirm-agent-stopped", "-confirm-single-active-key",
		"-confirm-operation", "MIGRATE-QUARANTINE-V2-TO-V3", "-batch-size", "1"}
	for _, batcher := range []*fakeMigrationBatcher{
		{result: hostaction.QuarantineMigrationBatchResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: "untrusted", Complete: true,
		}},
		{panicRun: true},
		{result: hostaction.QuarantineMigrationBatchResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineMigrationBatchCompleted,
			Complete: true,
		}, closeErr: errors.New("secret close error")},
	} {
		inspector := *ready
		deps := quarantineKeyTestDependencies(&inspector,
			bytes.Repeat([]byte{0x3a}, hostaction.QuarantineMasterKeyBytes))
		deps.openMigrator = func(string, []byte) (migrationBatcher, error) { return batcher, nil }
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, deps); code != 5 ||
			output.String() != "status=state_unavailable\n" {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlActiveSwitchRequiresAllConfirmations(t *testing.T) {
	base := []string{"-mode", "switch-active", "-approve-active-key-switch",
		"-confirm-agent-stopped", "-confirm-dual-key-slots"}
	for _, args := range [][]string{
		base,
		append(append([]string(nil), base...), "-confirm-operation", "wrong"),
		{"-mode", "switch-active", "-confirm-operation", "SWITCH-QUARANTINE-ACTIVE-KEY"},
	} {
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlRunsAggregateActiveSwitchAndClearsBothKeys(t *testing.T) {
	const holdID = "123e4567-e89b-42d3-a456-426614174000"
	switcher := &fakeActiveKeySwitcher{result: hostaction.QuarantineActiveSwitchResult{
		Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineActiveSwitchCompleted,
		State: hostaction.QuarantineActiveSwitchActivated,
		Summary: hostaction.QuarantineActiveSwitchSummary{
			TotalRecords: 2, PreviousV3: 1, RetiredWithoutObject: 1,
		},
		VaultEntries: 2,
	}}
	active := bytes.Repeat([]byte{0x51}, hostaction.QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0x61}, hostaction.QuarantineMasterKeyBytes)
	deps := activeSwitchTestDependencies(switcher, active, previous, holdID)
	args := []string{"-mode", "switch-active", "-approve-active-key-switch",
		"-confirm-agent-stopped", "-confirm-dual-key-slots",
		"-confirm-operation", "SWITCH-QUARANTINE-ACTIVE-KEY"}
	var output bytes.Buffer
	if code := runWithDependencies(args, &output, deps); code != 0 ||
		output.String() != "status=succeeded reason=completed state=activated replayed=0 records=2 active_v3=0 previous_v3=1 retired=1 legacy=0 conflicts=0 unknown_identity_v3=0 vault_entries=2 untracked_vault=0 untracked_ledger=0\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
	if !switcher.closed || switcher.activePath != "/private/active.key" ||
		switcher.previousPath != "/private/previous.key" || len(switcher.holds) != 1 ||
		switcher.holds[0] != holdID || !allZeroQuarantineKeyBytes(active) ||
		!allZeroQuarantineKeyBytes(previous) || strings.Contains(output.String(), "/private/") ||
		strings.Contains(output.String(), holdID) {
		t.Fatal("active switch leaked or retained local authority")
	}
}

func TestQuarantineKeyctlSynthesizesActiveSwitchFailures(t *testing.T) {
	args := []string{"-mode", "switch-active", "-approve-active-key-switch",
		"-confirm-agent-stopped", "-confirm-dual-key-slots",
		"-confirm-operation", "SWITCH-QUARANTINE-ACTIVE-KEY"}
	for _, switcher := range []*fakeActiveKeySwitcher{
		{result: hostaction.QuarantineActiveSwitchResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: "untrusted", State: "secret",
		}},
		{panicRun: true},
		{result: hostaction.QuarantineActiveSwitchResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineActiveSwitchCompleted,
			State: hostaction.QuarantineActiveSwitchActivated,
		}, closeErr: errors.New("secret close error")},
	} {
		deps := activeSwitchTestDependencies(
			switcher,
			bytes.Repeat([]byte{0x52}, hostaction.QuarantineMasterKeyBytes),
			bytes.Repeat([]byte{0x62}, hostaction.QuarantineMasterKeyBytes), "",
		)
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, deps); code != 5 ||
			output.String() != "status=state_unavailable\n" ||
			strings.Contains(output.String(), "secret") {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlActiveRollbackRequiresAllConfirmations(t *testing.T) {
	base := []string{"-mode", "rollback-active", "-approve-active-key-rollback",
		"-confirm-agent-stopped", "-confirm-dual-key-slots"}
	for _, args := range [][]string{
		base,
		append(append([]string(nil), base...), "-confirm-operation", "wrong"),
		{"-mode", "rollback-active", "-confirm-operation", "ROLLBACK-QUARANTINE-ACTIVE-KEY"},
	} {
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlRunsAggregateActiveRollbackAndClearsBothKeys(t *testing.T) {
	const holdID = "123e4567-e89b-42d3-a456-426614174000"
	rollbacker := &fakeActiveKeyRollbacker{result: hostaction.QuarantineActiveRollbackResult{
		Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineActiveRollbackCompleted,
		State: hostaction.QuarantineActiveRolledBack,
		Summary: hostaction.QuarantineActiveSwitchSummary{
			TotalRecords: 2, ActiveV3: 1, PreviousV3: 1,
		},
		VaultEntries: 3,
	}}
	active := bytes.Repeat([]byte{0x53}, hostaction.QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0x63}, hostaction.QuarantineMasterKeyBytes)
	deps := activeRollbackTestDependencies(rollbacker, active, previous, holdID)
	args := []string{"-mode", "rollback-active", "-approve-active-key-rollback",
		"-confirm-agent-stopped", "-confirm-dual-key-slots",
		"-confirm-operation", "ROLLBACK-QUARANTINE-ACTIVE-KEY"}
	var output bytes.Buffer
	if code := runWithDependencies(args, &output, deps); code != 0 ||
		output.String() != "status=succeeded reason=completed state=rolled_back replayed=0 records=2 active_v3=1 previous_v3=1 retired=0 legacy=0 conflicts=0 unknown_identity_v3=0 vault_entries=3 untracked_vault=0 untracked_ledger=0\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
	if !rollbacker.closed || rollbacker.activePath != "/private/active.key" ||
		rollbacker.previousPath != "/private/previous.key" || len(rollbacker.holds) != 1 ||
		rollbacker.holds[0] != holdID || !allZeroQuarantineKeyBytes(active) ||
		!allZeroQuarantineKeyBytes(previous) || strings.Contains(output.String(), "/private/") ||
		strings.Contains(output.String(), holdID) {
		t.Fatal("active rollback leaked or retained local authority")
	}
}

func TestQuarantineKeyctlSynthesizesActiveRollbackFailures(t *testing.T) {
	args := []string{"-mode", "rollback-active", "-approve-active-key-rollback",
		"-confirm-agent-stopped", "-confirm-dual-key-slots",
		"-confirm-operation", "ROLLBACK-QUARANTINE-ACTIVE-KEY"}
	for _, rollbacker := range []*fakeActiveKeyRollbacker{
		{result: hostaction.QuarantineActiveRollbackResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: "untrusted", State: "secret",
		}},
		{panicRun: true},
		{result: hostaction.QuarantineActiveRollbackResult{
			Outcome: hostaction.OutcomeSucceeded, Reason: hostaction.QuarantineActiveRollbackCompleted,
			State: hostaction.QuarantineActiveRolledBack,
		}, closeErr: errors.New("secret close error")},
	} {
		deps := activeRollbackTestDependencies(
			rollbacker,
			bytes.Repeat([]byte{0x54}, hostaction.QuarantineMasterKeyBytes),
			bytes.Repeat([]byte{0x64}, hostaction.QuarantineMasterKeyBytes), "",
		)
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, deps); code != 5 ||
			output.String() != "status=state_unavailable\n" ||
			strings.Contains(output.String(), "secret") {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlPreviousRetirementRequiresNoDeletionConfirmation(t *testing.T) {
	base := []string{"-mode", "retire-previous", "-approve-previous-key-retirement",
		"-confirm-agent-stopped", "-confirm-dual-key-slots",
		"-confirm-operation", "RETIRE-QUARANTINE-PREVIOUS-KEY"}
	for _, args := range [][]string{
		base,
		{"-mode", "retire-previous", "-confirm-no-key-file-deletion"},
	} {
		var output bytes.Buffer
		if code := runWithDependencies(args, &output, quarantineKeyTestDependencies(nil, nil)); code != 2 || output.String() != "status=approval_required\n" {
			t.Fatalf("run() code=%d output=%q", code, output.String())
		}
	}
}

func TestQuarantineKeyctlRunsAggregatePreviousRetirementAndClearsBothKeys(t *testing.T) {
	const holdID = "123e4567-e89b-42d3-a456-426614174000"
	retirer := &fakePreviousKeyRetirer{result: hostaction.QuarantinePreviousKeyRetirementResult{
		Outcome:      hostaction.OutcomeSucceeded,
		Reason:       hostaction.QuarantinePreviousKeyRetirementCompleted,
		State:        hostaction.QuarantinePreviousKeyRetired,
		Summary:      hostaction.QuarantineActiveSwitchSummary{TotalRecords: 2, ActiveV3: 1, RetiredWithoutObject: 1},
		VaultEntries: 2,
	}}
	active := bytes.Repeat([]byte{0x55}, hostaction.QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0x65}, hostaction.QuarantineMasterKeyBytes)
	deps := previousRetirementTestDependencies(retirer, active, previous, holdID)
	args := []string{"-mode", "retire-previous", "-approve-previous-key-retirement",
		"-confirm-agent-stopped", "-confirm-dual-key-slots", "-confirm-no-key-file-deletion",
		"-confirm-operation", "RETIRE-QUARANTINE-PREVIOUS-KEY"}
	var output bytes.Buffer
	if code := runWithDependencies(args, &output, deps); code != 0 ||
		output.String() != "status=succeeded reason=completed state=retired replayed=0 records=2 active_v3=1 previous_v3=0 retired=1 legacy=0 conflicts=0 unknown_identity_v3=0 vault_entries=2 untracked_vault=0 untracked_ledger=0 key_files_deleted=0\n" {
		t.Fatalf("run() code=%d output=%q", code, output.String())
	}
	if !retirer.closed || retirer.activePath != "/private/active.key" ||
		retirer.previousPath != "/private/previous.key" || len(retirer.holds) != 1 ||
		retirer.holds[0] != holdID || !allZeroQuarantineKeyBytes(active) ||
		!allZeroQuarantineKeyBytes(previous) || strings.Contains(output.String(), "/private/") ||
		strings.Contains(output.String(), holdID) {
		t.Fatal("previous retirement leaked or retained local authority")
	}
}

func TestQuarantineKeyctlSynthesizesAllDependencyFailures(t *testing.T) {
	args := []string{"-approve-read-only-preflight", "-confirm-agent-stopped"}
	tests := []struct {
		name string
		deps quarantineKeyDependencies
	}{
		{name: "config", deps: quarantineKeyDependencies{
			loadConfig:    func(string) (*coreconfig.Config, error) { return nil, errors.New("secret config error") },
			loadMasterKey: func(string) ([]byte, error) { return nil, nil },
			openInspector: func(string, []byte) (migrationPreflighter, error) { return nil, nil },
		}},
		{name: "key", deps: quarantineKeyTestDependencies(nil, nil)},
		{name: "open", deps: quarantineKeyTestDependencies(nil,
			bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes))},
		{name: "scan", deps: quarantineKeyTestDependencies(&fakeMigrationPreflighter{
			scanErr: errors.New("secret scan error"),
		}, bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes))},
		{name: "close", deps: quarantineKeyTestDependencies(&fakeMigrationPreflighter{
			closeErr: errors.New("secret close error"),
		}, bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes))},
		{name: "invalid result", deps: quarantineKeyTestDependencies(&fakeMigrationPreflighter{
			result: hostaction.QuarantineMigrationPreflightResult{
				Decision: hostaction.QuarantineDualKeyPreflightDecision{Ready: true, Reason: "untrusted"},
			},
		}, bytes.Repeat([]byte{0x5a}, hostaction.QuarantineMasterKeyBytes))},
		{name: "config panic", deps: quarantineKeyDependencies{
			loadConfig:    func(string) (*coreconfig.Config, error) { panic("secret config panic") },
			loadMasterKey: func(string) ([]byte, error) { return nil, nil },
			openInspector: func(string, []byte) (migrationPreflighter, error) { return nil, nil },
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			code := runWithDependencies(args, &output, test.deps)
			if test.name == "config" || test.name == "config panic" {
				if code != 2 || output.String() != "status=configuration_error\n" {
					t.Fatalf("run() code=%d output=%q", code, output.String())
				}
				return
			}
			if code != 5 || output.String() != "status=state_unavailable\n" ||
				strings.Contains(output.String(), "secret") {
				t.Fatalf("run() code=%d output=%q", code, output.String())
			}
		})
	}
}

func quarantineKeyTestDependencies(inspector migrationPreflighter, key []byte) quarantineKeyDependencies {
	return quarantineKeyDependencies{
		loadConfig: func(string) (*coreconfig.Config, error) {
			cfg := coreconfig.Default()
			cfg.HostResponse.VaultDir = "/private/vault"
			cfg.HostResponse.MasterKeyFile = "/private/master.key"
			return cfg, nil
		},
		loadMasterKey: func(string) ([]byte, error) {
			if key == nil {
				return nil, errors.New("secret key error")
			}
			return key, nil
		},
		openInspector: func(string, []byte) (migrationPreflighter, error) {
			if inspector == nil {
				return nil, errors.New("secret open error")
			}
			return inspector, nil
		},
	}
}

func activeSwitchTestDependencies(switcher activeKeySwitcher, active, previous []byte,
	holdID string,
) quarantineKeyDependencies {
	return quarantineKeyDependencies{
		loadConfig: func(string) (*coreconfig.Config, error) {
			cfg := coreconfig.Default()
			cfg.HostResponse.VaultDir = "/private/vault"
			cfg.HostResponse.MasterKeyFile = "/private/active.key"
			cfg.HostResponse.PreviousMasterKeyFile = "/private/previous.key"
			if holdID != "" {
				cfg.HostResponse.RetentionEvidenceHoldIDs = []string{holdID}
			}
			return cfg, nil
		},
		loadMasterKey: func(path string) ([]byte, error) {
			switch path {
			case "/private/active.key":
				return active, nil
			case "/private/previous.key":
				return previous, nil
			default:
				return nil, errors.New("secret path error")
			}
		},
		openSwitcher: func(string, []byte, []byte) (activeKeySwitcher, error) {
			if switcher == nil {
				return nil, errors.New("secret switcher error")
			}
			return switcher, nil
		},
	}
}

func activeRollbackTestDependencies(rollbacker activeKeyRollbacker, active, previous []byte,
	holdID string,
) quarantineKeyDependencies {
	deps := activeSwitchTestDependencies(nil, active, previous, holdID)
	deps.openRollbacker = func(string, []byte, []byte) (activeKeyRollbacker, error) {
		if rollbacker == nil {
			return nil, errors.New("secret rollbacker error")
		}
		return rollbacker, nil
	}
	return deps
}

func previousRetirementTestDependencies(retirer previousKeyRetirer, active, previous []byte,
	holdID string,
) quarantineKeyDependencies {
	deps := activeSwitchTestDependencies(nil, active, previous, holdID)
	deps.openRetirer = func(string, []byte, []byte) (previousKeyRetirer, error) {
		if retirer == nil {
			return nil, errors.New("secret retirer error")
		}
		return retirer, nil
	}
	return deps
}

func allZeroQuarantineKeyBytes(value []byte) bool {
	for _, item := range value {
		if item != 0 {
			return false
		}
	}
	return true
}
