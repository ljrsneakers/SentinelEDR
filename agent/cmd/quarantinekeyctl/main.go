// Command quarantinekeyctl performs stopped-Agent quarantine-key preflight,
// bounded local V2-to-V3 migration, or an explicitly approved two-slot active
// key switch or explicit rollback. It never accepts key paths outside the
// local Agent config and it does not use Center transport.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	coreconfig "github.com/sentineledr/agent/internal/core/config"
	"github.com/sentineledr/agent/internal/response/hostaction"
)

type migrationPreflighter interface {
	MigrationPreflight(hostaction.QuarantineMigrationPolicy, []string) (
		hostaction.QuarantineMigrationPreflightResult, error,
	)
	Close() error
}

type migrationBatcher interface {
	MigrateQuarantineV2Batch(hostaction.QuarantineMigrationPolicy, []string, int) hostaction.QuarantineMigrationBatchResult
	Close() error
}

type activeKeySwitcher interface {
	SwitchActiveMasterKeyFiles(string, string, []string) hostaction.QuarantineActiveSwitchResult
	Close() error
}

type activeKeyRollbacker interface {
	RollbackActiveMasterKeyFiles(string, string, []string) hostaction.QuarantineActiveRollbackResult
	Close() error
}

type previousKeyRetirer interface {
	RetirePreviousMasterKey(string, string, []string) hostaction.QuarantinePreviousKeyRetirementResult
	Close() error
}

type quarantineKeyDependencies struct {
	loadConfig     func(string) (*coreconfig.Config, error)
	loadMasterKey  func(string) ([]byte, error)
	openInspector  func(string, []byte) (migrationPreflighter, error)
	openMigrator   func(string, []byte) (migrationBatcher, error)
	openSwitcher   func(string, []byte, []byte) (activeKeySwitcher, error)
	openRollbacker func(string, []byte, []byte) (activeKeyRollbacker, error)
	openRetirer    func(string, []byte, []byte) (previousKeyRetirer, error)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, output io.Writer) int {
	return runWithDependencies(args, output, quarantineKeyDependencies{
		loadConfig: coreconfig.Load, loadMasterKey: hostaction.LoadPrivateMasterKey,
		openInspector: func(vaultDir string, masterKey []byte) (migrationPreflighter, error) {
			return hostaction.OpenMigrationPreflightInspector(vaultDir, masterKey)
		},
		openMigrator: func(vaultDir string, masterKey []byte) (migrationBatcher, error) {
			return hostaction.OpenQuarantineMigrationExecutor(vaultDir, masterKey)
		},
		openSwitcher: func(vaultDir string, active, previous []byte) (activeKeySwitcher, error) {
			return hostaction.OpenQuarantineActiveKeySwitcher(vaultDir, active, previous)
		},
		openRollbacker: func(vaultDir string, active, previous []byte) (activeKeyRollbacker, error) {
			return hostaction.OpenQuarantineActiveKeySwitcher(vaultDir, active, previous)
		},
		openRetirer: func(vaultDir string, active, previous []byte) (previousKeyRetirer, error) {
			return hostaction.OpenQuarantineActiveKeySwitcher(vaultDir, active, previous)
		},
	})
}

func runWithDependencies(args []string, output io.Writer, deps quarantineKeyDependencies) int {
	flags := flag.NewFlagSet("quarantinekeyctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	selfTest := flags.Bool("self-test", false, "run a fixed no-side-effect executable health check")
	mode := flags.String("mode", "preflight", "preflight, migrate-v2, switch-active, rollback-active, or retire-previous")
	configPath := flags.String("config", "/etc/security-agent/agent.yaml", "local Agent config")
	approve := flags.Bool("approve-read-only-preflight", false, "approve local read-only preflight")
	confirmStopped := flags.Bool("confirm-agent-stopped", false, "confirm the Agent service is stopped")
	approveMigration := flags.Bool("approve-v2-to-v3-migration", false, "approve local ciphertext migration")
	confirmSingleKey := flags.Bool("confirm-single-active-key", false, "confirm no previous key is loaded")
	approveSwitch := flags.Bool("approve-active-key-switch", false, "approve local active-key switch")
	approveRollback := flags.Bool("approve-active-key-rollback", false, "approve local active-key rollback")
	approveRetirement := flags.Bool("approve-previous-key-retirement", false, "approve local previous-key retirement proof")
	confirmDualSlots := flags.Bool("confirm-dual-key-slots", false, "confirm the configured two-slot exchange")
	confirmNoDeletion := flags.Bool("confirm-no-key-file-deletion", false, "confirm key files will not be deleted")
	confirmOperation := flags.String("confirm-operation", "", "exact destructive operation confirmation")
	batchSize := flags.Int("batch-size", 0, "maximum objects to migrate in this run")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		(*mode != "preflight" && *mode != "migrate-v2" && *mode != "switch-active" &&
			*mode != "rollback-active" && *mode != "retire-previous") ||
		*configPath == "" {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	if *selfTest {
		if len(args) != 1 || args[0] != "-self-test" {
			return fixedQuarantineKeyOutput(output, "configuration_error", 2)
		}
		return fixedQuarantineKeyOutput(output, "ok", 0)
	}
	if deps.loadConfig == nil || deps.loadMasterKey == nil {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	switch *mode {
	case "preflight":
		if deps.openInspector == nil || *approveMigration || *confirmSingleKey || *approveSwitch ||
			*approveRollback || *approveRetirement || *confirmNoDeletion ||
			*confirmDualSlots || *confirmOperation != "" || *batchSize != 0 {
			return fixedQuarantineKeyOutput(output, "configuration_error", 2)
		}
		if !*approve || !*confirmStopped {
			return fixedQuarantineKeyOutput(output, "approval_required", 2)
		}
	case "migrate-v2":
		if *approve || *approveSwitch || *approveRollback || *approveRetirement || *confirmNoDeletion ||
			*confirmDualSlots || deps.openInspector == nil ||
			deps.openMigrator == nil || !*approveMigration || !*confirmStopped ||
			!*confirmSingleKey || *confirmOperation != "MIGRATE-QUARANTINE-V2-TO-V3" ||
			*batchSize < 1 || *batchSize > hostaction.MaxQuarantineMigrationBatch {
			return fixedQuarantineKeyOutput(output, "approval_required", 2)
		}
	case "switch-active":
		if *approve || *approveMigration || *approveRollback || *approveRetirement || *confirmNoDeletion ||
			*confirmSingleKey || *batchSize != 0 ||
			deps.openSwitcher == nil || !*approveSwitch || !*confirmStopped ||
			!*confirmDualSlots || *confirmOperation != "SWITCH-QUARANTINE-ACTIVE-KEY" {
			return fixedQuarantineKeyOutput(output, "approval_required", 2)
		}
	case "rollback-active":
		if *approve || *approveMigration || *approveSwitch || *approveRetirement || *confirmNoDeletion ||
			*confirmSingleKey || *batchSize != 0 ||
			deps.openRollbacker == nil || !*approveRollback || !*confirmStopped ||
			!*confirmDualSlots || *confirmOperation != "ROLLBACK-QUARANTINE-ACTIVE-KEY" {
			return fixedQuarantineKeyOutput(output, "approval_required", 2)
		}
	case "retire-previous":
		if *approve || *approveMigration || *approveSwitch || *approveRollback || *confirmSingleKey ||
			*batchSize != 0 || deps.openRetirer == nil || !*approveRetirement || !*confirmStopped ||
			!*confirmDualSlots || !*confirmNoDeletion ||
			*confirmOperation != "RETIRE-QUARANTINE-PREVIOUS-KEY" {
			return fixedQuarantineKeyOutput(output, "approval_required", 2)
		}
	}
	cfg, failed := callQuarantineKeyConfig(deps.loadConfig, *configPath)
	if failed || cfg == nil || cfg.HostResponse.VaultDir == "" ||
		cfg.HostResponse.MasterKeyFile == "" {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	if *mode == "switch-active" {
		return runActiveKeySwitch(output, deps, cfg)
	}
	if *mode == "rollback-active" {
		return runActiveKeyRollback(output, deps, cfg)
	}
	if *mode == "retire-previous" {
		return runPreviousKeyRetirement(output, deps, cfg)
	}
	masterKey, failed := callQuarantineKeyMasterKey(deps.loadMasterKey, cfg.HostResponse.MasterKeyFile)
	if failed || len(masterKey) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(masterKey)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(masterKey)
	inspector, failed := callQuarantineKeyInspector(deps.openInspector, cfg.HostResponse.VaultDir, masterKey)
	if failed || inspector == nil {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	policy := hostaction.QuarantineMigrationPolicy{
		Enabled: true, ExclusiveAccess: true, SingleKeyMode: true,
	}
	holds := append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...)
	result, scanFailed := callQuarantineKeyPreflight(inspector, policy, holds)
	closeFailed := callQuarantineKeyClose(inspector)
	if scanFailed || closeFailed || !validQuarantineKeyPreflightResult(result) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	if *mode == "preflight" {
		return writeQuarantineKeyPreflightOutput(output, result)
	}
	if !quarantineMigrationBatchPreflightAllowed(result) {
		return writeQuarantineKeyPreflightOutput(output, result)
	}
	migrator, failed := callQuarantineKeyMigrator(deps.openMigrator, cfg.HostResponse.VaultDir, masterKey)
	if failed || migrator == nil {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	batch, batchFailed := callQuarantineKeyBatch(migrator, policy, holds, *batchSize)
	closeFailed = callQuarantineKeyBatchClose(migrator)
	if batchFailed || closeFailed || !validQuarantineMigrationBatchResult(batch, *batchSize) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	_, _ = fmt.Fprintf(output,
		"status=%s reason=%s scanned=%d eligible=%d attempted=%d succeeded=%d replayed=%d remaining=%d complete=%d\n",
		batch.Outcome, batch.Reason, batch.Scanned, batch.Eligible, batch.Attempted,
		batch.Succeeded, batch.Replayed, batch.Remaining, boolInt(batch.Complete))
	switch batch.Reason {
	case hostaction.QuarantineMigrationBatchCompleted:
		return 0
	case hostaction.QuarantineMigrationBatchLimit:
		return 6
	case hostaction.QuarantineMigrationBatchBlocked:
		return 4
	default:
		return 5
	}
}

func runPreviousKeyRetirement(output io.Writer, deps quarantineKeyDependencies,
	cfg *coreconfig.Config,
) int {
	if cfg.HostResponse.PreviousMasterKeyFile == "" ||
		cfg.HostResponse.PreviousMasterKeyFile == cfg.HostResponse.MasterKeyFile {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	active, failed := callQuarantineKeyMasterKey(deps.loadMasterKey, cfg.HostResponse.MasterKeyFile)
	if failed || len(active) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(active)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(active)
	previous, failed := callQuarantineKeyMasterKey(deps.loadMasterKey, cfg.HostResponse.PreviousMasterKeyFile)
	if failed || len(previous) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(previous)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(previous)
	if hostaction.DeriveQuarantineKeyIdentity(active) == hostaction.DeriveQuarantineKeyIdentity(previous) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	retirer, failed := callPreviousKeyRetirer(deps.openRetirer, cfg.HostResponse.VaultDir, active, previous)
	if failed || retirer == nil {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	holds := append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...)
	result, retireFailed := callPreviousKeyRetirement(
		retirer, cfg.HostResponse.MasterKeyFile, cfg.HostResponse.PreviousMasterKeyFile, holds,
	)
	closeFailed := callPreviousKeyRetirerClose(retirer)
	if retireFailed || closeFailed || !validPreviousKeyRetirementResult(result) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	summary := result.Summary
	_, _ = fmt.Fprintf(output,
		"status=%s reason=%s state=%s replayed=%d records=%d active_v3=%d previous_v3=%d retired=%d legacy=%d conflicts=%d unknown_identity_v3=%d vault_entries=%d untracked_vault=%d untracked_ledger=%d key_files_deleted=0\n",
		result.Outcome, result.Reason, result.State, boolInt(result.Replayed),
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords)
	switch result.Reason {
	case hostaction.QuarantinePreviousKeyRetirementCompleted,
		hostaction.QuarantinePreviousKeyRetirementReplayed:
		return 0
	case hostaction.QuarantinePreviousKeyRetirementBlocked:
		return 4
	default:
		return 5
	}
}

func runActiveKeyRollback(output io.Writer, deps quarantineKeyDependencies,
	cfg *coreconfig.Config,
) int {
	if cfg.HostResponse.PreviousMasterKeyFile == "" ||
		cfg.HostResponse.PreviousMasterKeyFile == cfg.HostResponse.MasterKeyFile {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	active, failed := callQuarantineKeyMasterKey(deps.loadMasterKey, cfg.HostResponse.MasterKeyFile)
	if failed || len(active) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(active)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(active)
	previous, failed := callQuarantineKeyMasterKey(
		deps.loadMasterKey, cfg.HostResponse.PreviousMasterKeyFile,
	)
	if failed || len(previous) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(previous)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(previous)
	if hostaction.DeriveQuarantineKeyIdentity(active) ==
		hostaction.DeriveQuarantineKeyIdentity(previous) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}

	rollbacker, failed := callActiveKeyRollbacker(
		deps.openRollbacker, cfg.HostResponse.VaultDir, active, previous,
	)
	if failed || rollbacker == nil {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	holds := append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...)
	result, rollbackFailed := callActiveKeyRollback(
		rollbacker, cfg.HostResponse.MasterKeyFile,
		cfg.HostResponse.PreviousMasterKeyFile, holds,
	)
	closeFailed := callActiveKeyRollbackerClose(rollbacker)
	if rollbackFailed || closeFailed || !validActiveKeyRollbackResult(result) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	summary := result.Summary
	_, _ = fmt.Fprintf(output,
		"status=%s reason=%s state=%s replayed=%d records=%d active_v3=%d previous_v3=%d retired=%d legacy=%d conflicts=%d unknown_identity_v3=%d vault_entries=%d untracked_vault=%d untracked_ledger=%d\n",
		result.Outcome, result.Reason, result.State, boolInt(result.Replayed),
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords)
	switch result.Reason {
	case hostaction.QuarantineActiveRollbackCompleted, hostaction.QuarantineActiveRollbackReplayed:
		return 0
	case hostaction.QuarantineActiveRollbackBlocked:
		return 4
	default:
		return 5
	}
}

func runActiveKeySwitch(output io.Writer, deps quarantineKeyDependencies,
	cfg *coreconfig.Config,
) int {
	if cfg.HostResponse.PreviousMasterKeyFile == "" ||
		cfg.HostResponse.PreviousMasterKeyFile == cfg.HostResponse.MasterKeyFile {
		return fixedQuarantineKeyOutput(output, "configuration_error", 2)
	}
	active, failed := callQuarantineKeyMasterKey(deps.loadMasterKey, cfg.HostResponse.MasterKeyFile)
	if failed || len(active) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(active)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(active)
	previous, failed := callQuarantineKeyMasterKey(
		deps.loadMasterKey, cfg.HostResponse.PreviousMasterKeyFile,
	)
	if failed || len(previous) != hostaction.QuarantineMasterKeyBytes {
		zeroQuarantineKeyBytes(previous)
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	defer zeroQuarantineKeyBytes(previous)
	if hostaction.DeriveQuarantineKeyIdentity(active) ==
		hostaction.DeriveQuarantineKeyIdentity(previous) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}

	switcher, failed := callActiveKeySwitcher(
		deps.openSwitcher, cfg.HostResponse.VaultDir, active, previous,
	)
	if failed || switcher == nil {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	holds := append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...)
	result, switchFailed := callActiveKeySwitch(
		switcher, cfg.HostResponse.MasterKeyFile,
		cfg.HostResponse.PreviousMasterKeyFile, holds,
	)
	closeFailed := callActiveKeySwitcherClose(switcher)
	if switchFailed || closeFailed || !validActiveKeySwitchResult(result) {
		return fixedQuarantineKeyOutput(output, "state_unavailable", 5)
	}
	summary := result.Summary
	_, _ = fmt.Fprintf(output,
		"status=%s reason=%s state=%s replayed=%d records=%d active_v3=%d previous_v3=%d retired=%d legacy=%d conflicts=%d unknown_identity_v3=%d vault_entries=%d untracked_vault=%d untracked_ledger=%d\n",
		result.Outcome, result.Reason, result.State, boolInt(result.Replayed),
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords)
	switch result.Reason {
	case hostaction.QuarantineActiveSwitchCompleted, hostaction.QuarantineActiveSwitchReplayed:
		return 0
	case hostaction.QuarantineActiveSwitchBlocked:
		return 4
	default:
		return 5
	}
}

func writeQuarantineKeyPreflightOutput(output io.Writer,
	result hostaction.QuarantineMigrationPreflightResult,
) int {
	status := "blocked"
	code := 4
	if result.Decision.Ready {
		status = "ready"
		code = 0
	}
	summary := result.Summary
	_, _ = fmt.Fprintf(output,
		"status=%s reason=%s records=%d active_v3=%d retired=%d legacy_v1=%d v2=%d held_v2=%d migration=%d conflicts=%d unknown_identity_v3=%d vault_entries=%d untracked_vault=%d untracked_ledger=%d\n",
		status, result.Decision.Reason, summary.TotalRecords, summary.ActiveV3,
		summary.RetiredWithoutObject, summary.BlockedLegacyV1, summary.BlockedV2,
		summary.BlockedHeldV2, summary.MigrationInProgress, summary.MigrationConflicts,
		summary.UnknownIdentityV3, result.VaultEntries, result.UntrackedVaultEntries,
		result.UntrackedLedgerRecords)
	return code
}

func quarantineMigrationBatchPreflightAllowed(result hostaction.QuarantineMigrationPreflightResult) bool {
	summary := result.Summary
	return result.UntrackedVaultEntries == 0 && result.UntrackedLedgerRecords == 0 &&
		summary.BlockedLegacyV1 == 0 && summary.BlockedHeldV2 == 0 &&
		summary.MigrationConflicts == 0 && summary.UnknownIdentityV3 == 0
}

func callQuarantineKeyConfig(load func(string) (*coreconfig.Config, error), path string) (
	cfg *coreconfig.Config, failed bool,
) {
	defer func() {
		if recover() != nil {
			cfg, failed = nil, true
		}
	}()
	var err error
	cfg, err = load(path)
	return cfg, err != nil
}

func callQuarantineKeyMasterKey(load func(string) ([]byte, error), path string) (
	key []byte, failed bool,
) {
	defer func() {
		if recover() != nil {
			zeroQuarantineKeyBytes(key)
			key, failed = nil, true
		}
	}()
	var err error
	key, err = load(path)
	return key, err != nil
}

func callQuarantineKeyInspector(open func(string, []byte) (migrationPreflighter, error),
	vaultDir string, masterKey []byte,
) (inspector migrationPreflighter, failed bool) {
	defer func() {
		if recover() != nil {
			inspector, failed = nil, true
		}
	}()
	var err error
	inspector, err = open(vaultDir, masterKey)
	return inspector, err != nil
}

func callQuarantineKeyPreflight(inspector migrationPreflighter,
	policy hostaction.QuarantineMigrationPolicy, holds []string,
) (result hostaction.QuarantineMigrationPreflightResult, failed bool) {
	defer func() {
		if recover() != nil {
			result, failed = hostaction.QuarantineMigrationPreflightResult{}, true
		}
	}()
	var err error
	result, err = inspector.MigrationPreflight(policy, holds)
	return result, err != nil
}

func callQuarantineKeyClose(inspector migrationPreflighter) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return inspector.Close() != nil
}

func callQuarantineKeyMigrator(open func(string, []byte) (migrationBatcher, error),
	vaultDir string, masterKey []byte,
) (migrator migrationBatcher, failed bool) {
	defer func() {
		if recover() != nil {
			migrator, failed = nil, true
		}
	}()
	var err error
	migrator, err = open(vaultDir, masterKey)
	return migrator, err != nil
}

func callQuarantineKeyBatch(migrator migrationBatcher, policy hostaction.QuarantineMigrationPolicy,
	holds []string, limit int,
) (result hostaction.QuarantineMigrationBatchResult, failed bool) {
	defer func() {
		if recover() != nil {
			result, failed = hostaction.QuarantineMigrationBatchResult{}, true
		}
	}()
	result = migrator.MigrateQuarantineV2Batch(policy, append([]string(nil), holds...), limit)
	return result, false
}

func callQuarantineKeyBatchClose(migrator migrationBatcher) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return migrator.Close() != nil
}

func callActiveKeySwitcher(open func(string, []byte, []byte) (activeKeySwitcher, error),
	vaultDir string, active, previous []byte,
) (switcher activeKeySwitcher, failed bool) {
	defer func() {
		if recover() != nil {
			switcher, failed = nil, true
		}
	}()
	var err error
	switcher, err = open(vaultDir, active, previous)
	return switcher, err != nil
}

func callActiveKeySwitch(switcher activeKeySwitcher, activePath, previousPath string,
	holds []string,
) (result hostaction.QuarantineActiveSwitchResult, failed bool) {
	defer func() {
		if recover() != nil {
			result, failed = hostaction.QuarantineActiveSwitchResult{}, true
		}
	}()
	result = switcher.SwitchActiveMasterKeyFiles(
		activePath, previousPath, append([]string(nil), holds...),
	)
	return result, false
}

func callActiveKeySwitcherClose(switcher activeKeySwitcher) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return switcher.Close() != nil
}

func callActiveKeyRollbacker(open func(string, []byte, []byte) (activeKeyRollbacker, error),
	vaultDir string, active, previous []byte,
) (rollbacker activeKeyRollbacker, failed bool) {
	defer func() {
		if recover() != nil {
			rollbacker, failed = nil, true
		}
	}()
	var err error
	rollbacker, err = open(vaultDir, active, previous)
	return rollbacker, err != nil
}

func callActiveKeyRollback(rollbacker activeKeyRollbacker, activePath, previousPath string,
	holds []string,
) (result hostaction.QuarantineActiveRollbackResult, failed bool) {
	defer func() {
		if recover() != nil {
			result, failed = hostaction.QuarantineActiveRollbackResult{}, true
		}
	}()
	result = rollbacker.RollbackActiveMasterKeyFiles(
		activePath, previousPath, append([]string(nil), holds...),
	)
	return result, false
}

func callActiveKeyRollbackerClose(rollbacker activeKeyRollbacker) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return rollbacker.Close() != nil
}

func callPreviousKeyRetirer(open func(string, []byte, []byte) (previousKeyRetirer, error),
	vaultDir string, active, previous []byte,
) (retirer previousKeyRetirer, failed bool) {
	defer func() {
		if recover() != nil {
			retirer, failed = nil, true
		}
	}()
	var err error
	retirer, err = open(vaultDir, active, previous)
	return retirer, err != nil
}

func callPreviousKeyRetirement(retirer previousKeyRetirer, activePath, previousPath string,
	holds []string,
) (result hostaction.QuarantinePreviousKeyRetirementResult, failed bool) {
	defer func() {
		if recover() != nil {
			result, failed = hostaction.QuarantinePreviousKeyRetirementResult{}, true
		}
	}()
	result = retirer.RetirePreviousMasterKey(
		activePath, previousPath, append([]string(nil), holds...),
	)
	return result, false
}

func callPreviousKeyRetirerClose(retirer previousKeyRetirer) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return retirer.Close() != nil
}

func validQuarantineKeyPreflightResult(result hostaction.QuarantineMigrationPreflightResult) bool {
	if result.VaultEntries < 0 || result.VaultEntries > hostaction.MaxQuarantineVaultEntries ||
		result.UntrackedVaultEntries < 0 || result.UntrackedVaultEntries > result.VaultEntries ||
		result.UntrackedLedgerRecords < 0 ||
		result.UntrackedLedgerRecords > 2*hostaction.MaxQuarantineMigrationRecords {
		return false
	}
	expected := hostaction.EvaluateQuarantineDualKeyPreflight(result.Summary)
	if result.UntrackedVaultEntries > 0 || result.UntrackedLedgerRecords > 0 {
		expected = hostaction.QuarantineDualKeyPreflightDecision{
			Reason: hostaction.QuarantineDualKeyConflictBlocked,
		}
	}
	return result.Decision == expected
}

func validQuarantineMigrationBatchResult(result hostaction.QuarantineMigrationBatchResult, limit int) bool {
	if limit < 1 || limit > hostaction.MaxQuarantineMigrationBatch || result.Scanned < 0 ||
		result.Scanned > hostaction.MaxQuarantineMigrationRecords || result.Eligible < 0 ||
		result.Eligible > result.Scanned || result.Attempted < 0 || result.Attempted > limit ||
		result.Attempted > result.Eligible || result.Succeeded < 0 ||
		result.Succeeded > result.Attempted || result.Replayed < 0 ||
		result.Replayed > result.Succeeded || result.Remaining < 0 ||
		result.Remaining > result.Eligible {
		return false
	}
	switch result.Reason {
	case hostaction.QuarantineMigrationBatchCompleted:
		return result.Outcome == hostaction.OutcomeSucceeded && result.Complete && result.Remaining == 0
	case hostaction.QuarantineMigrationBatchLimit:
		return result.Outcome == hostaction.OutcomeReady && !result.Complete &&
			result.Attempted == limit && result.Succeeded == result.Attempted && result.Remaining > 0
	case hostaction.QuarantineMigrationBatchBlocked:
		return result.Outcome == hostaction.OutcomeRejected && !result.Complete && result.Attempted == 0
	case hostaction.QuarantineMigrationBatchFailed:
		return !result.Complete && result.Outcome != hostaction.OutcomeSucceeded &&
			result.Outcome != hostaction.OutcomeReady
	default:
		return false
	}
}

func validActiveKeySwitchResult(result hostaction.QuarantineActiveSwitchResult) bool {
	summary := result.Summary
	values := []int{
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords,
	}
	for _, value := range values {
		if value < 0 || value > 2*hostaction.MaxQuarantineMigrationRecords {
			return false
		}
	}
	if summary.TotalRecords > hostaction.MaxQuarantineMigrationRecords ||
		result.VaultEntries > hostaction.MaxQuarantineVaultEntries ||
		result.UntrackedVaultEntries > result.VaultEntries ||
		summary.ActiveV3+summary.PreviousV3+summary.RetiredWithoutObject+
			summary.BlockedLegacy+summary.Conflicts+summary.UnknownIdentityV3 != summary.TotalRecords {
		return false
	}
	switch result.Reason {
	case hostaction.QuarantineActiveSwitchCompleted:
		return result.Outcome == hostaction.OutcomeSucceeded &&
			result.State == hostaction.QuarantineActiveSwitchActivated &&
			summary.ActiveV3 == 0 && summary.BlockedLegacy == 0 &&
			summary.Conflicts == 0 && summary.UnknownIdentityV3 == 0 &&
			result.UntrackedVaultEntries == 0 && result.UntrackedLedgerRecords == 0
	case hostaction.QuarantineActiveSwitchReplayed:
		return result.Outcome == hostaction.OutcomeSucceeded && result.Replayed &&
			result.State == hostaction.QuarantineActiveSwitchActivated &&
			summary.BlockedLegacy == 0 && summary.Conflicts == 0 &&
			summary.UnknownIdentityV3 == 0 && result.UntrackedVaultEntries == 0 &&
			result.UntrackedLedgerRecords == 0
	case hostaction.QuarantineActiveSwitchBlocked:
		return result.Outcome == hostaction.OutcomeRejected && fixedActiveSwitchFailure(result)
	case hostaction.QuarantineActiveSwitchExecutionUnknown:
		return result.Outcome == hostaction.OutcomeExecutionUnknown && fixedActiveSwitchFailure(result)
	case hostaction.QuarantineActiveSwitchFailed:
		return result.Outcome == hostaction.OutcomeFailed && fixedActiveSwitchFailure(result)
	default:
		return false
	}
}

func fixedActiveSwitchFailure(result hostaction.QuarantineActiveSwitchResult) bool {
	return result.State == "" && !result.Replayed &&
		result.Summary == (hostaction.QuarantineActiveSwitchSummary{}) &&
		result.VaultEntries == 0 && result.UntrackedVaultEntries == 0 &&
		result.UntrackedLedgerRecords == 0
}

func validActiveKeyRollbackResult(result hostaction.QuarantineActiveRollbackResult) bool {
	summary := result.Summary
	values := []int{
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords,
	}
	for _, value := range values {
		if value < 0 || value > 2*hostaction.MaxQuarantineMigrationRecords {
			return false
		}
	}
	if summary.TotalRecords > hostaction.MaxQuarantineMigrationRecords ||
		result.VaultEntries > hostaction.MaxQuarantineVaultEntries ||
		result.UntrackedVaultEntries > result.VaultEntries ||
		summary.ActiveV3+summary.PreviousV3+summary.RetiredWithoutObject+
			summary.BlockedLegacy+summary.Conflicts+summary.UnknownIdentityV3 != summary.TotalRecords {
		return false
	}
	switch result.Reason {
	case hostaction.QuarantineActiveRollbackCompleted:
		return result.Outcome == hostaction.OutcomeSucceeded &&
			result.State == hostaction.QuarantineActiveRolledBack &&
			summary.BlockedLegacy == 0 && summary.Conflicts == 0 &&
			summary.UnknownIdentityV3 == 0 && result.UntrackedVaultEntries == 0 &&
			result.UntrackedLedgerRecords == 0
	case hostaction.QuarantineActiveRollbackReplayed:
		return result.Outcome == hostaction.OutcomeSucceeded && result.Replayed &&
			result.State == hostaction.QuarantineActiveRolledBack &&
			summary.BlockedLegacy == 0 && summary.Conflicts == 0 &&
			summary.UnknownIdentityV3 == 0 && result.UntrackedVaultEntries == 0 &&
			result.UntrackedLedgerRecords == 0
	case hostaction.QuarantineActiveRollbackBlocked:
		return result.Outcome == hostaction.OutcomeRejected && fixedActiveRollbackFailure(result)
	case hostaction.QuarantineActiveRollbackExecutionUnknown:
		return result.Outcome == hostaction.OutcomeExecutionUnknown && fixedActiveRollbackFailure(result)
	case hostaction.QuarantineActiveRollbackFailed:
		return result.Outcome == hostaction.OutcomeFailed && fixedActiveRollbackFailure(result)
	default:
		return false
	}
}

func fixedActiveRollbackFailure(result hostaction.QuarantineActiveRollbackResult) bool {
	return result.State == "" && !result.Replayed &&
		result.Summary == (hostaction.QuarantineActiveSwitchSummary{}) &&
		result.VaultEntries == 0 && result.UntrackedVaultEntries == 0 &&
		result.UntrackedLedgerRecords == 0
}

func validPreviousKeyRetirementResult(result hostaction.QuarantinePreviousKeyRetirementResult) bool {
	summary := result.Summary
	values := []int{
		summary.TotalRecords, summary.ActiveV3, summary.PreviousV3,
		summary.RetiredWithoutObject, summary.BlockedLegacy, summary.Conflicts,
		summary.UnknownIdentityV3, result.VaultEntries,
		result.UntrackedVaultEntries, result.UntrackedLedgerRecords,
	}
	for _, value := range values {
		if value < 0 || value > 2*hostaction.MaxQuarantineMigrationRecords {
			return false
		}
	}
	if summary.TotalRecords > hostaction.MaxQuarantineMigrationRecords ||
		result.VaultEntries > hostaction.MaxQuarantineVaultEntries ||
		result.UntrackedVaultEntries > result.VaultEntries ||
		summary.ActiveV3+summary.PreviousV3+summary.RetiredWithoutObject+
			summary.BlockedLegacy+summary.Conflicts+summary.UnknownIdentityV3 != summary.TotalRecords {
		return false
	}
	success := result.Outcome == hostaction.OutcomeSucceeded &&
		result.State == hostaction.QuarantinePreviousKeyRetired &&
		summary.PreviousV3 == 0 && summary.BlockedLegacy == 0 &&
		summary.Conflicts == 0 && summary.UnknownIdentityV3 == 0 &&
		result.UntrackedVaultEntries == 0 && result.UntrackedLedgerRecords == 0
	switch result.Reason {
	case hostaction.QuarantinePreviousKeyRetirementCompleted:
		return success && !result.Replayed
	case hostaction.QuarantinePreviousKeyRetirementReplayed:
		return success && result.Replayed
	case hostaction.QuarantinePreviousKeyRetirementBlocked:
		return result.Outcome == hostaction.OutcomeRejected && fixedPreviousKeyRetirementFailure(result)
	case hostaction.QuarantinePreviousKeyRetirementFailed:
		return result.Outcome == hostaction.OutcomeFailed && fixedPreviousKeyRetirementFailure(result)
	default:
		return false
	}
}

func fixedPreviousKeyRetirementFailure(result hostaction.QuarantinePreviousKeyRetirementResult) bool {
	return result.State == "" && !result.Replayed &&
		result.Summary == (hostaction.QuarantineActiveSwitchSummary{}) &&
		result.VaultEntries == 0 && result.UntrackedVaultEntries == 0 &&
		result.UntrackedLedgerRecords == 0
}

func fixedQuarantineKeyOutput(output io.Writer, status string, code int) int {
	_, _ = fmt.Fprintf(output, "status=%s\n", status)
	return code
}

func zeroQuarantineKeyBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
