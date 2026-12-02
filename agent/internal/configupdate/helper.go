package configupdate

import (
	"errors"
	"os"
	"path/filepath"
)

func Prepare(root, configPath, publicKeyPath string) error {
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrConfigUpdateFailed
	}
	state, err := readState(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrConfigUpdateFailed
	}
	if state.Schema != StateSchemaV2 || state.ClaimEpoch <= 0 {
		return ErrConfigUpdateFailed
	}
	switch state.Status {
	case "pending":
		return switchCandidate(manager, state)
	case "switching", "booting":
		return rollbackCandidate(manager, state)
	case "succeeded", "rolled_back":
		return nil
	default:
		return ErrConfigUpdateFailed
	}
}

func Commit(root, configPath, publicKeyPath string) error {
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrConfigUpdateFailed
	}
	state, err := readState(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrConfigUpdateFailed
	}
	if state.Schema != StateSchemaV2 || state.ClaimEpoch <= 0 {
		return ErrConfigUpdateFailed
	}
	if state.Status != "booting" {
		return nil
	}
	if digestFile(configPath, coreConfigLimit()) != state.CandidateSHA256 {
		return ErrConfigUpdateFailed
	}
	state.Status = "succeeded"
	if writeState(root, state) != nil || removeRegular(filepath.Join(root, previousFile)) != nil ||
		removeRegular(filepath.Join(root, artifactFile)) != nil {
		return ErrConfigUpdateFailed
	}
	return syncDirectory(filepath.Dir(configPath))
}

func switchCandidate(manager Manager, state State) error {
	artifact := filepath.Join(manager.Root, artifactFile)
	candidate := filepath.Join(manager.Root, candidateFile)
	if digestFile(artifact, int(MaxBundleBytes)) != state.Bundle.SHA256 ||
		digestFile(candidate, coreConfigLimit()) != state.CandidateSHA256 ||
		digestFile(manager.ConfigPath, coreConfigLimit()) != state.BaseSHA256 {
		return ErrConfigUpdateFailed
	}
	key, err := readPublicKey(manager.PublicKeyPath)
	if err != nil || !verifyBundle(key, state.Bundle) {
		return ErrConfigUpdateFailed
	}
	state.Status = "switching"
	if writeState(manager.Root, state) != nil {
		return ErrConfigUpdateFailed
	}
	previous := filepath.Join(manager.Root, previousFile)
	if os.Rename(manager.ConfigPath, previous) != nil {
		return markRolledBack(manager.Root, state)
	}
	if os.Rename(candidate, manager.ConfigPath) != nil {
		_ = os.Rename(previous, manager.ConfigPath)
		return markRolledBack(manager.Root, state)
	}
	if syncDirectory(filepath.Dir(manager.ConfigPath)) != nil {
		return ErrConfigUpdateFailed
	}
	state.Status = "booting"
	return writeState(manager.Root, state)
}

func rollbackCandidate(manager Manager, state State) error {
	previous := filepath.Join(manager.Root, previousFile)
	previousDigest := digestFile(previous, coreConfigLimit())
	currentDigest := digestFile(manager.ConfigPath, coreConfigLimit())
	if state.Status == "switching" && previousDigest == "" && currentDigest == state.BaseSHA256 {
		_ = removeRegular(filepath.Join(manager.Root, candidateFile))
		return markRolledBack(manager.Root, state)
	}
	if previousDigest != state.BaseSHA256 {
		return ErrConfigUpdateFailed
	}
	failed := filepath.Join(manager.Root, ".failed.yaml")
	_ = os.Remove(failed)
	if currentDigest != "" && os.Rename(manager.ConfigPath, failed) != nil {
		return ErrConfigUpdateFailed
	}
	if os.Rename(previous, manager.ConfigPath) != nil {
		return ErrConfigUpdateFailed
	}
	_ = os.Remove(failed)
	if syncDirectory(filepath.Dir(manager.ConfigPath)) != nil {
		return ErrConfigUpdateFailed
	}
	return markRolledBack(manager.Root, state)
}

func markRolledBack(root string, state State) error {
	state.Status = "rolled_back"
	return writeState(root, state)
}

func coreConfigLimit() int { return int(MaxBundleBytes) }
