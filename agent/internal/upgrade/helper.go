package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Prepare runs from systemd ExecStartPre. A booting state means the candidate
// never reached READY on its previous attempt, so the known-good binary is
// restored before systemd starts the service again.
func Prepare(root, binaryPath, publicKeyPath string) error {
	manager := Manager{Root: root, BinaryPath: binaryPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrUpgradeFailed
	}
	state, err := readState(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrUpgradeFailed
	}
	if state.Schema != StateSchemaV2 || state.ClaimEpoch <= 0 {
		return ErrUpgradeFailed
	}
	switch state.Status {
	case "pending":
		return switchCandidate(manager, state)
	case "switching", "booting":
		return rollbackCandidate(manager, state)
	case "cancelled_before_switch", "succeeded", "rolled_back":
		return nil
	default:
		return ErrUpgradeFailed
	}
}

// Commit runs from systemd ExecStartPost. For Type=notify, systemd invokes it
// only after the new Agent emitted READY=1, which is the local health proof.
func Commit(root, binaryPath, publicKeyPath string) error {
	manager := Manager{Root: root, BinaryPath: binaryPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrUpgradeFailed
	}
	state, err := readState(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrUpgradeFailed
	}
	if state.Schema != StateSchemaV2 || state.ClaimEpoch <= 0 {
		return ErrUpgradeFailed
	}
	if state.Status != "booting" {
		return nil
	}
	if digestFile(binaryPath) != state.Release.SHA256 {
		return ErrUpgradeFailed
	}
	state.Status = "succeeded"
	if err := writeState(root, state); err != nil {
		return ErrUpgradeFailed
	}
	if err := removeRegular(filepath.Join(root, previousFile)); err != nil {
		return ErrUpgradeFailed
	}
	return syncDirectory(filepath.Dir(binaryPath))
}

func switchCandidate(manager Manager, state State) error {
	staged := filepath.Join(manager.Root, stagedFile)
	previous := filepath.Join(manager.Root, previousFile)
	if digestFile(staged) != state.Release.SHA256 || digestFile(manager.BinaryPath) == "" {
		return ErrUpgradeFailed
	}
	key, err := readPublicKey(manager.PublicKeyPath)
	if err != nil || !verifyRelease(key, state.Release) {
		return ErrUpgradeFailed
	}
	state.Status = "switching"
	if err := writeState(manager.Root, state); err != nil {
		return ErrUpgradeFailed
	}
	if err := os.Rename(manager.BinaryPath, previous); err != nil {
		return markRolledBack(manager.Root, state)
	}
	// The known-good binary now exists only under the update root as `previous`.
	// Make that directory entry durable before the live binary is overwritten so a
	// crash in the swap window can always be rolled back to the known-good copy.
	// Until this fsync lands, previousDigest == "" in rollbackCandidate reliably
	// means the swap never durably started and the live binary is still known-good,
	// which is the assumption that recovery path depends on.
	if err := syncDirectory(manager.Root); err != nil {
		_ = os.Rename(previous, manager.BinaryPath)
		return markRolledBack(manager.Root, state)
	}
	if err := os.Rename(staged, manager.BinaryPath); err != nil {
		_ = os.Rename(previous, manager.BinaryPath)
		return markRolledBack(manager.Root, state)
	}
	if err := syncDirectory(filepath.Dir(manager.BinaryPath)); err != nil {
		return ErrUpgradeFailed
	}
	state.Status = "booting"
	return writeState(manager.Root, state)
}

func rollbackCandidate(manager Manager, state State) error {
	previous := filepath.Join(manager.Root, previousFile)
	previousDigest := digestFile(previous)
	currentDigest := digestFile(manager.BinaryPath)
	// A crash after persisting "switching" but before moving the current
	// binary changed no executable bytes. Retire the staged candidate and let
	// systemd start the still-known-good current binary.
	if state.Status == "switching" && previousDigest == "" && currentDigest != "" {
		if err := removeRegular(filepath.Join(manager.Root, stagedFile)); err != nil {
			return ErrUpgradeFailed
		}
		return markRolledBack(manager.Root, state)
	}
	if previousDigest == "" {
		return ErrUpgradeFailed
	}
	failed := filepath.Join(manager.Root, ".failed")
	_ = os.Remove(failed)
	if info, err := os.Lstat(manager.BinaryPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		if err := os.Rename(manager.BinaryPath, failed); err != nil {
			return ErrUpgradeFailed
		}
	}
	if err := os.Rename(previous, manager.BinaryPath); err != nil {
		return ErrUpgradeFailed
	}
	_ = os.Remove(failed)
	if err := syncDirectory(filepath.Dir(manager.BinaryPath)); err != nil {
		return ErrUpgradeFailed
	}
	return markRolledBack(manager.Root, state)
}

func markRolledBack(root string, state State) error {
	state.Status = "rolled_back"
	return writeState(root, state)
}

// digestFile returns the SHA-256 of a regular, non-empty file of at most
// MaxReleaseBytes, or "" for anything else. The file is opened once through a
// rooted no-follow, non-blocking descriptor and its type and size are proven
// with fstat on that same descriptor before it is hashed as a stream, so the
// digested bytes always belong to the entry that was checked.
func digestFile(path string) string {
	f, err := openUpdateFile(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxReleaseBytes {
		return ""
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, MaxReleaseBytes+1)); err != nil || n != info.Size() {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func removeRegular(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrUpgradeFailed
	}
	return os.Remove(path)
}
