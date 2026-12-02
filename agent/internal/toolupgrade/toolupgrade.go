// Package toolupgrade implements the signed, fixed-target maintenance-tool
// replacement boundary. It intentionally supports only quarantinekeyctl and
// never accepts a destination path, command, URL, or arbitrary tool name from
// a remote command.
package toolupgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const (
	SchemaV1             = "sentineledr-agent-maintenance-release-v1"
	PublicKeySchemaV1    = "sentineledr-agent-release-v1"
	ToolQuarantineKeyctl = "quarantinekeyctl"
	MaxReleaseBytes      = int64(128 << 20)
	maxVersionBytes      = 64
	maxReleaseID         = 64
	stateFile            = "state.json"
	stagedFile           = "staged"
	previousFile         = "previous"
)

var ErrToolUpgradeFailed = errors.New("agent maintenance tool upgrade failed")

type Release struct {
	ID           string `json:"release_id"`
	Version      string `json:"target_version"`
	Tool         string `json:"tool"`
	Architecture string `json:"architecture"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Signature    string `json:"signature"`
}

type State struct {
	Schema      string  `json:"schema"`
	JobID       string  `json:"job_id"`
	Release     Release `json:"release"`
	FromVersion string  `json:"from_version"`
	Status      string  `json:"status"`
}

type Manager struct {
	Root          string
	ToolPath      string
	PublicKeyPath string
	Architecture  string
	Version       string
}

func (m Manager) Stage(ctx context.Context, jobID string, release Release, src io.Reader) error {
	if ctx == nil || src == nil || !validUUID(jobID) || m.validatePaths() != nil ||
		validateRelease(release, m.architecture()) != nil || !validVersion(m.Version) {
		return ErrToolUpgradeFailed
	}
	if err := requireSecureDirectory(m.Root); err != nil {
		return ErrToolUpgradeFailed
	}
	current, err := readState(m.Root)
	if err == nil {
		if current.JobID == jobID {
			if sameRelease(current.Release, release) {
				return nil
			}
			return ErrToolUpgradeFailed
		}
		if current.Status == "pending" || current.Status == "switching" || current.Status == "activated" {
			return ErrToolUpgradeFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrToolUpgradeFailed
	}
	if err := removeRegular(filepath.Join(m.Root, stagedFile)); err != nil {
		return ErrToolUpgradeFailed
	}
	if err := removeRegular(filepath.Join(m.Root, previousFile)); err != nil {
		return ErrToolUpgradeFailed
	}

	key, err := readPublicKey(m.PublicKeyPath)
	if err != nil || !verifyRelease(key, release) {
		return ErrToolUpgradeFailed
	}
	tmp, err := os.OpenFile(filepath.Join(m.Root, ".staged.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(src, release.Size+1))
	if copyErr != nil || written != release.Size || written > MaxReleaseBytes || ctx.Err() != nil ||
		hex.EncodeToString(h.Sum(nil)) != release.SHA256 || tmp.Sync() != nil || tmp.Close() != nil {
		return ErrToolUpgradeFailed
	}
	if err := validateELF(tmpPath, release.Architecture); err != nil || os.Chmod(tmpPath, 0o700) != nil {
		return ErrToolUpgradeFailed
	}
	if err := replaceRegular(tmpPath, filepath.Join(m.Root, stagedFile)); err != nil {
		return ErrToolUpgradeFailed
	}
	state := State{Schema: SchemaV1, JobID: jobID, Release: release, FromVersion: m.Version, Status: "pending"}
	if err := writeState(m.Root, state); err != nil {
		_ = os.Remove(filepath.Join(m.Root, stagedFile))
		return ErrToolUpgradeFailed
	}
	ok = true
	return nil
}

func (m Manager) StateFor(jobID string) (State, bool) {
	if !validUUID(jobID) || m.validatePaths() != nil {
		return State{}, false
	}
	state, err := readState(m.Root)
	if err != nil || state.JobID != jobID || validateState(state) != nil {
		return State{}, false
	}
	return state, true
}

// Prepare activates a staged, signed candidate. If a crash interrupted the
// switching phase, it restores the exact previous executable first.
func Prepare(root, toolPath, publicKeyPath string) error {
	manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrToolUpgradeFailed
	}
	state, err := readState(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrToolUpgradeFailed
	}
	switch state.Status {
	case "pending":
		return switchCandidate(manager, state)
	case "switching":
		return rollbackCandidate(manager, state)
	case "activated", "succeeded", "rolled_back":
		return nil
	default:
		return ErrToolUpgradeFailed
	}
}

// Commit retires the single known-good copy only after the caller has
// independently validated the activated CLI. It is deliberately not tied to
// the Agent daemon's READY signal because that signal cannot prove CLI health.
func Commit(root, toolPath, publicKeyPath string) error {
	manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrToolUpgradeFailed
	}
	state, err := readState(root)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	if state.Status == "succeeded" {
		if err := removeRegular(filepath.Join(root, previousFile)); err != nil {
			return ErrToolUpgradeFailed
		}
		return syncDirectory(filepath.Dir(toolPath))
	}
	if state.Status != "activated" || digestFile(toolPath) != state.Release.SHA256 {
		return ErrToolUpgradeFailed
	}
	state.Status = "succeeded"
	if err := writeState(root, state); err != nil {
		return ErrToolUpgradeFailed
	}
	if err := removeRegular(filepath.Join(root, previousFile)); err != nil {
		return ErrToolUpgradeFailed
	}
	return syncDirectory(filepath.Dir(toolPath))
}

func (m Manager) Prepare() error {
	return Prepare(m.Root, m.ToolPath, m.PublicKeyPath)
}

func (m Manager) Commit() error {
	return Commit(m.Root, m.ToolPath, m.PublicKeyPath)
}

func (m Manager) Rollback() error {
	return Rollback(m.Root, m.ToolPath, m.PublicKeyPath)
}

// Rollback explicitly restores the known-good tool. Pending candidates can be
// retired without touching the installed executable.
func Rollback(root, toolPath, publicKeyPath string) error {
	manager := Manager{Root: root, ToolPath: toolPath, PublicKeyPath: publicKeyPath}
	if manager.validatePaths() != nil || requireSecureDirectory(root) != nil {
		return ErrToolUpgradeFailed
	}
	state, err := readState(root)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	switch state.Status {
	case "pending":
		if err := removeRegular(filepath.Join(root, stagedFile)); err != nil {
			return ErrToolUpgradeFailed
		}
		return markRolledBack(root, state)
	case "switching", "activated":
		return rollbackCandidate(manager, state)
	case "rolled_back":
		return nil
	default:
		return ErrToolUpgradeFailed
	}
}

func SignMessage(release Release) ([]byte, error) {
	if validateReleaseIdentity(release, release.Architecture) != nil {
		return nil, ErrToolUpgradeFailed
	}
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s\n%d\n", SchemaV1, release.ID,
		release.Version, release.Tool, release.Architecture, release.SHA256, release.Size)), nil
}

func (m Manager) architecture() string {
	if m.Architecture != "" {
		return m.Architecture
	}
	return runtime.GOARCH
}

func (m Manager) validatePaths() error {
	if !safeAbsolute(m.Root) || !safeAbsolute(m.ToolPath) || !safeAbsolute(m.PublicKeyPath) {
		return ErrToolUpgradeFailed
	}
	return nil
}

func switchCandidate(manager Manager, state State) error {
	staged := filepath.Join(manager.Root, stagedFile)
	previous := filepath.Join(manager.Root, previousFile)
	if digestFile(staged) != state.Release.SHA256 || digestFile(manager.ToolPath) == "" {
		return ErrToolUpgradeFailed
	}
	key, err := readPublicKey(manager.PublicKeyPath)
	if err != nil || !verifyRelease(key, state.Release) {
		return ErrToolUpgradeFailed
	}
	state.Status = "switching"
	if err := writeState(manager.Root, state); err != nil {
		return ErrToolUpgradeFailed
	}
	if err := os.Rename(manager.ToolPath, previous); err != nil {
		return markRolledBack(manager.Root, state)
	}
	if err := os.Rename(staged, manager.ToolPath); err != nil {
		if restoreErr := os.Rename(previous, manager.ToolPath); restoreErr != nil {
			return ErrToolUpgradeFailed
		}
		return markRolledBack(manager.Root, state)
	}
	if err := syncDirectory(filepath.Dir(manager.ToolPath)); err != nil {
		return ErrToolUpgradeFailed
	}
	state.Status = "activated"
	return writeState(manager.Root, state)
}

func rollbackCandidate(manager Manager, state State) error {
	previous := filepath.Join(manager.Root, previousFile)
	previousDigest := digestFile(previous)
	currentDigest := digestFile(manager.ToolPath)
	if state.Status == "switching" && previousDigest == "" && currentDigest != "" {
		if err := removeRegular(filepath.Join(manager.Root, stagedFile)); err != nil {
			return ErrToolUpgradeFailed
		}
		return markRolledBack(manager.Root, state)
	}
	if previousDigest == "" {
		return ErrToolUpgradeFailed
	}
	failed := filepath.Join(manager.Root, ".failed")
	_ = os.Remove(failed)
	if info, err := os.Lstat(manager.ToolPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		if err := os.Rename(manager.ToolPath, failed); err != nil {
			return ErrToolUpgradeFailed
		}
	}
	if err := os.Rename(previous, manager.ToolPath); err != nil {
		return ErrToolUpgradeFailed
	}
	_ = os.Remove(failed)
	if err := syncDirectory(filepath.Dir(manager.ToolPath)); err != nil {
		return ErrToolUpgradeFailed
	}
	return markRolledBack(manager.Root, state)
}

func verifyRelease(key ed25519.PublicKey, release Release) bool {
	message, err := SignMessage(release)
	if err != nil {
		return false
	}
	sig, err := base64.RawStdEncoding.DecodeString(release.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, message, sig)
}

func readPublicKey(path string) (ed25519.PublicKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrToolUpgradeFailed
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 256 {
		return nil, ErrToolUpgradeFailed
	}
	fields := strings.Fields(string(b))
	if len(fields) != 2 || fields[0] != PublicKeySchemaV1 {
		return nil, ErrToolUpgradeFailed
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrToolUpgradeFailed
	}
	return ed25519.PublicKey(key), nil
}

func validateRelease(r Release, architecture string) error {
	if validateReleaseIdentity(r, architecture) != nil {
		return ErrToolUpgradeFailed
	}
	sig, err := base64.RawStdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrToolUpgradeFailed
	}
	return nil
}

func validateReleaseIdentity(r Release, architecture string) error {
	if !validIdentifier(r.ID, maxReleaseID) || !validVersion(r.Version) || r.Tool != ToolQuarantineKeyctl ||
		(r.Architecture != "amd64" && r.Architecture != "arm64") || r.Architecture != architecture ||
		len(r.SHA256) != sha256.Size*2 || r.SHA256 != strings.ToLower(r.SHA256) ||
		r.Size <= 0 || r.Size > MaxReleaseBytes {
		return ErrToolUpgradeFailed
	}
	if _, err := hex.DecodeString(r.SHA256); err != nil {
		return ErrToolUpgradeFailed
	}
	return nil
}

func validateState(s State) error {
	if s.Schema != SchemaV1 || !validUUID(s.JobID) || !validVersion(s.FromVersion) ||
		validateRelease(s.Release, s.Release.Architecture) != nil {
		return ErrToolUpgradeFailed
	}
	switch s.Status {
	case "pending", "switching", "activated", "succeeded", "rolled_back":
		return nil
	default:
		return ErrToolUpgradeFailed
	}
}

func validVersion(v string) bool {
	if !validIdentifier(v, maxVersionBytes) {
		return false
	}
	for _, c := range []byte(v) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("._+-", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func validIdentifier(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && !strings.ContainsAny(v, "\x00\r\n")
}

func validUUID(v string) bool {
	if len(v) != 36 || v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' {
		return false
	}
	for i, c := range []byte(v) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sameRelease(a, b Release) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

func safeAbsolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator)
}

func requireSecureDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return ErrToolUpgradeFailed
	}
	return nil
}

func replaceRegular(from, to string) error {
	if info, err := os.Lstat(to); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return ErrToolUpgradeFailed
		}
		if err := os.Remove(to); err != nil {
			return ErrToolUpgradeFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrToolUpgradeFailed
	}
	return os.Rename(from, to)
}

func readState(root string) (State, error) {
	b, err := os.ReadFile(filepath.Join(root, stateFile))
	if err != nil {
		return State{}, err
	}
	if len(b) > 8<<10 {
		return State{}, ErrToolUpgradeFailed
	}
	var state State
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil || validateState(state) != nil {
		return State{}, ErrToolUpgradeFailed
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return State{}, ErrToolUpgradeFailed
	}
	return state, nil
}

func writeState(root string, state State) error {
	if validateState(state) != nil {
		return ErrToolUpgradeFailed
	}
	b, err := json.Marshal(state)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	tmp := filepath.Join(root, ".state.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil || f.Sync() != nil || f.Close() != nil {
		return ErrToolUpgradeFailed
	}
	if err := replaceRegular(tmp, filepath.Join(root, stateFile)); err != nil {
		return ErrToolUpgradeFailed
	}
	ok = true
	return syncDirectory(root)
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func validateELF(path, architecture string) error {
	f, err := elf.Open(path)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return ErrToolUpgradeFailed
	}
	want := elf.EM_X86_64
	if architecture == "arm64" {
		want = elf.EM_AARCH64
	}
	if f.Machine != want {
		return ErrToolUpgradeFailed
	}
	return nil
}

func markRolledBack(root string, state State) error {
	state.Status = "rolled_back"
	return writeState(root, state)
}

func digestFile(path string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > MaxReleaseBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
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
		return ErrToolUpgradeFailed
	}
	return os.Remove(path)
}
