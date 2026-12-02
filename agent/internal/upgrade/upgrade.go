// Package upgrade implements the Agent-side signed release staging boundary.
// It never accepts a command, URL or filesystem path from the wire: callers
// provide a fixed-size release stream and this package writes only beneath the
// preconfigured update root.
package upgrade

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
	SchemaV1        = "sentineledr-agent-release-v1"
	StateSchemaV2   = "sentineledr-agent-release-state-v2"
	MaxReleaseBytes = int64(128 << 20)
	maxVersionBytes = 64
	maxReleaseID    = 64
	stateFile       = "state.json"
	stagedFile      = "staged"
	previousFile    = "previous"
)

var ErrUpgradeFailed = errors.New("agent upgrade failed")

type Release struct {
	ID           string `json:"release_id"`
	Version      string `json:"target_version"`
	Architecture string `json:"architecture"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Signature    string `json:"signature"`
}

type State struct {
	Schema      string  `json:"schema"`
	JobID       string  `json:"job_id"`
	ClaimEpoch  int64   `json:"claim_epoch,omitempty"`
	Release     Release `json:"release"`
	FromVersion string  `json:"from_version"`
	Status      string  `json:"status"`
}

type Manager struct {
	Root          string
	BinaryPath    string
	PublicKeyPath string
	Architecture  string
	Version       string
}

func (m Manager) Stage(ctx context.Context, jobID string, claimEpoch int64, release Release, src io.Reader) error {
	if ctx == nil || src == nil || !validUUID(jobID) || claimEpoch <= 0 || m.validatePaths() != nil ||
		validateRelease(release, m.architecture()) != nil || !validVersion(m.Version) {
		return ErrUpgradeFailed
	}
	if err := requireSecureDirectory(m.Root); err != nil {
		return ErrUpgradeFailed
	}
	current, err := readState(m.Root)
	if err == nil {
		if current.JobID == jobID {
			if current.Schema == StateSchemaV2 && current.ClaimEpoch == claimEpoch &&
				sameRelease(current.Release, release) {
				return nil
			}
			return ErrUpgradeFailed
		}
		if current.Status == "pending" || current.Status == "switching" || current.Status == "booting" {
			return ErrUpgradeFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrUpgradeFailed
	}
	if err := removeRegular(filepath.Join(m.Root, stagedFile)); err != nil {
		return ErrUpgradeFailed
	}
	if err := removeRegular(filepath.Join(m.Root, previousFile)); err != nil {
		return ErrUpgradeFailed
	}

	key, err := readPublicKey(m.PublicKeyPath)
	if err != nil || !verifyRelease(key, release) {
		return ErrUpgradeFailed
	}
	tmp, err := os.OpenFile(filepath.Join(m.Root, ".staged.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrUpgradeFailed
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
		return ErrUpgradeFailed
	}
	if err := validateELF(tmpPath, release.Architecture); err != nil || os.Chmod(tmpPath, 0o700) != nil {
		return ErrUpgradeFailed
	}
	if err := replaceRegular(tmpPath, filepath.Join(m.Root, stagedFile)); err != nil {
		return ErrUpgradeFailed
	}
	state := State{Schema: StateSchemaV2, JobID: jobID, ClaimEpoch: claimEpoch,
		Release: release, FromVersion: m.Version, Status: "pending"}
	if err := writeState(m.Root, state); err != nil {
		_ = os.Remove(filepath.Join(m.Root, stagedFile))
		return ErrUpgradeFailed
	}
	ok = true
	return nil
}

func (m Manager) StateFor(jobID string, claimEpoch int64) (State, bool) {
	if !validUUID(jobID) || claimEpoch <= 0 || m.validatePaths() != nil {
		return State{}, false
	}
	state, err := readState(m.Root)
	if err != nil || state.JobID != jobID || state.Schema != StateSchemaV2 ||
		state.ClaimEpoch != claimEpoch || validateState(state) != nil {
		return State{}, false
	}
	return state, true
}

func (m Manager) hasLegacyState(jobID string, release Release) bool {
	state, err := readState(m.Root)
	return err == nil && state.Schema == SchemaV1 && state.ClaimEpoch == 0 &&
		state.JobID == jobID && sameRelease(state.Release, release)
}

func (m Manager) architecture() string {
	if m.Architecture != "" {
		return m.Architecture
	}
	return runtime.GOARCH
}

func (m Manager) validatePaths() error {
	if !safeAbsolute(m.Root) || !safeAbsolute(m.BinaryPath) || !safeAbsolute(m.PublicKeyPath) {
		return ErrUpgradeFailed
	}
	return nil
}

func SignMessage(release Release) ([]byte, error) {
	if validateReleaseIdentity(release, release.Architecture) != nil {
		return nil, ErrUpgradeFailed
	}
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d\n", SchemaV1, release.ID,
		release.Version, release.Architecture, release.SHA256, release.Size)), nil
}

func verifyRelease(key ed25519.PublicKey, release Release) bool {
	message, err := SignMessage(release)
	if err != nil {
		return false
	}
	sig, err := base64.RawStdEncoding.DecodeString(release.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, message, sig)
}

// maxPublicKeyBytes bounds the release trust anchor. The installed key is a
// single "schema base64" line of well under 100 bytes.
const maxPublicKeyBytes = 256

// trustedKeyOwnerUID is the only owner accepted for the release trust anchor.
// The key decides which binaries the root-run Agent stages and the root-run
// update helper swaps in, so production requires root ownership. Tests that
// run as an unprivileged user substitute their own euid.
var trustedKeyOwnerUID uint32

func readPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := readTrustAnchor(path, trustedKeyOwnerUID)
	if err != nil {
		return nil, ErrUpgradeFailed
	}
	return parsePublicKey(b)
}

func parsePublicKey(b []byte) (ed25519.PublicKey, error) {
	fields := strings.Fields(string(b))
	if len(fields) != 2 || fields[0] != SchemaV1 {
		return nil, ErrUpgradeFailed
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrUpgradeFailed
	}
	return ed25519.PublicKey(key), nil
}

func validateRelease(r Release, architecture string) error {
	if validateReleaseIdentity(r, architecture) != nil {
		return ErrUpgradeFailed
	}
	sig, err := base64.RawStdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrUpgradeFailed
	}
	return nil
}

func validateReleaseIdentity(r Release, architecture string) error {
	if !validIdentifier(r.ID, maxReleaseID) || !validVersion(r.Version) ||
		(r.Architecture != "amd64" && r.Architecture != "arm64") || r.Architecture != architecture ||
		len(r.SHA256) != sha256.Size*2 || r.SHA256 != strings.ToLower(r.SHA256) ||
		r.Size <= 0 || r.Size > MaxReleaseBytes {
		return ErrUpgradeFailed
	}
	if _, err := hex.DecodeString(r.SHA256); err != nil {
		return ErrUpgradeFailed
	}
	return nil
}

func validateState(s State) error {
	if !validUUID(s.JobID) || !validVersion(s.FromVersion) ||
		validateRelease(s.Release, s.Release.Architecture) != nil {
		return ErrUpgradeFailed
	}
	if (s.Schema == SchemaV1 && s.ClaimEpoch != 0) ||
		(s.Schema == StateSchemaV2 && s.ClaimEpoch <= 0) ||
		(s.Schema != SchemaV1 && s.Schema != StateSchemaV2) {
		return ErrUpgradeFailed
	}
	switch s.Status {
	case "pending", "switching", "booting", "cancelled_before_switch", "succeeded", "rolled_back":
		return nil
	default:
		return ErrUpgradeFailed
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
		return ErrUpgradeFailed
	}
	return nil
}

func replaceRegular(from, to string) error {
	if info, err := os.Lstat(to); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return ErrUpgradeFailed
		}
		if err := os.Remove(to); err != nil {
			return ErrUpgradeFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrUpgradeFailed
	}
	return os.Rename(from, to)
}

// maxStateBytes bounds the durable transaction state file.
const maxStateBytes = 8 << 10

// readState reads the transaction state through one rooted, no-follow,
// non-blocking handle. Regularity and the size bound are proven with fstat on
// that handle before any byte is read, and the read is limited to one byte
// past the bound, so neither a FIFO nor an oversized file can stall the caller
// or be buffered. A missing state file is still reported as os.ErrNotExist and
// every other failure as ErrUpgradeFailed.
func readState(root string) (State, error) {
	f, err := openUpdateFile(filepath.Join(root, stateFile))
	if err != nil {
		return State{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStateBytes {
		return State{}, ErrUpgradeFailed
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil || len(b) > maxStateBytes || int64(len(b)) != info.Size() {
		return State{}, ErrUpgradeFailed
	}
	return parseState(b)
}

func parseState(b []byte) (State, error) {
	if len(b) == 0 || len(b) > 8<<10 {
		return State{}, ErrUpgradeFailed
	}
	var state State
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil || validateState(state) != nil {
		return State{}, ErrUpgradeFailed
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return State{}, ErrUpgradeFailed
	}
	return state, nil
}

func writeState(root string, state State) error {
	if validateState(state) != nil {
		return ErrUpgradeFailed
	}
	b, err := json.Marshal(state)
	if err != nil {
		return ErrUpgradeFailed
	}
	tmp := filepath.Join(root, ".state.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrUpgradeFailed
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil || f.Sync() != nil || f.Close() != nil {
		return ErrUpgradeFailed
	}
	if err := replaceRegular(tmp, filepath.Join(root, stateFile)); err != nil {
		return ErrUpgradeFailed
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
		return ErrUpgradeFailed
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return ErrUpgradeFailed
	}
	want := elf.EM_X86_64
	if architecture == "arm64" {
		want = elf.EM_AARCH64
	}
	if f.Machine != want {
		return ErrUpgradeFailed
	}
	return nil
}
