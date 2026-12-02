// Package configupdate implements signed, monotonic Agent configuration
// transactions. Wire input never selects a filesystem path or URL.
package configupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	coreconfig "github.com/sentineledr/agent/internal/core/config"
	"gopkg.in/yaml.v3"
)

const (
	SchemaV1       = "sentineledr-agent-config-v1"
	StateSchemaV2  = "sentineledr-agent-config-state-v2"
	MaxBundleBytes = int64(coreconfig.MaxManagedBytes)
	maxConfigID    = 64
	stateFile      = "state.json"
	artifactFile   = "artifact.yaml"
	candidateFile  = "candidate.yaml"
	previousFile   = "previous.yaml"
)

var ErrConfigUpdateFailed = errors.New("agent configuration update failed")

type Bundle struct {
	ID        string `json:"config_id"`
	Revision  int64  `json:"revision"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

type State struct {
	Schema          string `json:"schema"`
	JobID           string `json:"job_id"`
	ClaimEpoch      int64  `json:"claim_epoch,omitempty"`
	Bundle          Bundle `json:"bundle"`
	FromRevision    int64  `json:"from_revision"`
	BaseSHA256      string `json:"base_sha256"`
	CandidateSHA256 string `json:"candidate_sha256"`
	Status          string `json:"status"`
}

type Manager struct {
	Root          string
	ConfigPath    string
	PublicKeyPath string
}

func SignMessage(bundle Bundle) ([]byte, error) {
	if validateBundleIdentity(bundle) != nil {
		return nil, ErrConfigUpdateFailed
	}
	return []byte(fmt.Sprintf("%s\n%s\n%d\n%s\n%d\n", SchemaV1, bundle.ID,
		bundle.Revision, bundle.SHA256, bundle.Size)), nil
}

func (m Manager) Stage(ctx context.Context, jobID string, claimEpoch int64, bundle Bundle, src io.Reader) error {
	if ctx == nil || src == nil || !validUUID(jobID) || claimEpoch <= 0 ||
		m.validatePaths() != nil || validateBundle(bundle) != nil ||
		requireSecureDirectory(m.Root) != nil {
		return ErrConfigUpdateFailed
	}
	fromRevision := int64(0)
	currentState, stateErr := readState(m.Root)
	if stateErr == nil {
		if currentState.JobID == jobID {
			if currentState.Schema == StateSchemaV2 && currentState.ClaimEpoch == claimEpoch &&
				sameBundle(currentState.Bundle, bundle) {
				return nil
			}
			return ErrConfigUpdateFailed
		}
		if currentState.Status == "pending" || currentState.Status == "switching" || currentState.Status == "booting" ||
			bundle.Revision <= currentState.Bundle.Revision {
			return ErrConfigUpdateFailed
		}
		if currentState.Status == "succeeded" {
			fromRevision = currentState.Bundle.Revision
		} else {
			fromRevision = currentState.FromRevision
		}
	} else if !errors.Is(stateErr, os.ErrNotExist) {
		return ErrConfigUpdateFailed
	}
	if removeRegular(filepath.Join(m.Root, artifactFile)) != nil ||
		removeRegular(filepath.Join(m.Root, candidateFile)) != nil ||
		removeRegular(filepath.Join(m.Root, previousFile)) != nil {
		return ErrConfigUpdateFailed
	}

	key, err := readPublicKey(m.PublicKeyPath)
	if err != nil || !verifyBundle(key, bundle) {
		return ErrConfigUpdateFailed
	}
	artifactPath := filepath.Join(m.Root, artifactFile)
	if err := writeStreamExclusive(ctx, artifactPath, src, bundle.Size, bundle.SHA256); err != nil {
		return ErrConfigUpdateFailed
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(artifactPath)
			_ = os.Remove(filepath.Join(m.Root, candidateFile))
		}
	}()
	body, err := readRegular(artifactPath, int(MaxBundleBytes))
	if err != nil {
		return ErrConfigUpdateFailed
	}
	current, err := coreconfig.Load(m.ConfigPath)
	if err != nil {
		return ErrConfigUpdateFailed
	}
	next, revision, err := coreconfig.ParseManaged(body, current)
	if err != nil || revision != bundle.Revision {
		return ErrConfigUpdateFailed
	}
	candidate, err := yaml.Marshal(next)
	if err != nil || len(candidate) == 0 || len(candidate) > coreconfig.MaxManagedBytes {
		return ErrConfigUpdateFailed
	}
	baseBody, err := readRegular(m.ConfigPath, coreconfig.MaxManagedBytes)
	if err != nil {
		return ErrConfigUpdateFailed
	}
	candidatePath := filepath.Join(m.Root, candidateFile)
	if err := writeBytesExclusive(candidatePath, candidate, 0o600); err != nil {
		return ErrConfigUpdateFailed
	}
	state := State{Schema: StateSchemaV2, JobID: jobID, ClaimEpoch: claimEpoch,
		Bundle: bundle, FromRevision: fromRevision,
		BaseSHA256: digestBytes(baseBody), CandidateSHA256: digestBytes(candidate), Status: "pending"}
	if err := writeState(m.Root, state); err != nil {
		return ErrConfigUpdateFailed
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

func (m Manager) hasLegacyState(jobID string, bundle Bundle) bool {
	state, err := readState(m.Root)
	return err == nil && state.Schema == SchemaV1 && state.ClaimEpoch == 0 &&
		state.JobID == jobID && sameBundle(state.Bundle, bundle)
}

func (m Manager) validatePaths() error {
	if !safeAbsolute(m.Root) || !safeAbsolute(m.ConfigPath) || !safeAbsolute(m.PublicKeyPath) {
		return ErrConfigUpdateFailed
	}
	return nil
}

func validateBundle(bundle Bundle) error {
	if validateBundleIdentity(bundle) != nil {
		return ErrConfigUpdateFailed
	}
	signature, err := base64.RawStdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrConfigUpdateFailed
	}
	return nil
}

func validateBundleIdentity(bundle Bundle) error {
	if !validIdentifier(bundle.ID, maxConfigID) || bundle.Revision <= 0 ||
		bundle.Revision > coreconfig.MaxManagedRevision || len(bundle.SHA256) != sha256.Size*2 ||
		bundle.SHA256 != strings.ToLower(bundle.SHA256) || bundle.Size <= 0 || bundle.Size > MaxBundleBytes {
		return ErrConfigUpdateFailed
	}
	if _, err := hex.DecodeString(bundle.SHA256); err != nil {
		return ErrConfigUpdateFailed
	}
	return nil
}

func verifyBundle(key ed25519.PublicKey, bundle Bundle) bool {
	message, err := SignMessage(bundle)
	if err != nil {
		return false
	}
	signature, err := base64.RawStdEncoding.DecodeString(bundle.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize && ed25519.Verify(key, message, signature)
}

// maxPublicKeyBytes bounds the configuration trust anchor. The installed key is
// a single "schema base64" line of well under 100 bytes.
const maxPublicKeyBytes = 256

// trustedKeyOwnerUID is the only owner accepted for the configuration trust
// anchor. The key decides which managed configuration the root-run Agent
// stages and the root-run update helper swaps in, so production requires the
// root-owned file the installer writes. Tests that run as an unprivileged user
// substitute their own euid.
var trustedKeyOwnerUID uint32

func readPublicKey(path string) (ed25519.PublicKey, error) {
	body, err := readTrustAnchor(path, trustedKeyOwnerUID)
	if err != nil {
		return nil, ErrConfigUpdateFailed
	}
	fields := strings.Fields(string(body))
	if len(fields) != 2 || fields[0] != SchemaV1 {
		return nil, ErrConfigUpdateFailed
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrConfigUpdateFailed
	}
	return ed25519.PublicKey(key), nil
}

func validateState(state State) error {
	if !validUUID(state.JobID) || validateBundle(state.Bundle) != nil ||
		state.FromRevision < 0 || state.FromRevision >= state.Bundle.Revision ||
		!validDigest(state.BaseSHA256) || !validDigest(state.CandidateSHA256) {
		return ErrConfigUpdateFailed
	}
	if (state.Schema == SchemaV1 && state.ClaimEpoch != 0) ||
		(state.Schema == StateSchemaV2 && state.ClaimEpoch <= 0) ||
		(state.Schema != SchemaV1 && state.Schema != StateSchemaV2) {
		return ErrConfigUpdateFailed
	}
	switch state.Status {
	case "pending", "switching", "booting", "succeeded", "rolled_back":
		return nil
	default:
		return ErrConfigUpdateFailed
	}
}

func readState(root string) (State, error) {
	body, err := readRegular(filepath.Join(root, stateFile), 8<<10)
	if err != nil {
		return State{}, err
	}
	var state State
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || validateState(state) != nil {
		return State{}, ErrConfigUpdateFailed
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return State{}, ErrConfigUpdateFailed
	}
	return state, nil
}

func writeState(root string, state State) error {
	if validateState(state) != nil {
		return ErrConfigUpdateFailed
	}
	body, err := json.Marshal(state)
	if err != nil {
		return ErrConfigUpdateFailed
	}
	tmp := filepath.Join(root, ".state.tmp")
	if err := writeBytesExclusive(tmp, body, 0o600); err != nil {
		return ErrConfigUpdateFailed
	}
	if err := replaceRegular(tmp, filepath.Join(root, stateFile)); err != nil {
		_ = os.Remove(tmp)
		return ErrConfigUpdateFailed
	}
	return syncDirectory(root)
}

func writeStreamExclusive(ctx context.Context, path string, src io.Reader, size int64, digest string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrConfigUpdateFailed
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(f, hash), io.LimitReader(src, size+1))
	if copyErr != nil || written != size || written > MaxBundleBytes || ctx.Err() != nil ||
		hex.EncodeToString(hash.Sum(nil)) != digest || f.Sync() != nil || f.Close() != nil {
		return ErrConfigUpdateFailed
	}
	ok = true
	return nil
}

func writeBytesExclusive(path string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return ErrConfigUpdateFailed
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(body); err != nil || f.Sync() != nil || f.Close() != nil {
		return ErrConfigUpdateFailed
	}
	ok = true
	return nil
}

func readRegular(path string, maximum int) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() <= 0 || info.Size() > int64(maximum) {
		return nil, ErrConfigUpdateFailed
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrConfigUpdateFailed
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(maximum)+1))
	if err != nil || len(body) == 0 || len(body) > maximum {
		return nil, ErrConfigUpdateFailed
	}
	return body, nil
}

func digestFile(path string, maximum int) string {
	body, err := readRegular(path, maximum)
	if err != nil {
		return ""
	}
	return digestBytes(body)
}

func digestBytes(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func sameBundle(a, b Bundle) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

func validIdentifier(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && utf8.ValidString(value) &&
		!strings.ContainsAny(value, "\x00\r\n")
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func safeAbsolute(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value && value != string(filepath.Separator)
}

func requireSecureDirectory(value string) error {
	info, err := os.Lstat(value)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return ErrConfigUpdateFailed
	}
	return nil
}

func replaceRegular(from, to string) error {
	if info, err := os.Lstat(to); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || os.Remove(to) != nil {
			return ErrConfigUpdateFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrConfigUpdateFailed
	}
	return os.Rename(from, to)
}

func removeRegular(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrConfigUpdateFailed
	}
	return os.Remove(path)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
