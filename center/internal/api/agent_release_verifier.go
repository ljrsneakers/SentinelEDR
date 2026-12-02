package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentineledr/center/internal/storage"
)

const agentReleaseSchema = "sentineledr-agent-release-v1"

var errAgentReleaseVerification = errors.New("agent release verification failed")

// AgentReleaseVerifier verifies an operator-produced artifact from one fixed,
// local, read-only catalog. Neither the manifest nor the request can select a
// URL or filesystem path.
type AgentReleaseVerifier struct {
	directory     string
	directoryInfo os.FileInfo
	publicKey     ed25519.PublicKey
}

func NewAgentReleaseVerifier(directory, publicKeyPath string) (*AgentReleaseVerifier, error) {
	directory = filepath.Clean(directory)
	publicKeyPath = filepath.Clean(publicKeyPath)
	if !safeFixedPath(directory) || !safeFixedPath(publicKeyPath) {
		return nil, errAgentReleaseVerification
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errAgentReleaseVerification
	}
	key, err := readAgentReleasePublicKey(publicKeyPath)
	if err != nil {
		return nil, errAgentReleaseVerification
	}
	return &AgentReleaseVerifier{directory: directory, directoryInfo: info, publicKey: key}, nil
}

func (v *AgentReleaseVerifier) Verify(ctx context.Context, release storage.AgentRelease) error {
	if v == nil || ctx == nil || len(v.publicKey) != ed25519.PublicKeySize ||
		storage.ValidateAgentRelease(release) != nil {
		return errAgentReleaseVerification
	}
	directoryInfo, err := os.Lstat(v.directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 ||
		v.directoryInfo == nil || !os.SameFile(v.directoryInfo, directoryInfo) {
		return errAgentReleaseVerification
	}
	path := filepath.Join(v.directory, release.SHA256+".bin")
	if filepath.Dir(path) != v.directory || filepath.Base(path) != release.SHA256+".bin" {
		return errAgentReleaseVerification
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() != release.Size {
		return errAgentReleaseVerification
	}
	f, err := os.Open(path)
	if err != nil {
		return errAgentReleaseVerification
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != release.Size {
		return errAgentReleaseVerification
	}

	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(&contextReader{ctx: ctx, reader: f}, release.Size+1))
	if err != nil || written != release.Size || ctx.Err() != nil || hex.EncodeToString(hash.Sum(nil)) != release.SHA256 {
		return errAgentReleaseVerification
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errAgentReleaseVerification
	}
	image, err := elf.NewFile(f)
	if err != nil {
		return errAgentReleaseVerification
	}
	defer image.Close()
	wantMachine := elf.EM_X86_64
	if release.Architecture == "arm64" {
		wantMachine = elf.EM_AARCH64
	}
	if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != wantMachine {
		return errAgentReleaseVerification
	}

	signature, err := base64.RawStdEncoding.DecodeString(release.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(v.publicKey, agentReleaseMessage(release), signature) {
		return errAgentReleaseVerification
	}
	return nil
}

func agentReleaseMessage(release storage.AgentRelease) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d\n", agentReleaseSchema,
		release.ID, release.Version, release.Architecture, release.SHA256, release.Size))
}

func readAgentReleasePublicKey(path string) (ed25519.PublicKey, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() > 256 {
		return nil, errAgentReleaseVerification
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errAgentReleaseVerification
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() > 256 {
		return nil, errAgentReleaseVerification
	}
	body, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || len(body) > 256 {
		return nil, errAgentReleaseVerification
	}
	fields := strings.Fields(string(body))
	if len(fields) != 2 || fields[0] != agentReleaseSchema {
		return nil, errAgentReleaseVerification
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errAgentReleaseVerification
	}
	return ed25519.PublicKey(key), nil
}

func safeFixedPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Dir(path) != path
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(body []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	default:
		return r.reader.Read(body)
	}
}
