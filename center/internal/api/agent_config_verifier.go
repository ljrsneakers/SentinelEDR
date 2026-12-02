package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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

const agentConfigSchema = "sentineledr-agent-config-v1"

var errAgentConfigVerification = errors.New("agent config verification failed")

type AgentConfigVerifier struct {
	directory     string
	directoryInfo os.FileInfo
	publicKey     ed25519.PublicKey
}

func NewAgentConfigVerifier(directory, publicKeyPath string) (*AgentConfigVerifier, error) {
	directory = filepath.Clean(directory)
	publicKeyPath = filepath.Clean(publicKeyPath)
	if !safeFixedPath(directory) || !safeFixedPath(publicKeyPath) {
		return nil, errAgentConfigVerification
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errAgentConfigVerification
	}
	key, err := readAgentConfigPublicKey(publicKeyPath)
	if err != nil {
		return nil, errAgentConfigVerification
	}
	return &AgentConfigVerifier{directory: directory, directoryInfo: info, publicKey: key}, nil
}

func (v *AgentConfigVerifier) Verify(ctx context.Context, bundle storage.AgentConfigBundle) error {
	if v == nil || ctx == nil || len(v.publicKey) != ed25519.PublicKeySize || storage.ValidateAgentConfig(bundle) != nil {
		return errAgentConfigVerification
	}
	info, err := os.Lstat(v.directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		v.directoryInfo == nil || !os.SameFile(v.directoryInfo, info) {
		return errAgentConfigVerification
	}
	path := filepath.Join(v.directory, bundle.SHA256+".yaml")
	if filepath.Dir(path) != v.directory || filepath.Base(path) != bundle.SHA256+".yaml" {
		return errAgentConfigVerification
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() != bundle.Size {
		return errAgentConfigVerification
	}
	f, err := os.Open(path)
	if err != nil {
		return errAgentConfigVerification
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != bundle.Size {
		return errAgentConfigVerification
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(&contextReader{ctx: ctx, reader: f}, bundle.Size+1))
	if err != nil || written != bundle.Size || ctx.Err() != nil || hex.EncodeToString(hash.Sum(nil)) != bundle.SHA256 {
		return errAgentConfigVerification
	}
	signature, err := base64.RawStdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(v.publicKey, agentConfigMessage(bundle), signature) {
		return errAgentConfigVerification
	}
	return nil
}

func agentConfigMessage(bundle storage.AgentConfigBundle) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%d\n%s\n%d\n", agentConfigSchema,
		bundle.ID, bundle.Revision, bundle.SHA256, bundle.Size))
}

func readAgentConfigPublicKey(path string) (ed25519.PublicKey, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() > 256 {
		return nil, errAgentConfigVerification
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errAgentConfigVerification
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() > 256 {
		return nil, errAgentConfigVerification
	}
	body, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || len(body) > 256 {
		return nil, errAgentConfigVerification
	}
	fields := strings.Fields(string(body))
	if len(fields) != 2 || fields[0] != agentConfigSchema {
		return nil, errAgentConfigVerification
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errAgentConfigVerification
	}
	return ed25519.PublicKey(key), nil
}
