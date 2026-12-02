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

	"github.com/sentineledr/center/internal/storage"
)

const maintenanceReleaseSchema = "sentineledr-agent-maintenance-release-v1"

var errMaintenanceReleaseVerification = errors.New("maintenance release verification failed")

// MaintenanceReleaseVerifier verifies the fixed quarantinekeyctl artifact in
// the local release catalog. It does not accept a URL, destination path, or
// caller-selected tool identity.
type MaintenanceReleaseVerifier struct {
	directory     string
	directoryInfo os.FileInfo
	publicKey     ed25519.PublicKey
}

func NewMaintenanceReleaseVerifier(directory, publicKeyPath string) (*MaintenanceReleaseVerifier, error) {
	directory = filepath.Clean(directory)
	publicKeyPath = filepath.Clean(publicKeyPath)
	if !safeFixedPath(directory) || !safeFixedPath(publicKeyPath) {
		return nil, errMaintenanceReleaseVerification
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errMaintenanceReleaseVerification
	}
	key, err := readAgentReleasePublicKey(publicKeyPath)
	if err != nil {
		return nil, errMaintenanceReleaseVerification
	}
	return &MaintenanceReleaseVerifier{directory: directory, directoryInfo: info, publicKey: key}, nil
}

func (v *MaintenanceReleaseVerifier) Verify(ctx context.Context, release storage.MaintenanceRelease) error {
	if v == nil || ctx == nil || len(v.publicKey) != ed25519.PublicKeySize ||
		storage.ValidateMaintenanceRelease(release) != nil ||
		release.Tool != storage.MaintenanceToolQuarantineKeyctl {
		return errMaintenanceReleaseVerification
	}
	directoryInfo, err := os.Lstat(v.directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 ||
		v.directoryInfo == nil || !os.SameFile(v.directoryInfo, directoryInfo) {
		return errMaintenanceReleaseVerification
	}
	path := filepath.Join(v.directory, release.SHA256+".bin")
	if filepath.Dir(path) != v.directory || filepath.Base(path) != release.SHA256+".bin" {
		return errMaintenanceReleaseVerification
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() != release.Size {
		return errMaintenanceReleaseVerification
	}
	f, err := os.Open(path)
	if err != nil {
		return errMaintenanceReleaseVerification
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != release.Size {
		return errMaintenanceReleaseVerification
	}

	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(&contextReader{ctx: ctx, reader: f}, release.Size+1))
	if err != nil || written != release.Size || ctx.Err() != nil || hex.EncodeToString(hash.Sum(nil)) != release.SHA256 {
		return errMaintenanceReleaseVerification
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errMaintenanceReleaseVerification
	}
	image, err := elf.NewFile(f)
	if err != nil {
		return errMaintenanceReleaseVerification
	}
	defer image.Close()
	wantMachine := elf.EM_X86_64
	if release.Architecture == "arm64" {
		wantMachine = elf.EM_AARCH64
	}
	if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != wantMachine {
		return errMaintenanceReleaseVerification
	}

	signature, err := base64.RawStdEncoding.DecodeString(release.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(v.publicKey, maintenanceReleaseMessage(release), signature) {
		return errMaintenanceReleaseVerification
	}
	return nil
}

func maintenanceReleaseMessage(release storage.MaintenanceRelease) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s\n%d\n", maintenanceReleaseSchema,
		release.ID, release.Version, release.Tool, release.Architecture, release.SHA256, release.Size))
}
