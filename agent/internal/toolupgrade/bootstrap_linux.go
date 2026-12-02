//go:build linux

package toolupgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const bootstrapManifestLimit = 4 << 10

func bootstrapPlatform(ctx context.Context, options BootstrapOptions, stopped BootstrapPrecondition,
	capability HealthChecker, health HealthChecker) error {
	if ctx == nil || stopped == nil || capability == nil || health == nil ||
		validateBootstrapOptions(options) != nil || os.Geteuid() != 0 || stopped.Check(ctx) != nil || ctx.Err() != nil {
		return ErrToolUpgradeFailed
	}
	if requireBootstrapExecutable(options.AgentBinaryPath) != nil {
		return ErrToolUpgradeFailed
	}
	if verifyAgentIdentity(options) != nil || capability.Check(ctx, options.AgentBinaryPath) != nil || ctx.Err() != nil {
		return ErrToolUpgradeFailed
	}
	if requireEmptyTransactionRoot(options.TransactionRoot) != nil {
		return ErrToolUpgradeFailed
	}

	release, err := readBootstrapManifest(options.StagingRoot, options.Architecture)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	if _, err := readBootstrapSecureFile(options.PublicKeyPath, 256, false); err != nil {
		return ErrToolUpgradeFailed
	}
	key, err := readPublicKey(options.PublicKeyPath)
	if err != nil || !verifyRelease(key, release) {
		return ErrToolUpgradeFailed
	}
	if installedBootstrapMatches(options.ToolPath, release, health, ctx) {
		return nil
	}
	if _, err := os.Lstat(options.ToolPath); !errors.Is(err, os.ErrNotExist) {
		return ErrToolUpgradeFailed
	}
	if err := installBootstrapCandidate(ctx, options, release, health); err != nil {
		return ErrToolUpgradeFailed
	}
	return nil
}

func validateBootstrapOptions(options BootstrapOptions) error {
	paths := []string{options.StagingRoot, options.TransactionRoot, options.ToolPath, options.PublicKeyPath,
		options.AgentBinaryPath, options.ClientCertPath, options.ClientKeyPath, options.CACertPath}
	for _, path := range paths {
		if !safeAbsolute(path) {
			return ErrToolUpgradeFailed
		}
	}
	if !validUUID(options.ExpectedAgentID) ||
		(options.Architecture != "amd64" && options.Architecture != "arm64") ||
		filepath.Base(options.ToolPath) != "security-agent-quarantinekeyctl" {
		return ErrToolUpgradeFailed
	}
	return nil
}

func verifyAgentIdentity(options BootstrapOptions) error {
	certPEM, err := readBootstrapSecureFile(options.ClientCertPath, 64<<10, false)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	keyPEM, err := readBootstrapSecureFile(options.ClientKeyPath, 64<<10, true)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	defer zeroBytes(keyPEM)
	caPEM, err := readBootstrapSecureFile(options.CACertPath, 256<<10, false)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return ErrToolUpgradeFailed
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.Subject.CommonName != options.ExpectedAgentID {
		return ErrToolUpgradeFailed
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return ErrToolUpgradeFailed
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrToolUpgradeFailed
	}
	return nil
}

func readBootstrapSecureFile(path string, limit int64, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > limit {
		return nil, ErrToolUpgradeFailed
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&0o022 != 0 ||
		(private && info.Mode().Perm()&0o077 != 0) {
		return nil, ErrToolUpgradeFailed
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrToolUpgradeFailed
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) {
		return nil, ErrToolUpgradeFailed
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(body)) != info.Size() {
		return nil, ErrToolUpgradeFailed
	}
	return body, nil
}

func requireBootstrapExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 ||
		info.Size() > MaxReleaseBytes || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o100 == 0 {
		return ErrToolUpgradeFailed
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return ErrToolUpgradeFailed
	}
	return nil
}

func readBootstrapManifest(root, architecture string) (Release, error) {
	if requireBootstrapDirectory(root) != nil {
		return Release{}, ErrToolUpgradeFailed
	}
	path := filepath.Join(root, BootstrapManifestFile)
	body, err := readBootstrapSecureFile(path, bootstrapManifestLimit, false)
	if err != nil {
		return Release{}, ErrToolUpgradeFailed
	}
	var release Release
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&release); err != nil || validateRelease(release, architecture) != nil {
		return Release{}, ErrToolUpgradeFailed
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Release{}, ErrToolUpgradeFailed
	}
	return release, nil
}

func requireBootstrapDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return ErrToolUpgradeFailed
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink < 2 {
		return ErrToolUpgradeFailed
	}
	return nil
}

func requireEmptyTransactionRoot(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if requireBootstrapDirectory(path) != nil {
		return ErrToolUpgradeFailed
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		return ErrToolUpgradeFailed
	}
	return nil
}

func installBootstrapCandidate(ctx context.Context, options BootstrapOptions, release Release, health HealthChecker) error {
	if requireBootstrapDirectory(options.StagingRoot) != nil || requireBootstrapDirectory(filepath.Dir(options.ToolPath)) != nil {
		return ErrToolUpgradeFailed
	}
	sourcePath := filepath.Join(options.StagingRoot, BootstrapCandidateFile)
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil || !sourceInfo.Mode().IsRegular() || sourceInfo.Mode()&os.ModeSymlink != 0 ||
		sourceInfo.Size() != release.Size || sourceInfo.Mode().Perm()&0o022 != 0 {
		return ErrToolUpgradeFailed
	}
	stat, ok := sourceInfo.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return ErrToolUpgradeFailed
	}
	source, err := os.OpenFile(sourcePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	defer source.Close()
	after, err := source.Stat()
	if err != nil || !os.SameFile(sourceInfo, after) {
		return ErrToolUpgradeFailed
	}

	parent := filepath.Dir(options.ToolPath)
	tempPath := filepath.Join(parent, ".quarantinekeyctl.bootstrap.tmp")
	temp, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	installed := false
	defer func() {
		_ = temp.Close()
		if !installed {
			_ = os.Remove(tempPath)
		}
	}()
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(source, release.Size+1))
	if copyErr != nil || written != release.Size || ctx.Err() != nil ||
		hex.EncodeToString(hash.Sum(nil)) != release.SHA256 || temp.Chmod(0o700) != nil ||
		temp.Sync() != nil || temp.Close() != nil || validateELF(tempPath, release.Architecture) != nil ||
		health.Check(ctx, tempPath) != nil {
		return ErrToolUpgradeFailed
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrToolUpgradeFailed
	}
	defer unix.Close(parentFD)
	if err := unix.Renameat2(parentFD, filepath.Base(tempPath), parentFD, filepath.Base(options.ToolPath), unix.RENAME_NOREPLACE); err != nil {
		return ErrToolUpgradeFailed
	}
	installed = true
	if err := unix.Fsync(parentFD); err != nil || health.Check(ctx, options.ToolPath) != nil {
		_ = unlinkBootstrapTarget(parentFD, options.ToolPath, release.SHA256)
		return ErrToolUpgradeFailed
	}
	return nil
}

func installedBootstrapMatches(path string, release Release, health HealthChecker, ctx context.Context) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1 && digestFile(path) == release.SHA256 &&
		health.Check(ctx, path) == nil
}

func unlinkBootstrapTarget(parentFD int, path, expectedDigest string) error {
	if digestFile(path) != expectedDigest {
		return ErrToolUpgradeFailed
	}
	if err := unix.Unlinkat(parentFD, filepath.Base(path), 0); err != nil {
		return ErrToolUpgradeFailed
	}
	return unix.Fsync(parentFD)
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
