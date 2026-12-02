// Command release-tool is an offline Ed25519 key and manifest utility. The
// private key is never accepted as an environment variable or command value;
// only a local file path is accepted, and no key/signature bytes are printed.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/sentineledr/agent/internal/toolupgrade"
	"github.com/sentineledr/agent/internal/upgrade"
)

const (
	privateSchema = "sentineledr-agent-release-private-v1"
	// maxPrivateKeyBytes bounds the private key file; a valid key line is
	// well under it.
	maxPrivateKeyBytes = 256
)

// beforeOutputCommit runs after an output's temporary file is fully written,
// synced and closed and before it is committed under its final name. It is a
// test seam for exercising the commit window; production keeps the no-op.
var beforeOutputCommit = func(string) error { return nil }

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "sign-maintenance":
		signMaintenance(os.Args[2:])
	default:
		fail()
	}
}

func signMaintenance(args []string) {
	fs := flag.NewFlagSet("sign-maintenance", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	privatePath := fs.String("private", "", "private key")
	binaryPath := fs.String("binary", "", "quarantinekeyctl binary")
	outPath := fs.String("out", "", "manifest output")
	id := fs.String("release-id", "", "release identity")
	version := fs.String("version", "", "target version")
	arch := fs.String("arch", "", "target architecture")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !safeInput(*privatePath) || !safeInput(*binaryPath) || !safeOutput(*outPath) {
		fail()
	}
	priv := readPrivate(*privatePath)
	if priv == nil {
		fail()
	}
	f, err := os.Open(*binaryPath)
	if err != nil {
		fail()
	}
	h := sha256.New()
	size, copyErr := io.Copy(h, io.LimitReader(f, toolupgrade.MaxReleaseBytes+1))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || size <= 0 || size > toolupgrade.MaxReleaseBytes {
		fail()
	}
	release := toolupgrade.Release{ID: *id, Version: *version, Tool: toolupgrade.ToolQuarantineKeyctl,
		Architecture: *arch, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size}
	message, err := toolupgrade.SignMessage(release)
	if err != nil {
		fail()
	}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, message))
	body, err := json.Marshal(release)
	if err != nil || writeExclusive(*outPath, append(body, '\n'), 0o644) != nil {
		fail()
	}
	_, _ = os.Stdout.WriteString("maintenance release manifest created\n")
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	privatePath := fs.String("private", "", "private key output")
	publicPath := fs.String("public", "", "public key output")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !safeOutput(*privatePath) || !safeOutput(*publicPath) || *privatePath == *publicPath {
		fail()
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail()
	}
	privateText := privateSchema + " " + base64.RawStdEncoding.EncodeToString(priv) + "\n"
	publicText := upgrade.SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(pub) + "\n"
	if writeExclusive(*privatePath, []byte(privateText), 0o600) != nil {
		fail()
	}
	if writeExclusive(*publicPath, []byte(publicText), 0o644) != nil {
		_ = os.Remove(*privatePath)
		fail()
	}
	_, _ = os.Stdout.WriteString("release signing keypair created\n")
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	privatePath := fs.String("private", "", "private key")
	binaryPath := fs.String("binary", "", "Agent binary")
	outPath := fs.String("out", "", "manifest output")
	id := fs.String("release-id", "", "release identity")
	version := fs.String("version", "", "target version")
	arch := fs.String("arch", "", "target architecture")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !safeInput(*privatePath) || !safeInput(*binaryPath) || !safeOutput(*outPath) {
		fail()
	}
	priv := readPrivate(*privatePath)
	if priv == nil {
		fail()
	}
	f, err := os.Open(*binaryPath)
	if err != nil {
		fail()
	}
	h := sha256.New()
	size, copyErr := io.Copy(h, io.LimitReader(f, upgrade.MaxReleaseBytes+1))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || size <= 0 || size > upgrade.MaxReleaseBytes {
		fail()
	}
	release := upgrade.Release{ID: *id, Version: *version, Architecture: *arch,
		SHA256: hex.EncodeToString(h.Sum(nil)), Size: size}
	message, err := upgrade.SignMessage(release)
	if err != nil {
		fail()
	}
	release.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, message))
	body, err := json.Marshal(release)
	if err != nil || writeExclusive(*outPath, append(body, '\n'), 0o644) != nil {
		fail()
	}
	_, _ = os.Stdout.WriteString("release manifest created\n")
}

func readPrivate(path string) ed25519.PrivateKey {
	b, err := readRegular(path, maxPrivateKeyBytes, true)
	if err != nil {
		return nil
	}
	fields := splitFields(string(b))
	if len(fields) != 2 || fields[0] != privateSchema {
		return nil
	}
	decoded, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(decoded)
}

// readRegular returns the contents of a non-empty regular file of at most
// maximum bytes. Every check runs on the opened handle (see openInputFile),
// so a symlink, FIFO or oversized file swapped in after a path check cannot
// be read, and the read itself is capped. private additionally applies the
// platform's private key ownership and permission policy.
func readRegular(path string, maximum int, private bool) ([]byte, error) {
	f, info, err := openInputFile(path)
	if err != nil {
		return nil, upgrade.ErrUpgradeFailed
	}
	defer func() { _ = f.Close() }()
	if info.Size() <= 0 || info.Size() > int64(maximum) || (private && !privateKeyFileOK(info)) {
		return nil, upgrade.ErrUpgradeFailed
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(maximum)+1))
	if err != nil || len(b) == 0 || len(b) > maximum {
		return nil, upgrade.ErrUpgradeFailed
	}
	return b, nil
}

func splitFields(value string) []string {
	var fields []string
	start := -1
	for i, c := range []byte(value) {
		space := c == ' ' || c == '\t' || c == '\r' || c == '\n'
		if !space && start < 0 {
			start = i
		}
		if space && start >= 0 {
			fields = append(fields, value[start:i])
			start = -1
		}
	}
	if start >= 0 {
		fields = append(fields, value[start:])
	}
	return fields
}

func safeInput(path string) bool {
	return path != "" && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func safeOutput(path string) bool {
	return safeInput(path) && filepath.Base(path) != "." && filepath.Base(path) != string(filepath.Separator)
}

// writeExclusive creates path with body only if path does not already exist.
// The bytes are written, synced and closed under a random sibling name and
// then published with a no-replace commit (see commitNoReplace), so a failure
// or crash never leaves a partial file under the final name and an existing
// file is never replaced. Any failure removes the temporary file.
func writeExclusive(path string, body []byte, mode os.FileMode) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return upgrade.ErrUpgradeFailed
	}
	tempPath, err := siblingTempPath(path)
	if err != nil {
		return upgrade.ErrUpgradeFailed
	}
	f, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return upgrade.ErrUpgradeFailed
	}
	committed := false
	defer func() {
		_ = f.Close()
		if !committed {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := f.Write(body); err != nil || f.Sync() != nil || f.Close() != nil {
		return upgrade.ErrUpgradeFailed
	}
	if beforeOutputCommit(tempPath) != nil || commitNoReplace(tempPath, path) != nil {
		return upgrade.ErrUpgradeFailed
	}
	committed = true
	return nil
}

// siblingTempPath returns an unpredictable temporary name in path's
// directory, so the final commit is a same-directory rename.
func siblingTempPath(path string) (string, error) {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), ".sentineledr-tmp-"+hex.EncodeToString(suffix[:])), nil
}

func fail() {
	_, _ = os.Stderr.WriteString("SentinelEDR release operation failed\n")
	os.Exit(1)
}
