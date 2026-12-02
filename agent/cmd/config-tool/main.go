// Command config-tool is the offline signing utility for managed Agent
// configuration artifacts. It never prints key, signature or configuration
// bytes and refuses symlink inputs.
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

	"github.com/sentineledr/agent/internal/configupdate"
	coreconfig "github.com/sentineledr/agent/internal/core/config"
)

const (
	privateSchema = "sentineledr-agent-config-private-v1"
	// maxPrivateKeyBytes bounds the private key file; a valid key line is
	// well under it.
	maxPrivateKeyBytes = 256
	// maxFullConfigBytes bounds the full local configuration export reads.
	// The Agent's managed-update path already refuses a base configuration
	// larger than coreconfig.MaxManagedBytes (configupdate reads the current
	// config with that cap before staging), so a larger file could never be
	// the base of a signed managed update anyway.
	maxFullConfigBytes = coreconfig.MaxManagedBytes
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
	case "export":
		exportConfig(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	default:
		fail()
	}
}

func exportConfig(args []string) {
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "full local configuration")
	outPath := flags.String("out", "", "managed configuration output")
	revision := flags.Int64("revision", 0, "monotonic revision")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !safeInput(*configPath) || !safeOutput(*outPath) {
		fail()
	}
	current, err := loadFullConfig(*configPath)
	if err != nil {
		fail()
	}
	managed, err := coreconfig.BuildManaged(current, *revision)
	if err != nil {
		fail()
	}
	body, err := coreconfig.MarshalManaged(managed)
	if err != nil || writeExclusive(*outPath, body, 0o600) != nil {
		fail()
	}
	_, _ = os.Stdout.WriteString("managed configuration created\n")
}

func keygen(args []string) {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	privatePath := flags.String("private", "", "private key output")
	publicPath := flags.String("public", "", "public key output")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !safeOutput(*privatePath) ||
		!safeOutput(*publicPath) || *privatePath == *publicPath {
		fail()
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail()
	}
	privateBody := []byte(privateSchema + " " + base64.RawStdEncoding.EncodeToString(privateKey) + "\n")
	publicBody := []byte(configupdate.SchemaV1 + " " + base64.RawStdEncoding.EncodeToString(publicKey) + "\n")
	if writeExclusive(*privatePath, privateBody, 0o600) != nil {
		fail()
	}
	if writeExclusive(*publicPath, publicBody, 0o644) != nil {
		_ = os.Remove(*privatePath)
		fail()
	}
	_, _ = os.Stdout.WriteString("configuration signing keypair created\n")
}

func sign(args []string) {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	privatePath := flags.String("private", "", "private key")
	configPath := flags.String("config", "", "managed configuration")
	outPath := flags.String("out", "", "manifest output")
	id := flags.String("config-id", "", "configuration identity")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !safeInput(*privatePath) ||
		!safeInput(*configPath) || !safeOutput(*outPath) {
		fail()
	}
	privateKey := readPrivate(*privatePath)
	if privateKey == nil {
		fail()
	}
	body, err := readRegular(*configPath, coreconfig.MaxManagedBytes, false)
	if err != nil {
		fail()
	}
	managed, err := coreconfig.DecodeManaged(body)
	if err != nil {
		fail()
	}
	digest := sha256.Sum256(body)
	bundle := configupdate.Bundle{ID: *id, Revision: managed.Revision,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}
	message, err := configupdate.SignMessage(bundle)
	if err != nil {
		fail()
	}
	bundle.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, message))
	manifest, err := json.Marshal(bundle)
	if err != nil || writeExclusive(*outPath, append(manifest, '\n'), 0o644) != nil {
		fail()
	}
	_, _ = os.Stdout.WriteString("configuration manifest created\n")
}

func readPrivate(path string) ed25519.PrivateKey {
	body, err := readRegular(path, maxPrivateKeyBytes, true)
	if err != nil {
		return nil
	}
	fields := splitFields(string(body))
	if len(fields) != 2 || fields[0] != privateSchema {
		return nil
	}
	key, err := base64.RawStdEncoding.DecodeString(fields[1])
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(key)
}

// loadFullConfig reads the full local configuration through the same bounded,
// symlink-refusing open as every other input and then decodes it with the
// Agent's own parser. coreconfig.Load is deliberately not used: its
// os.ReadFile is unbounded and follows symlinks.
func loadFullConfig(path string) (*coreconfig.Config, error) {
	body, err := readRegular(path, maxFullConfigBytes, false)
	if err != nil {
		return nil, err
	}
	return coreconfig.Parse(body)
}

// readRegular returns the contents of a non-empty regular file of at most
// maximum bytes. Every check runs on the opened handle (see openInputFile),
// so a symlink, FIFO or oversized file swapped in after a path check cannot
// be read, and the read itself is capped. private additionally applies the
// platform's private key ownership and permission policy.
func readRegular(path string, maximum int, private bool) ([]byte, error) {
	file, info, err := openInputFile(path)
	if err != nil {
		return nil, configupdate.ErrConfigUpdateFailed
	}
	defer func() { _ = file.Close() }()
	if info.Size() <= 0 || info.Size() > int64(maximum) || (private && !privateKeyFileOK(info)) {
		return nil, configupdate.ErrConfigUpdateFailed
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(body) == 0 || len(body) > maximum {
		return nil, configupdate.ErrConfigUpdateFailed
	}
	return body, nil
}

func splitFields(value string) []string {
	var fields []string
	start := -1
	for i, char := range []byte(value) {
		space := char == ' ' || char == '\t' || char == '\r' || char == '\n'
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
		return configupdate.ErrConfigUpdateFailed
	}
	tempPath, err := siblingTempPath(path)
	if err != nil {
		return configupdate.ErrConfigUpdateFailed
	}
	file, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return configupdate.ErrConfigUpdateFailed
	}
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := file.Write(body); err != nil || file.Sync() != nil || file.Close() != nil {
		return configupdate.ErrConfigUpdateFailed
	}
	if beforeOutputCommit(tempPath) != nil || commitNoReplace(tempPath, path) != nil {
		return configupdate.ErrConfigUpdateFailed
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
	_, _ = os.Stderr.WriteString("SentinelEDR configuration operation failed\n")
	os.Exit(1)
}
