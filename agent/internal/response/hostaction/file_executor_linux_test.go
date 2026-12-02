//go:build linux

package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type fileFixture struct {
	root     string
	vault    string
	filePath string
	req      FileRequest
	cfg      FileExecutorConfig
}

func newFileFixture(t *testing.T, content []byte) fileFixture {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "managed")
	vault := filepath.Join(base, "vault")
	filePath := filepath.Join(root, "public", "shell.php")
	for _, directory := range []string{root, vault, filepath.Dir(filePath)} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatalf("mkdir fixture: %v", err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatalf("chmod fixture: %v", err)
		}
	}
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(filePath, &stat); err != nil {
		t.Fatalf("stat fixture: %v", err)
	}
	digest := sha256.Sum256(content)
	req := FileRequest{
		RequestID:      testRequestID,
		SourceEventID:  testEventID,
		Action:         ActionQuarantineFile,
		RootID:         "site-main",
		RelativePath:   "public/shell.php",
		ExpectedDevice: stat.Dev,
		ExpectedInode:  stat.Ino,
		ExpectedNlink:  1,
		ExpectedSize:   int64(len(content)),
		ExpectedSHA256: hex.EncodeToString(digest[:]),
	}
	policy := filePolicy()
	policy.MaxFileBytes = 1 << 20
	return fileFixture{
		root: root, vault: vault, filePath: filePath, req: req,
		cfg: FileExecutorConfig{
			Policy: policy, Roots: map[string]string{"site-main": root}, VaultDir: vault,
			MasterKey: bytes.Repeat([]byte{0x5a}, 32),
		},
	}
}

func openFixtureExecutor(t *testing.T, fixture fileFixture) *FileExecutor {
	t.Helper()
	executor, err := OpenFileExecutor(fixture.cfg)
	if err != nil {
		t.Fatalf("OpenFileExecutor() error = %v", err)
	}
	return executor
}

func TestFileExecutorDryRunAndPersistentReplay(t *testing.T) {
	content := []byte("temporary webshell fixture: eval input")
	fixture := newFileFixture(t, content)
	executor := openFixtureExecutor(t, fixture)

	if result := executor.DryRun(fixture.req); result.Outcome != OutcomeReady || result.Replayed {
		t.Fatalf("DryRun() = %#v", result)
	}
	if got, err := os.ReadFile(fixture.filePath); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("dry-run changed source")
	}
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || result.Replayed {
		t.Fatalf("Execute() = %#v", result)
	}
	if _, err := os.Lstat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatalf("source still exists after execute")
	}
	objectPath := filepath.Join(fixture.vault, objectName(fixture.req))
	ciphertext, err := os.ReadFile(objectPath)
	if err != nil || bytes.Contains(ciphertext, content) || bytes.Equal(ciphertext, content) {
		t.Fatalf("vault object is absent or plaintext")
	}
	if err := executor.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("replayed Execute() = %#v", result)
	}
}

func TestFileExecutorResumesDurableCopiedState(t *testing.T) {
	fixture := newFileFixture(t, []byte("crash window fixture"))
	executor := openFixtureExecutor(t, fixture)
	fingerprint := requestFingerprint(fixture.req)
	root := executor.roots[fixture.req.RootID]
	keyIdentity, ok := executor.keySet.ActiveIdentity()
	if !ok {
		t.Fatal("active key identity unavailable")
	}
	record := ledgerRecord{
		Version: quarantineMetadataVersion, Fingerprint: fingerprint, State: ledgerCopied,
		ObjectName: objectName(fixture.req), KeyIdentity: keyIdentity, UpdatedUnix: 1,
	}
	if outcome := executor.copyToVault(fixture.req, root, fingerprint, record); outcome != OutcomeSucceeded {
		t.Fatalf("copyToVault() = %s", outcome)
	}
	nonce, ciphertext, err := sealQuarantineMetadata(
		executor.key[:], keyIdentity, fixture.req, fingerprint,
	)
	if err != nil {
		t.Fatalf("seal metadata: %v", err)
	}
	record.MetadataNonce, record.MetadataCiphertext = nonce, ciphertext
	if err := executor.ledger.put(fixture.req.RequestID, record); err != nil {
		t.Fatalf("ledger put: %v", err)
	}
	if _, err := os.Stat(fixture.filePath); err != nil {
		t.Fatalf("source must remain before recovery: %v", err)
	}
	if err := executor.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	executor = openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded || !result.Replayed {
		t.Fatalf("recovered Execute() = %#v", result)
	}
	if _, err := os.Stat(fixture.filePath); !os.IsNotExist(err) {
		t.Fatalf("recovery did not remove exact source")
	}
}

func TestFileExecutorPersistsIdentityBearingV3Format(t *testing.T) {
	fixture := newFileFixture(t, []byte("identity-bearing object fixture"))
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("Execute() = %#v", result)
	}
	record, found, err := executor.ledger.get(fixture.req.RequestID)
	if err != nil || !found || record.Version != QuarantineKeyIdentityRecordVersion ||
		record.KeyIdentity != DeriveQuarantineKeyIdentity(fixture.cfg.MasterKey) ||
		record.ObjectName != objectName(fixture.req) || !strings.HasSuffix(record.ObjectName, ".sqv2") {
		t.Fatalf("identity-bearing ledger = %#v, %v", record, err)
	}
	object, err := os.ReadFile(filepath.Join(fixture.vault, record.ObjectName))
	if err != nil || len(object) < vaultHeaderV2Bytes || string(object[:8]) != vaultMagicV2 {
		t.Fatalf("v2 object header = %d bytes, %v", len(object), err)
	}
	identityBytes, err := hex.DecodeString(record.KeyIdentity)
	if err != nil || !bytes.Equal(object[20:52], identityBytes) {
		t.Fatal("object header key identity mismatch")
	}
}

func TestFileExecutorRejectsIdentityDriftWithoutMutation(t *testing.T) {
	fixture := newFileFixture(t, []byte("original"))
	replacement := filepath.Join(filepath.Dir(fixture.filePath), "replacement.php")
	if err := os.WriteFile(replacement, []byte("replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, fixture.filePath); err != nil {
		t.Fatal(err)
	}
	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe {
		t.Fatalf("Execute() = %#v", result)
	}
	got, err := os.ReadFile(fixture.filePath)
	if err != nil || string(got) != "replaced" {
		t.Fatalf("drifted source changed")
	}
	if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); !os.IsNotExist(err) {
		t.Fatalf("drifted source produced committed object")
	}
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe || !result.Replayed {
		t.Fatalf("stale replay = %#v", result)
	}
}

func TestFileExecutorRejectsSpecialAndOversizeFiles(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("ordinary fixture"))
		if err := os.Remove(fixture.filePath); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(fixture.filePath, 0o600); err != nil {
			t.Fatal(err)
		}
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("Execute() = %#v", result)
		}
		info, err := os.Lstat(fixture.filePath)
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("FIFO changed")
		}
	})

	t.Run("policy limit", func(t *testing.T) {
		content := []byte("too-large")
		fixture := newFileFixture(t, content)
		fixture.cfg.Policy.MaxFileBytes = int64(len(content) - 1)
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeRejected {
			t.Fatalf("Execute() = %#v", result)
		}
		got, err := os.ReadFile(fixture.filePath)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("oversize source changed")
		}
		if _, err := os.Stat(filepath.Join(fixture.vault, objectName(fixture.req))); !os.IsNotExist(err) {
			t.Fatalf("oversize source produced committed object")
		}
	})
}

func TestFileExecutorRejectsHardLinkAndSymlink(t *testing.T) {
	t.Run("hard link", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("hard link fixture"))
		linkPath := filepath.Join(fixture.root, "public", "alias.php")
		if err := os.Link(fixture.filePath, linkPath); err != nil {
			t.Fatal(err)
		}
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("Execute() = %#v", result)
		}
		if _, err := os.Stat(fixture.filePath); err != nil {
			t.Fatalf("hard-linked source changed: %v", err)
		}
	})

	t.Run("symlink", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("symlink fixture"))
		outside := filepath.Join(filepath.Dir(fixture.root), "outside.php")
		if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fixture.filePath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, fixture.filePath); err != nil {
			t.Fatal(err)
		}
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("Execute() = %#v", result)
		}
		got, err := os.ReadFile(outside)
		if err != nil || string(got) != "outside" {
			t.Fatalf("outside target changed")
		}
	})
}

func TestFileExecutorRejectsUnsafeLocalAuthorityAndRequestCollision(t *testing.T) {
	fixture := newFileFixture(t, []byte("authority fixture"))
	unsafe := fixture.cfg
	unsafe.VaultDir = filepath.Join(fixture.root, "vault")
	if err := os.MkdirAll(unsafe.VaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if executor, err := OpenFileExecutor(unsafe); !errors.Is(err, ErrExecutorUnavailable) || executor != nil {
		t.Fatalf("unsafe OpenFileExecutor() = %#v, %v", executor, err)
	}

	executor := openFixtureExecutor(t, fixture)
	defer func() { _ = executor.Close() }()
	if result := executor.Execute(fixture.req); result.Outcome != OutcomeSucceeded {
		t.Fatalf("first Execute() = %#v", result)
	}
	collision := fixture.req
	collision.RelativePath = "public/other.php"
	if err := os.WriteFile(filepath.Join(fixture.root, collision.RelativePath), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := executor.Execute(collision); result.Outcome != OutcomeRejected {
		t.Fatalf("collision Execute() = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(fixture.root, collision.RelativePath)); err != nil {
		t.Fatalf("collision target changed: %v", err)
	}
}

func TestFileExecutorRejectsRootAndVaultReplacement(t *testing.T) {
	t.Run("managed root replacement", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("root replacement fixture"))
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		movedRoot := fixture.root + "-moved"
		if err := os.Rename(fixture.root, movedRoot); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(fixture.filePath), 0o700); err != nil {
			t.Fatal(err)
		}
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeStaleOrUnsafe {
			t.Fatalf("Execute() = %#v", result)
		}
		if _, err := os.Stat(filepath.Join(movedRoot, "public", "shell.php")); err != nil {
			t.Fatalf("original source changed: %v", err)
		}
	})

	t.Run("vault replacement", func(t *testing.T) {
		fixture := newFileFixture(t, []byte("vault replacement fixture"))
		executor := openFixtureExecutor(t, fixture)
		defer func() { _ = executor.Close() }()
		movedVault := fixture.vault + "-moved"
		if err := os.Rename(fixture.vault, movedVault); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(fixture.vault, 0o700); err != nil {
			t.Fatal(err)
		}
		if result := executor.Execute(fixture.req); result.Outcome != OutcomeFailed {
			t.Fatalf("Execute() = %#v", result)
		}
		if _, err := os.Stat(fixture.filePath); err != nil {
			t.Fatalf("source changed: %v", err)
		}
	})
}
