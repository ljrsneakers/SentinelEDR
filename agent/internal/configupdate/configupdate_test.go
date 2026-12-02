package configupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	coreconfig "github.com/sentineledr/agent/internal/core/config"
	"gopkg.in/yaml.v3"
)

const testJobOne = "11111111-1111-4111-8111-111111111111"
const testJobTwo = "22222222-2222-4222-8222-222222222222"
const testClaimEpoch int64 = 1

func TestConfigTransactionCommitRollbackAndMonotonicRevision(t *testing.T) {
	trustTestKeyOwner(t)
	root := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "agent.yaml")
	current := coreconfig.Default()
	current.Center.EnrollToken = ""
	writeConfig(t, configPath, current)

	publicKeyPath := filepath.Join(t.TempDir(), "config.pub")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicKeyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(publicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: publicKeyPath}

	firstBody := managedBody(t, current, 1, 77)
	if _, revision, err := coreconfig.ParseManaged(firstBody, current); err != nil || revision != 1 {
		t.Fatalf("managed body invalid before stage: revision=%d err=%v body=%s", revision, err, firstBody)
	}
	first := signBundle(t, privateKey, "cfg-1", 1, firstBody)
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, first, bytes.NewReader(firstBody)); err != nil {
		t.Fatalf("Stage first: %v", err)
	}
	if err := Prepare(root, configPath, publicKeyPath); err != nil {
		t.Fatalf("Prepare first: %v", err)
	}
	loaded, err := coreconfig.Load(configPath)
	if err != nil || loaded.Collectors.Process.ScanIntervalSeconds != 77 {
		t.Fatalf("candidate not installed: interval=%d err=%v", loaded.Collectors.Process.ScanIntervalSeconds, err)
	}
	if err := Commit(root, configPath, publicKeyPath); err != nil {
		t.Fatalf("Commit first: %v", err)
	}
	state, ok := manager.StateFor(testJobOne, testClaimEpoch)
	if !ok || state.Status != "succeeded" || state.FromRevision != 0 {
		t.Fatalf("first state = %+v,%v", state, ok)
	}

	secondBody := managedBody(t, loaded, 2, 88)
	second := signBundle(t, privateKey, "cfg-2", 2, secondBody)
	if err := manager.Stage(context.Background(), testJobTwo, testClaimEpoch, second, bytes.NewReader(secondBody)); err != nil {
		t.Fatalf("Stage second: %v", err)
	}
	if err := Prepare(root, configPath, publicKeyPath); err != nil {
		t.Fatalf("Prepare second: %v", err)
	}
	// A second pre-start before READY proves the prior boot did not commit and
	// must restore revision 1.
	if err := Prepare(root, configPath, publicKeyPath); err != nil {
		t.Fatalf("rollback prepare: %v", err)
	}
	rolled, err := coreconfig.Load(configPath)
	if err != nil || rolled.Collectors.Process.ScanIntervalSeconds != 77 {
		t.Fatalf("known-good not restored: interval=%d err=%v", rolled.Collectors.Process.ScanIntervalSeconds, err)
	}
	state, ok = manager.StateFor(testJobTwo, testClaimEpoch)
	if !ok || state.Status != "rolled_back" || state.FromRevision != 1 {
		t.Fatalf("rollback state = %+v,%v", state, ok)
	}
	lowBody := managedBody(t, rolled, 1, 99)
	low := signBundle(t, privateKey, "cfg-low", 1, lowBody)
	if err := manager.Stage(context.Background(), "33333333-3333-4333-8333-333333333333",
		testClaimEpoch, low, bytes.NewReader(lowBody)); err == nil {
		t.Fatal("non-monotonic revision accepted")
	}
}

func TestConfigStageRejectsBadSignatureAndBody(t *testing.T) {
	trustTestKeyOwner(t)
	root := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "agent.yaml")
	current := coreconfig.Default()
	current.Center.EnrollToken = ""
	writeConfig(t, configPath, current)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(publicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := managedBody(t, current, 1, 45)
	bundle := signBundle(t, privateKey, "cfg", 1, body)
	bundle.Signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: keyPath}
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(body)); err == nil {
		t.Fatal("bad signature accepted")
	}
	bundle = signBundle(t, privateKey, "cfg", 1, body)
	badBody := append([]byte(nil), body...)
	badBody[len(badBody)-1] ^= 1
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(badBody)); err == nil {
		t.Fatal("digest mismatch accepted")
	}
}

func TestPrepareCrashWindowsAlwaysRestoreKnownGood(t *testing.T) {
	trustTestKeyOwner(t)
	for _, crash := range []string{"before-old-rename", "after-old-rename", "after-candidate-rename", "booting"} {
		t.Run(crash, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "update")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(t.TempDir(), "agent.yaml")
			current := coreconfig.Default()
			current.Center.EnrollToken = ""
			knownInterval := current.Collectors.Process.ScanIntervalSeconds
			writeConfig(t, configPath, current)
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(t.TempDir(), "config.pub")
			if err := os.WriteFile(keyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			body := managedBody(t, current, 1, 91)
			bundle := signBundle(t, private, "cfg-crash", 1, body)
			manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: keyPath}
			if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			state, err := readState(root)
			if err != nil {
				t.Fatal(err)
			}
			switch crash {
			case "before-old-rename":
				state.Status = "switching"
				if err := writeState(root, state); err != nil {
					t.Fatal(err)
				}
			case "after-old-rename":
				state.Status = "switching"
				if err := writeState(root, state); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(configPath, filepath.Join(root, previousFile)); err != nil {
					t.Fatal(err)
				}
			case "after-candidate-rename":
				state.Status = "switching"
				if err := writeState(root, state); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(configPath, filepath.Join(root, previousFile)); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(root, candidateFile), configPath); err != nil {
					t.Fatal(err)
				}
			case "booting":
				if err := Prepare(root, configPath, keyPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := Prepare(root, configPath, keyPath); err != nil {
				t.Fatalf("recovery: %v", err)
			}
			loaded, err := coreconfig.Load(configPath)
			if err != nil || loaded.Collectors.Process.ScanIntervalSeconds != knownInterval {
				t.Fatalf("known good not restored: interval=%d err=%v", loaded.Collectors.Process.ScanIntervalSeconds, err)
			}
			state, ok := manager.StateFor(testJobOne, testClaimEpoch)
			if !ok || state.Status != "rolled_back" {
				t.Fatalf("state=%+v ok=%v", state, ok)
			}
		})
	}
}

func TestPrepareRejectsConcurrentLocalConfigChange(t *testing.T) {
	trustTestKeyOwner(t)
	root := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "agent.yaml")
	current := coreconfig.Default()
	current.Center.EnrollToken = ""
	writeConfig(t, configPath, current)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "config.pub")
	if err := os.WriteFile(keyPath, []byte(SchemaV1+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := managedBody(t, current, 1, 91)
	bundle := signBundle(t, private, "cfg-cas", 1, body)
	manager := Manager{Root: root, ConfigPath: configPath, PublicKeyPath: keyPath}
	if err := manager.Stage(context.Background(), testJobOne, testClaimEpoch, bundle, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	current.Collectors.Process.ScanIntervalSeconds = 33
	writeConfig(t, configPath, current)
	if err := Prepare(root, configPath, keyPath); err == nil {
		t.Fatal("local config CAS change was overwritten")
	}
	loaded, err := coreconfig.Load(configPath)
	if err != nil || loaded.Collectors.Process.ScanIntervalSeconds != 33 {
		t.Fatalf("local config changed: %+v err=%v", loaded, err)
	}
}

func managedBody(t *testing.T, current *coreconfig.Config, revision int64, interval int) []byte {
	t.Helper()
	collectors := current.Collectors
	collectors.FIM.BaselinePath = ""
	collectors.WordPress.ChecksumManifestDir = ""
	collectors.EyouCMS.ChecksumManifestDir = ""
	collectors.CMSDBAudit.CredentialFiles = nil
	collectors.Honeypot.BaselinePath = ""
	collectors.Honeypot.Deploy = false
	collectors.Process.ScanIntervalSeconds = interval
	managed := coreconfig.ManagedConfig{Schema: coreconfig.ManagedSchemaV1, Revision: revision,
		Agent: coreconfig.ManagedAgentConfig{Log: coreconfig.ManagedLogConfig{
			Level: current.Agent.Log.Level, MaxSizeMB: current.Agent.Log.MaxSizeMB,
			MaxBackups: current.Agent.Log.MaxBackups, MaxAgeDays: current.Agent.Log.MaxAgeDays,
			Console: current.Agent.Log.Console,
		}}, Collectors: collectors, Detect: current.Detect, Response: current.Response}
	body, err := coreconfig.MarshalManaged(managed)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func signBundle(t *testing.T, privateKey ed25519.PrivateKey, id string, revision int64, body []byte) Bundle {
	t.Helper()
	digest := sha256.Sum256(body)
	bundle := Bundle{ID: id, Revision: revision, SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}
	message, err := SignMessage(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(privateKey, message))
	return bundle
}

// trustTestKeyOwner lets a test running as an unprivileged user trust key
// files it owns. Production always requires the root-owned trust anchor; when
// the test itself runs as root this keeps exactly the production owner. The
// trust anchor can only be proven with Linux semantics, so transaction tests
// that need a valid key are skipped elsewhere.
func trustTestKeyOwner(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("configuration trust anchor requires Linux")
	}
	previous := trustedKeyOwnerUID
	trustedKeyOwnerUID = uint32(os.Geteuid())
	t.Cleanup(func() { trustedKeyOwnerUID = previous })
}

func writeConfig(t *testing.T, path string, cfg *coreconfig.Config) {
	t.Helper()
	body, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}
