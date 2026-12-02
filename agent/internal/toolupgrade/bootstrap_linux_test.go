//go:build linux

package toolupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const bootstrapTestAgent = "55a0f403-6b03-481d-a7d1-67d0c3f828be"

type bootstrapPrecondition struct{ err error }

func (p bootstrapPrecondition) Check(context.Context) error { return p.err }

type bootstrapHealth struct{ err error }

func (h bootstrapHealth) Check(context.Context, string) error { return h.err }

type bootstrapSequenceHealth struct{ calls int }

func (h *bootstrapSequenceHealth) Check(context.Context, string) error {
	h.calls++
	if h.calls == 2 {
		return errors.New("post-install failure")
	}
	return nil
}

func TestBootstrapCreatesOnlyFirstTrustedToolAndReplaysIdempotently(t *testing.T) {
	fixture := newBootstrapFixture(t)
	if err := Bootstrap(context.Background(), fixture.options, bootstrapPrecondition{}, bootstrapHealth{}, bootstrapHealth{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(fixture.options.ToolPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o700 || digestFile(fixture.options.ToolPath) != fixture.release.SHA256 {
		t.Fatalf("installed tool info=%v err=%v", info, err)
	}
	for _, forbidden := range []string{stateFile, previousFile, stagedFile} {
		if _, err := os.Lstat(filepath.Join(fixture.options.TransactionRoot, forbidden)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bootstrap forged transaction file %q: %v", forbidden, err)
		}
	}
	if err := Bootstrap(context.Background(), fixture.options, bootstrapPrecondition{}, bootstrapHealth{}, bootstrapHealth{}); err != nil {
		t.Fatalf("same signed digest was not idempotent: %v", err)
	}
}

func TestBootstrapFailsClosedBeforeTargetMutation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *bootstrapFixture)
		stop   error
		cap    error
		health error
	}{
		{name: "agent-running", stop: errors.New("active")},
		{name: "daemon-incapable", cap: errors.New("old daemon")},
		{name: "candidate-self-test", health: errors.New("bad cli")},
		{name: "identity-mismatch", mutate: func(_ *testing.T, f *bootstrapFixture) {
			f.options.ExpectedAgentID = "00000000-0000-4000-8000-000000000001"
		}},
		{name: "transaction-not-empty", mutate: func(t *testing.T, f *bootstrapFixture) {
			if err := os.WriteFile(filepath.Join(f.options.TransactionRoot, "unexpected"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "signature-tamper", mutate: func(t *testing.T, f *bootstrapFixture) {
			f.release.Signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			writeBootstrapManifest(t, f.options.StagingRoot, f.release)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newBootstrapFixture(t)
			if test.mutate != nil {
				test.mutate(t, fixture)
			}
			err := Bootstrap(context.Background(), fixture.options, bootstrapPrecondition{err: test.stop},
				bootstrapHealth{err: test.cap}, bootstrapHealth{err: test.health})
			if !errors.Is(err, ErrToolUpgradeFailed) {
				t.Fatalf("err=%v", err)
			}
			if _, err := os.Lstat(fixture.options.ToolPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed bootstrap left target: %v", err)
			}
		})
	}
}

func TestBootstrapRefusesDifferentExistingTool(t *testing.T) {
	fixture := newBootstrapFixture(t)
	if err := os.WriteFile(fixture.options.ToolPath, []byte("different"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Bootstrap(context.Background(), fixture.options, bootstrapPrecondition{}, bootstrapHealth{}, bootstrapHealth{}); !errors.Is(err, ErrToolUpgradeFailed) {
		t.Fatalf("err=%v", err)
	}
	body, err := os.ReadFile(fixture.options.ToolPath)
	if err != nil || string(body) != "different" {
		t.Fatalf("existing target changed: %q %v", body, err)
	}
}

func TestBootstrapRemovesExactTargetWhenPostInstallSelfTestFails(t *testing.T) {
	fixture := newBootstrapFixture(t)
	health := &bootstrapSequenceHealth{}
	if err := Bootstrap(context.Background(), fixture.options, bootstrapPrecondition{}, bootstrapHealth{}, health); !errors.Is(err, ErrToolUpgradeFailed) {
		t.Fatalf("err=%v", err)
	}
	if health.calls != 2 {
		t.Fatalf("health calls=%d", health.calls)
	}
	if _, err := os.Lstat(fixture.options.ToolPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed post-install self-test left target: %v", err)
	}
}

type bootstrapFixture struct {
	options BootstrapOptions
	release Release
}

func newBootstrapFixture(t *testing.T) *bootstrapFixture {
	t.Helper()
	if os.Geteuid() != 0 || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("root Linux bootstrap fixture")
	}
	base := t.TempDir()
	staging := filepath.Join(base, "staging")
	transaction := filepath.Join(base, "transaction")
	binDir := filepath.Join(base, "bin")
	certDir := filepath.Join(base, "certs")
	for _, dir := range []string{staging, transaction, binDir, certDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	candidate := filepath.Join(staging, BootstrapCandidateFile)
	copyBootstrapFile(t, "/proc/self/exe", candidate, 0o600)
	body, err := os.ReadFile(candidate)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(certDir, "release-signing.pub")
	if err := os.WriteFile(keyPath, []byte(PublicKeySchemaV1+" "+base64.RawStdEncoding.EncodeToString(public)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	release := signedTestRelease(t, private, "bootstrap-release", "m4.410a", body)
	writeBootstrapManifest(t, staging, release)
	certPath, privatePath, caPath := writeBootstrapIdentity(t, certDir, bootstrapTestAgent)
	agentPath := filepath.Join(binDir, "security-agent")
	copyBootstrapFile(t, "/proc/self/exe", agentPath, 0o755)
	return &bootstrapFixture{options: BootstrapOptions{
		StagingRoot: staging, TransactionRoot: transaction,
		ToolPath: filepath.Join(binDir, "security-agent-quarantinekeyctl"), PublicKeyPath: keyPath,
		AgentBinaryPath: agentPath, ClientCertPath: certPath, ClientKeyPath: privatePath,
		CACertPath: caPath, ExpectedAgentID: bootstrapTestAgent, Architecture: runtime.GOARCH,
	}, release: release}
}

func writeBootstrapManifest(t *testing.T, root string, release Release) {
	t.Helper()
	body, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, BootstrapManifestFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeBootstrapIdentity(t *testing.T, root, agentID string) (string, string, string) {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SentinelEDR Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: agentID},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, clientPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(root, "client.crt")
	keyPath := filepath.Join(root, "client.key")
	caPath := filepath.Join(root, "ca.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, caPath
}

func copyBootstrapFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	source, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
}
