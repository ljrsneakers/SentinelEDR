package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// makeCSR builds a valid ECDSA CSR for cn, returning the PEM.
func makeCSR(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemTypeCSR, Bytes: der})
}

func TestLoadOrCreateCAPersists(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	ca1, err := LoadOrCreateCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	ca2, err := LoadOrCreateCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(ca1.CertPEM()) != string(ca2.CertPEM()) {
		t.Fatal("reloaded CA cert differs from created one")
	}
}

func TestInconsistentCAMaterialErrors(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if _, err := LoadOrCreateCA(certPath, keyPath); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Remove only the key: the CA must refuse to regenerate over a live cert.
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("rm key: %v", err)
	}
	if _, err := LoadOrCreateCA(certPath, keyPath); err == nil {
		t.Fatal("expected error on half-present CA material")
	}
}

func TestIssueClientCertChainsAndIsClientAuth(t *testing.T) {
	ca, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	issued, err := ca.IssueClientCert(makeCSR(t, "agent-42"), "", 0)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if issued.CommonName != "agent-42" {
		t.Fatalf("CN = %q, want agent-42", issued.CommonName)
	}
	if len(issued.Fingerprint) != 64 {
		t.Fatalf("fingerprint len = %d, want 64 hex chars", len(issued.Fingerprint))
	}

	block, _ := pem.Decode(issued.CertPEM)
	if block == nil {
		t.Fatal("issued cert not PEM")
		return
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	// Must verify against the CA pool with ClientAuth usage.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     ca.Pool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("client cert does not chain to CA: %v", err)
	}
}

func TestIssueClientCertClampsTTL(t *testing.T) {
	ca, _ := LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	issued, err := ca.IssueClientCert(makeCSR(t, "x"), "", 100*year)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if got := time.Until(issued.NotAfter); got > maxCertTTL+time.Hour {
		t.Fatalf("TTL not clamped: %v", got)
	}
}

func TestIssueRejectsBadCSR(t *testing.T) {
	ca, _ := LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if _, err := ca.IssueClientCert([]byte("not a csr"), "", 0); err == nil {
		t.Fatal("expected error on malformed CSR")
	}
}

func TestValidateClientCSRRejectsTrailingOrMultiplePEM(t *testing.T) {
	valid := makeCSR(t, "agent")
	if err := ValidateClientCSR(valid); err != nil {
		t.Fatalf("ValidateClientCSR(valid) = %v", err)
	}
	for _, candidate := range [][]byte{
		append(append([]byte(nil), valid...), []byte("trailing")...),
		append(append([]byte(nil), valid...), valid...),
		append([]byte("prefix"), valid...),
	} {
		if err := ValidateClientCSR(candidate); err == nil {
			t.Fatal("ValidateClientCSR accepted non-canonical PEM envelope")
		}
	}
}

func TestClientCSRPublicKeyFingerprintIgnoresCSRSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeWithKey := func() []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: pemTypeCSR, Bytes: der})
	}
	first, err := ClientCSRPublicKeyFingerprint(makeWithKey())
	if err != nil {
		t.Fatal(err)
	}
	second, err := ClientCSRPublicKeyFingerprint(makeWithKey())
	if err != nil || first != second || len(first) != 64 {
		t.Fatalf("fingerprints=(%q,%q,%v)", first, second, err)
	}
}
