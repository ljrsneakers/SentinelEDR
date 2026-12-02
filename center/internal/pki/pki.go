// Package pki is the center's certificate authority. It loads (or bootstraps)
// an ECDSA CA and signs short-lived client certificates for enrolled agents,
// which then authenticate every event upload over mTLS.
//
// Design notes:
//   - ECDSA P-256 throughout: small keys, fast handshakes, no RSA math on the
//     hot path. Agents generate their own keypair and only ever send a CSR, so
//     private keys never traverse the wire.
//   - The CA private key is written 0600 and never leaves the center host.
//   - Serial numbers are 128-bit random (RFC 5280 §4.1.2.2) to avoid collisions
//     across concurrent issuance.
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caCommonName   = "SentinelEDR Agent CA"
	caValidity     = 10 * year
	year           = 365 * 24 * time.Hour
	pemTypeCert    = "CERTIFICATE"
	pemTypeECKey   = "EC PRIVATE KEY"
	pemTypeCSR     = "CERTIFICATE REQUEST"
	maxCertTTL     = 5 * year
	defaultCertTTL = 90 * 24 * time.Hour
)

// CA signs client certificates for agents.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	pool    *x509.CertPool
}

// LoadOrCreateCA loads the CA from certPath/keyPath. When both files are absent
// it bootstraps a fresh self-signed CA and persists it (cert 0644, key 0600).
// A present-but-unreadable or malformed file is a hard error — we never silently
// regenerate a CA, since that would orphan every already-enrolled agent.
func LoadOrCreateCA(certPath, keyPath string) (*CA, error) {
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		return loadCA(certPath, keyPath)
	case os.IsNotExist(certErr) && os.IsNotExist(keyErr):
		return createCA(certPath, keyPath)
	default:
		return nil, fmt.Errorf("pki: inconsistent CA material (cert=%v, key=%v); refusing to regenerate", certErr, keyErr)
	}
}

func createCA(certPath, keyPath string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // issues leaf certs only
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("pki: self-sign CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeCert, Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeECKey, Bytes: keyDER})

	if err := writeFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return newCA(cert, key, certPEM), nil
}

func loadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("pki: read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("pki: read CA key: %w", err)
	}
	return ParseCA(certPEM, keyPEM)
}

// ParseCA builds a CA from in-memory PEM material (useful in tests and for
// secret-manager-sourced keys).
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != pemTypeCert {
		return nil, errors.New("pki: CA cert PEM invalid")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("pki: certificate is not a CA")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != pemTypeECKey {
		return nil, errors.New("pki: CA key PEM invalid")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA key: %w", err)
	}
	return newCA(cert, key, certPEM), nil
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *CA {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{cert: cert, key: key, certPEM: certPEM, pool: pool}
}

// IssuedCert is the result of signing an agent CSR.
type IssuedCert struct {
	CertPEM     []byte
	Fingerprint string    // SHA-256 of the DER, hex — stored on the agent row
	NotAfter    time.Time // for renewal scheduling
	CommonName  string
}

// IssueClientCert verifies csrPEM and signs a client-auth certificate valid for
// ttl (clamped to (0, maxCertTTL], default 90d). The CSR's public key is bound
// into the cert; its self-signature is checked so a caller cannot mint a cert
// for a key it does not control.
func (c *CA) IssueClientCert(csrPEM []byte, cn string, ttl time.Duration) (*IssuedCert, error) {
	csr, err := parseClientCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = defaultCertTTL
	}
	if ttl > maxCertTTL {
		ttl = maxCertTTL
	}
	if cn == "" {
		cn = csr.Subject.CommonName
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("pki: sign client cert: %w", err)
	}
	sum := sha256.Sum256(der)
	return &IssuedCert{
		CertPEM:     pem.EncodeToMemory(&pem.Block{Type: pemTypeCert, Bytes: der}),
		Fingerprint: hex.EncodeToString(sum[:]),
		NotAfter:    tmpl.NotAfter,
		CommonName:  cn,
	}, nil
}

// ValidateClientCSR 在注册令牌消费前验证 CSR 的唯一 PEM、DER、
// 自签名与密钥类型。IssueClientCert 会再次验证，防止未来调用者绕过。
func ValidateClientCSR(csrPEM []byte) error {
	_, err := parseClientCSR(csrPEM)
	return err
}

// ClientCSRPublicKeyFingerprint returns SHA-256 over canonical SubjectPublicKeyInfo.
// Enrollment retries sign a fresh CSR signature each time, so replay identity
// must bind to the stable public key rather than the CSR DER bytes.
func ClientCSRPublicKeyFingerprint(csrPEM []byte) (string, error) {
	csr, err := parseClientCSR(csrPEM)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return "", errors.New("pki: CSR public key invalid")
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func parseClientCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	trimmed := bytes.TrimSpace(csrPEM)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN "+pemTypeCSR+"-----")) {
		return nil, errors.New("pki: CSR PEM invalid")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != pemTypeCSR || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("pki: CSR PEM invalid")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: CSR signature: %w", err)
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		return nil, errors.New("pki: CSR public key must be ECDSA")
	}
	return csr, nil
}

// IssueServerCert generates a fresh ECDSA key and signs a server-auth
// certificate for the ingest listener. Agents verify this against the CA cert
// they received at enrollment. Unlike client certs, the key is generated here
// (the server trusts itself), and returned as a ready tls.Certificate.
func (c *CA) IssueServerCert(cn string, dnsNames []string, ips []net.IP, ttl time.Duration) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pki: server key: %w", err)
	}
	if ttl <= 0 || ttl > maxCertTTL {
		ttl = defaultCertTTL
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pki: sign server cert: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  key,
		Leaf:        mustParse(der),
	}, nil
}

func mustParse(der []byte) *x509.Certificate {
	cert, _ := x509.ParseCertificate(der)
	return cert
}

// CertPEM returns the CA certificate PEM (handed to agents so they can verify
// the center's server certificate).
func (c *CA) CertPEM() []byte { return c.certPEM }

// Pool returns a cert pool trusting this CA, for tls.Config.ClientCAs.
func (c *CA) Pool() *x509.CertPool { return c.pool }

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("pki: serial: %w", err)
	}
	return serial, nil
}

func writeFile(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("pki: mkdir %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return fmt.Errorf("pki: write %s: %w", path, err)
	}
	return nil
}
