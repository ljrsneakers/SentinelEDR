package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

type panicBatchMarshaler struct{}

func (panicBatchMarshaler) MarshalJSON() ([]byte, error) {
	panic("sensitive-batch-marshaler-sentinel")
}

func TestMarshalBatchRequestRejectsOversizeAndPanic(t *testing.T) {
	large := strings.Repeat("x", 1500<<10)
	events := make([]model.Event, 6)
	for i := range events {
		events[i] = model.Event{Seq: uint64(i + 1), Message: large}
	}
	if body, valid := marshalBatchRequest(events); valid || body != nil {
		t.Fatalf("oversized batch accepted: valid=%v bytes=%d", valid, len(body))
	}
	if body, valid := marshalBatchRequest([]model.Event{{Seq: 1, Data: map[string]any{"value": panicBatchMarshaler{}}}}); valid || body != nil {
		t.Fatalf("panicking marshaler accepted: valid=%v bytes=%d", valid, len(body))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestPostBatchRequiresFullAcknowledgment(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "partial acknowledgment", body: `{"acked_seq":11,"accepted":1}`},
		{name: "impossible accepted count", body: `{"acked_seq":12,"accepted":3}`},
		{name: "trailing document", body: `{"acked_seq":12,"accepted":2}{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{cfg: Config{Endpoint: "https://center.invalid"}}
			hc := responseClient(http.StatusOK, tt.body)
			retry, err := client.postBatch(context.Background(), hc, []byte(`{}`), 2, 12)
			if !retry || !errors.Is(err, errInvalidResponse) {
				t.Fatalf("postBatch() = retry %v, error %v; want retryable fixed invalid response", retry, err)
			}
		})
	}
}

func TestPostBatchRejectsOversizedResponseWithValidPrefix(t *testing.T) {
	prefix := `{"acked_seq":12,"accepted":2}`
	body := prefix + strings.Repeat(" ", int(maxResponseBytes)-len(prefix)+1)
	client := &Client{cfg: Config{Endpoint: "https://center.invalid"}}
	retry, err := client.postBatch(context.Background(), responseClient(http.StatusOK, body), []byte(`{}`), 2, 12)
	if !retry || !errors.Is(err, errInvalidResponse) {
		t.Fatalf("postBatch() = retry %v, error %v; want oversized response rejection", retry, err)
	}
}

func TestPostBatchDoesNotEchoCenterBody(t *testing.T) {
	const secret = "database-password-and-upstream-body"
	client := &Client{cfg: Config{Endpoint: "https://center.invalid"}}
	for _, status := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		retry, err := client.postBatch(context.Background(), responseClient(status, secret), []byte(`{}`), 1, 1)
		if retry != (status >= 500) || err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("status %d: retry %v error %q", status, retry, err)
		}
	}
}

func TestSendDoesNotEchoNetworkError(t *testing.T) {
	const secret = "tls-dial-secret-and-center-address"
	var logs bytes.Buffer
	client := &Client{
		cfg: Config{
			Endpoint: "https://center.invalid", MaxRetries: 1,
			MinBackoff: time.Nanosecond, MaxBackoff: time.Nanosecond,
		},
		log: slog.New(slog.NewTextHandler(&logs, nil)),
		hc: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New(secret)
		})},
	}
	err := client.Send(context.Background(), []model.Event{{Seq: 1}})
	if !errors.Is(err, errBatchFailed) || strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
		t.Fatalf("Send() error = %q logs = %q", err, logs.String())
	}
}

func TestNewDoesNotEchoTrustMaterialPath(t *testing.T) {
	const secret = "secret-ca-directory-name"
	_, err := New(Config{
		Endpoint: "https://center.invalid",
		CAPath:   filepath.Join(t.TempDir(), secret, "ca.pem"),
	}, nil)
	if !errors.Is(err, errTransportConfig) || strings.Contains(err.Error(), secret) {
		t.Fatalf("New() error = %q, want fixed configuration failure", err)
	}
}

func TestNewRejectsUnsafeClientMetadataBeforeTrustIO(t *testing.T) {
	const secret = "metadata-secret-sentinel"
	tests := []Config{
		{EnrollToken: strings.Repeat("t", maxEnrollTokenBytes+1)},
		{EnrollToken: "token\n" + secret},
		{Hostname: strings.Repeat("h", maxHostnameBytes+1)},
		{Hostname: "host\x00" + secret},
		{Version: strings.Repeat("v", maxVersionBytes+1)},
		{Version: "version\r" + secret},
	}
	for _, cfg := range tests {
		cfg.Endpoint = "https://center.invalid"
		cfg.CAPath = filepath.Join(t.TempDir(), secret, "ca.pem")
		_, err := New(cfg, nil)
		if !errors.Is(err, errTransportConfig) || strings.Contains(err.Error(), secret) {
			t.Fatalf("New() error = %q, want fixed pre-I/O metadata rejection", err)
		}
	}
}

func TestMarshalHeartbeatRequestBoundsUntrustedAcks(t *testing.T) {
	cfg := Config{Hostname: "web01", Version: "test", EnrollToken: "token"}
	valid := []CommandAck{
		{ID: "00000000-0000-4000-8000-000000000001", Status: "acked"},
		{ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF", Status: "failed", Detail: "command execution failed"},
	}
	body, ok := marshalHeartbeatRequest(cfg, valid)
	if !ok || len(body) == 0 || len(body) > maxHeartbeatRequestBytes {
		t.Fatalf("valid heartbeat body = %d bytes, valid %v", len(body), ok)
	}
	if !bytes.Contains(body, []byte(valid[1].ID)) {
		t.Fatalf("heartbeat body did not preserve compatible command ID spelling: %s", body)
	}

	tooMany := make([]CommandAck, maxHeartbeatAcks+1)
	for i := range tooMany {
		tooMany[i] = CommandAck{ID: "00000000-0000-4000-8000-000000000001", Status: "acked"}
	}
	tests := [][]CommandAck{
		tooMany,
		{{ID: "", Status: "acked"}},
		{{ID: strings.Repeat("i", maxCommandAckIDBytes+1), Status: "acked"}},
		{{ID: "not-a-command-uuid", Status: "acked"}},
		{{ID: "00000000-0000-4000-8000-000000000001", Status: "pending"}},
		{{ID: "00000000-0000-4000-8000-000000000001", Status: "failed", Detail: strings.Repeat("d", maxCommandAckDetailBytes+1)}},
		{{ID: "00000000-0000-4000-8000-000000000001", Status: "failed", Detail: "unsafe\nvalue"}},
		{
			{ID: "abcdefab-cdef-4abc-8def-abcdefabcdef", Status: "acked"},
			{ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF", Status: "failed"},
		},
	}
	for _, acks := range tests {
		if body, ok := marshalHeartbeatRequest(cfg, acks); ok || body != nil {
			t.Fatalf("unsafe heartbeat accepted: valid=%v bytes=%d", ok, len(body))
		}
	}
}

func TestMaintenanceUpgradeWireIsFixedAndMutuallyExclusive(t *testing.T) {
	cfg := Config{Hostname: "web01", Version: "test", EnrollToken: "token"}
	jobID := "00000000-0000-4000-8000-000000000001"
	valid := MaintenanceUpgradeCommand{JobID: jobID, ReleaseID: "quarantinekeyctl-m4404a",
		TargetVersion: "m4.404a", Architecture: "amd64", SHA256: strings.Repeat("a", 64),
		Size: 1024, Signature: base64.RawStdEncoding.EncodeToString(make([]byte, 64))}
	if !ValidMaintenanceUpgradeCommand(valid) {
		t.Fatal("valid fixed maintenance command rejected")
	}
	for _, mutate := range []func(*MaintenanceUpgradeCommand){
		func(v *MaintenanceUpgradeCommand) { v.JobID = "bad" },
		func(v *MaintenanceUpgradeCommand) { v.ReleaseID = "unsafe\nrelease" },
		func(v *MaintenanceUpgradeCommand) { v.TargetVersion = "../bad" },
		func(v *MaintenanceUpgradeCommand) { v.Architecture = "386" },
		func(v *MaintenanceUpgradeCommand) { v.SHA256 = strings.Repeat("A", 64) },
		func(v *MaintenanceUpgradeCommand) { v.Size = 128<<20 + 1 },
		func(v *MaintenanceUpgradeCommand) { v.Signature = "bad" },
	} {
		candidate := valid
		mutate(&candidate)
		if ValidMaintenanceUpgradeCommand(candidate) {
			t.Fatalf("unsafe maintenance command accepted: %+v", candidate)
		}
	}
	maintenanceAck := []MaintenanceUpgradeAck{{JobID: jobID, Status: "activated"}}
	if body, ok := marshalHeartbeatAllRequest(cfg, nil, nil, nil, maintenanceAck, nil); !ok || len(body) == 0 {
		t.Fatalf("valid maintenance ack rejected: ok=%v bytes=%d", ok, len(body))
	}
	if body, ok := marshalHeartbeatAllRequest(cfg, nil,
		[]UpgradeAck{{JobID: jobID, Status: "staged"}}, nil, maintenanceAck, nil); ok || body != nil {
		t.Fatal("maintenance and daemon upgrade acks were co-delivered")
	}
}

func TestDaemonAndConfigWireRequireEpochDigestBinding(t *testing.T) {
	jobID := "00000000-0000-4000-8000-000000000001"
	signature := base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	upgrade := UpgradeCommand{JobID: jobID, ClaimEpoch: 2, ReleaseID: "agent-v2",
		TargetVersion: "v2", Architecture: "amd64", SHA256: strings.Repeat("a", 64),
		Size: 1024, Signature: signature}
	config := ConfigCommand{JobID: jobID, ClaimEpoch: 3, ConfigID: "config-r2", Revision: 2,
		SHA256: strings.Repeat("b", 64), Size: 512, Signature: signature}
	if !ValidUpgradeCommand(upgrade) || !ValidConfigCommand(config) {
		t.Fatal("valid epoch-bound control command rejected")
	}
	upgrade.ClaimEpoch = 0
	config.SHA256 = strings.ToUpper(config.SHA256)
	if ValidUpgradeCommand(upgrade) || ValidConfigCommand(config) {
		t.Fatal("unbound control command accepted")
	}
	cfg := Config{Hostname: "web01", Version: "v1", EnrollToken: "token"}
	if body, ok := marshalHeartbeatControlRequest(cfg, nil, []UpgradeAck{{
		JobID: jobID, ClaimEpoch: 2, SHA256: strings.Repeat("a", 64), Status: "staged",
	}}, nil); !ok || len(body) == 0 {
		t.Fatal("valid epoch-bound daemon acknowledgement rejected")
	}
	if body, ok := marshalHeartbeatControlRequest(cfg, nil, nil, []ConfigAck{{
		JobID: jobID, ClaimEpoch: 3, SHA256: strings.Repeat("b", 64), Status: "succeeded",
	}}); !ok || len(body) == 0 {
		t.Fatal("valid epoch-bound config acknowledgement rejected")
	}
}

func TestHeartbeatRejectsInvalidAckBeforeEnrollment(t *testing.T) {
	client := &Client{cfg: Config{Endpoint: "https://center.invalid", Hostname: "web01", Version: "test"}}
	for _, acks := range [][]CommandAck{
		{{ID: "not-a-command-uuid", Status: "acked"}},
		{
			{ID: "abcdefab-cdef-4abc-8def-abcdefabcdef", Status: "acked"},
			{ID: "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF", Status: "failed"},
		},
	} {
		_, err := client.Heartbeat(context.Background(), acks)
		if !errors.Is(err, errHeartbeatFailed) || errors.Is(err, errEnrollmentFailed) {
			t.Fatalf("Heartbeat() error = %v, want local heartbeat rejection before enrollment", err)
		}
	}
}

func TestMarshalEnrollRequestBoundsSensitiveInput(t *testing.T) {
	cfg := Config{EnrollToken: "token", Hostname: "web01", Version: "test"}
	body, ok := marshalEnrollRequest(cfg, []byte("csr"))
	if !ok || len(body) == 0 || len(body) > maxEnrollRequestBytes {
		t.Fatalf("valid enrollment body = %d bytes, valid %v", len(body), ok)
	}
	for _, tc := range []struct {
		cfg Config
		csr []byte
	}{
		{cfg: Config{Hostname: "web01"}, csr: []byte("csr")},
		{cfg: Config{EnrollToken: strings.Repeat("t", maxEnrollTokenBytes+1)}, csr: []byte("csr")},
		{cfg: cfg, csr: nil},
		{cfg: cfg, csr: bytes.Repeat([]byte("c"), maxCSRPEMBytes+1)},
	} {
		if body, ok := marshalEnrollRequest(tc.cfg, tc.csr); ok || body != nil {
			t.Fatalf("unsafe enrollment accepted: valid=%v bytes=%d", ok, len(body))
		}
	}
}

func TestMakeCSRRejectsUnsafeSubjectBeforeDER(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{cfg: Config{Hostname: "unsafe\nsubject"}, key: key}
	csr, err := client.makeCSR()
	if !errors.Is(err, errEnrollmentFailed) || csr != nil {
		t.Fatalf("makeCSR() = %d bytes, %v; want fixed rejection", len(csr), err)
	}
}

func TestNormalizeEndpointRequiresCredentialFreeHTTPSOrigin(t *testing.T) {
	const secret = "endpoint-secret-sentinel"
	invalid := []string{
		"http://center.invalid:8443",
		"https://user:" + secret + "@center.invalid:8443",
		"https://center.invalid:8443/prefix",
		"https://center.invalid:8443?route=enroll",
		"https://center.invalid:8443#fragment",
		"center.invalid:8443",
		"HTTPS://center.invalid:8443",
		"https://center.invalid:",
		"https://center.invalid:0",
		"https://center.invalid:65536",
		"https://center.invalid:8443//",
		"https://center.invalid:8443/%2f",
		"https://center.invalid:8443" + strings.Repeat("x", maxEndpointBytes),
	}
	for _, endpoint := range invalid {
		if normalized, ok := NormalizeEndpoint(endpoint); ok || normalized != "" {
			t.Fatalf("NormalizeEndpoint(%q) = %q,%v, want rejection", endpoint, normalized, ok)
		}
		_, err := New(Config{Endpoint: endpoint, CAPath: filepath.Join(t.TempDir(), secret)}, nil)
		if !errors.Is(err, errTransportConfig) || strings.Contains(err.Error(), secret) {
			t.Fatalf("New(%q) error = %q, want fixed pre-I/O rejection", endpoint, err)
		}
	}
	for input, want := range map[string]string{
		"https://center.invalid":       "https://center.invalid",
		"https://center.invalid:8443":  "https://center.invalid:8443",
		"https://center.invalid:8443/": "https://center.invalid:8443",
		"https://[2001:db8::1]:8443":   "https://[2001:db8::1]:8443",
		"https://[2001:db8::1]:8443/":  "https://[2001:db8::1]:8443",
	} {
		if normalized, ok := NormalizeEndpoint(input); !ok || normalized != want {
			t.Fatalf("NormalizeEndpoint(%q) = %q,%v, want %q,true", input, normalized, ok, want)
		}
	}
}

func TestValidOutboundBatchRejectsInvalidSequence(t *testing.T) {
	tests := [][]model.Event{
		{{Seq: 0}},
		{{Seq: 2}, {Seq: 2}},
		{{Seq: model.MaxEventSequence + 1}},
	}
	for _, events := range tests {
		if _, ok := validOutboundBatch(events); ok {
			t.Fatalf("validOutboundBatch(%v) accepted", events)
		}
	}
	if maxSeq, ok := validOutboundBatch([]model.Event{{Seq: 2}, {Seq: 1}}); !ok || maxSeq != 2 {
		t.Fatalf("out-of-order unique batch = max %d valid %v, want max 2 valid", maxSeq, ok)
	}
	if maxSeq, ok := validOutboundBatch([]model.Event{{Seq: model.MaxEventSequence}}); !ok || maxSeq != model.MaxEventSequence {
		t.Fatalf("maximum representable batch = max %d valid %v", maxSeq, ok)
	}
}

func TestDecodeLimitedJSONRejectsOversizeAndTrailingValues(t *testing.T) {
	for _, body := range []string{
		`{"ok":true}{"ok":false}`,
		`{"ok":true}` + strings.Repeat(" ", 32),
	} {
		var got heartbeatResponse
		limit := int64(len(`{"ok":true}`) + 1)
		if err := decodeLimitedJSON(strings.NewReader(body), limit, &got); !errors.Is(err, errInvalidResponse) {
			t.Fatalf("decodeLimitedJSON() error = %v, want fixed invalid response", err)
		}
	}
}

func TestActivateRejectsInvalidCertificateIdentityAndUsage(t *testing.T) {
	_, tc, caPath := newTestCenter(t, "unused")
	pool, err := loadCAPool(caPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{caPool: pool, key: key}
	tests := []struct {
		name string
		cn   string
		eku  []x509.ExtKeyUsage
	}{
		{name: "non canonical identity", cn: "agent-with-log-injection\nvalue", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{name: "wrong extended usage", cn: "00000000-0000-4000-8000-000000000001", eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certPEM := issueTestClientCertificate(t, client.key, tc.caCert, tc.caKey, tt.cn, tt.eku)
			if err := client.activate(certPEM); !errors.Is(err, errInvalidResponse) {
				t.Fatalf("activate() error = %v, want fixed invalid response", err)
			}
		})
	}
}

func issueTestClientCertificate(t *testing.T, key *ecdsa.PrivateKey, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, cn string, eku []x509.ExtKeyUsage) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: issuer.SerialNumber,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func responseClient(status int, body string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(bytes.NewBufferString(body)),
			Header:     make(http.Header),
		}, nil
	})}
}
