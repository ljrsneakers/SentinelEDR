package ingest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/pki"
	"github.com/sentineledr/center/internal/storage"
)

const (
	testAckID1 = "00000000-0000-4000-8000-000000000001"
	testAckID2 = "00000000-0000-4000-8000-000000000002"
)

func TestValidEnrollRequestBoundsDynamicFields(t *testing.T) {
	valid := EnrollRequest{Token: "token", Hostname: "web01", Version: "test", CSRPEM: "csr"}
	if !validEnrollRequest(valid) {
		t.Fatal("valid enrollment request rejected")
	}
	tests := []EnrollRequest{
		{Hostname: "web01", Version: "test", CSRPEM: "csr"},
		{Token: strings.Repeat("t", maxEnrollTokenBytes+1), CSRPEM: "csr"},
		{Token: "token\nvalue", CSRPEM: "csr"},
		{Token: "token", Hostname: strings.Repeat("h", maxHostnameBytes+1), CSRPEM: "csr"},
		{Token: "token", Hostname: "web\x00host", CSRPEM: "csr"},
		{Token: "token", Version: strings.Repeat("v", maxVersionBytes+1), CSRPEM: "csr"},
		{Token: "token", Version: "version\rvalue", CSRPEM: "csr"},
		{Token: "token"},
		{Token: "token", CSRPEM: strings.Repeat("c", maxCSRPEMBytes+1)},
	}
	for _, req := range tests {
		if validEnrollRequest(req) {
			t.Fatalf("unsafe enrollment request accepted: token=%d hostname=%d version=%d csr=%d",
				len(req.Token), len(req.Hostname), len(req.Version), len(req.CSRPEM))
		}
	}
}

func TestValidHeartbeatRequestBoundsAndDeduplicatesAcks(t *testing.T) {
	valid := HeartbeatRequest{Hostname: "web01", Version: "test", Acks: []CommandAck{
		{ID: testAckID1, Status: storage.CmdAcked},
		{ID: testAckID2, Status: storage.CmdFailed, Detail: "command execution failed"},
	}}
	if !validHeartbeatRequest(valid) {
		t.Fatal("valid heartbeat request rejected")
	}
	tooMany := make([]CommandAck, maxHeartbeatAcks+1)
	for i := range tooMany {
		tooMany[i] = CommandAck{ID: testAckID1, Status: storage.CmdAcked}
	}
	tests := []HeartbeatRequest{
		{Hostname: strings.Repeat("h", maxHostnameBytes+1)},
		{Version: "unsafe\nversion"},
		{Acks: tooMany},
		{Acks: []CommandAck{{ID: "cmd-1", Status: storage.CmdAcked}}},
		{Acks: []CommandAck{{ID: testAckID1, Status: storage.CmdPending}}},
		{Acks: []CommandAck{{ID: testAckID1, Status: storage.CmdFailed, Detail: strings.Repeat("d", maxCommandAckDetailBytes+1)}}},
		{Acks: []CommandAck{{ID: testAckID1, Status: storage.CmdFailed, Detail: "unsafe\tvalue"}}},
		{Acks: []CommandAck{{ID: testAckID1, Status: storage.CmdAcked}, {ID: strings.ToUpper(testAckID1), Status: storage.CmdAcked}}},
		{
			UpgradeAcks: []UpgradeAck{{JobID: testAckID1, Status: "staged"}},
			ConfigAcks:  []ConfigAck{{JobID: testAckID2, Status: "staged"}},
		},
		{
			UpgradeAcks:     []UpgradeAck{{JobID: testAckID1, Status: "staged"}},
			MaintenanceAcks: []MaintenanceUpgradeAck{{JobID: testAckID2, Status: "activated"}},
		},
		{MaintenanceAcks: []MaintenanceUpgradeAck{{JobID: testAckID1, Status: "unknown"}}},
	}
	for _, req := range tests {
		if validHeartbeatRequest(req) {
			t.Fatalf("unsafe heartbeat accepted: hostname=%d version=%d acks=%d", len(req.Hostname), len(req.Version), len(req.Acks))
		}
	}
}

func TestValidHeartbeatRequestAcceptsEpochBoundUpgradeAndConfigAcks(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, request := range []HeartbeatRequest{
		{Version: "m4.413b", UpgradeAcks: []UpgradeAck{{
			JobID: testAckID1, ClaimEpoch: 2, SHA256: digest, Status: "staged",
		}}},
		{ConfigAcks: []ConfigAck{{
			JobID: testAckID2, ClaimEpoch: 3, SHA256: digest, Status: "succeeded",
		}}},
	} {
		if !validHeartbeatRequest(request) {
			t.Fatalf("valid epoch-bound acknowledgement rejected: %+v", request)
		}
	}
	for _, request := range []HeartbeatRequest{
		{UpgradeAcks: []UpgradeAck{{JobID: testAckID1, ClaimEpoch: 0, SHA256: digest, Status: "staged"}}},
		{ConfigAcks: []ConfigAck{{JobID: testAckID2, ClaimEpoch: 1, SHA256: strings.ToUpper(digest), Status: "staged"}}},
	} {
		if validHeartbeatRequest(request) {
			t.Fatalf("invalid epoch-bound acknowledgement accepted: %+v", request)
		}
	}
}

func TestDecodeJSONRequiresOneBoundedUTF8Document(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		max  int64
	}{
		{name: "second document", body: []byte(`{} {}`), max: 64},
		{name: "invalid utf8", body: []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}, max: 64},
		{name: "over limit", body: []byte(`{}` + strings.Repeat(" ", 64)), max: 16},
		{name: "unsafe configured limit", body: []byte(`{}`), max: maxBatchRequestBytes + 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(tc.body))
			w := httptest.NewRecorder()
			var dst HeartbeatRequest
			err := decodeJSON(w, r, tc.max, false, &dst)
			if !errors.Is(err, errInvalidRequest) || strings.Contains(err.Error(), string(tc.body)) {
				t.Fatalf("decodeJSON() error = %q, want fixed rejection", err)
			}
		})
	}

	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"hostname":"web01"}`))
	var dst HeartbeatRequest
	if err := decodeJSON(httptest.NewRecorder(), r, 64, false, &dst); err != nil || dst.Hostname != "web01" {
		t.Fatalf("valid document decode = %+v, %v", dst, err)
	}
}

func TestEnrollRejectsMalformedCSRBeforeTokenRedemption(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	tokens := NewMemTokenStore([]string{"token-survives"})
	server := NewServer(ca, tokens, NewMemSeqTracker(), &captureSink{}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})

	badBody, _ := json.Marshal(EnrollRequest{Token: "token-survives", CSRPEM: "not a csr"})
	bad := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(badBody))
	badResult := httptest.NewRecorder()
	server.handleEnroll(badResult, bad)
	if badResult.Code != http.StatusBadRequest || tokens.Len() != 1 || strings.Contains(badResult.Body.String(), "not a csr") {
		t.Fatalf("malformed CSR result = %d remaining=%d body=%q", badResult.Code, tokens.Len(), badResult.Body.String())
	}

	_, csr := genKeyCSR(t)
	goodBody, _ := json.Marshal(EnrollRequest{Token: "token-survives", CSRPEM: string(csr)})
	good := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(goodBody))
	goodResult := httptest.NewRecorder()
	server.handleEnroll(goodResult, good)
	if goodResult.Code != http.StatusOK || tokens.Len() != 0 {
		t.Fatalf("valid retry result = %d remaining=%d body=%q", goodResult.Code, tokens.Len(), goodResult.Body.String())
	}
}

func TestHeartbeatRejectsInvalidAckBeforeAnyStoreCall(t *testing.T) {
	store := &fakeAgentStore{exists: true}
	cmds := &identityCommandStore{}
	server := &Server{store: store, cmds: cmds, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	body, _ := json.Marshal(HeartbeatRequest{Acks: []CommandAck{{ID: testAckID1, Status: storage.CmdPending}}})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: "00000000-0000-4000-8000-000000000099"},
	}}}
	w := httptest.NewRecorder()
	server.handleHeartbeat(w, r)
	_, beats := store.snapshot()
	if w.Code != http.StatusBadRequest || len(beats) != 0 || len(cmds.acks) != 0 || cmds.pendingAgent != "" {
		t.Fatalf("invalid heartbeat result = %d beats=%d acks=%d pending=%q",
			w.Code, len(beats), len(cmds.acks), cmds.pendingAgent)
	}
}

func TestIngressDependencyErrorsDoNotReachLogs(t *testing.T) {
	const secret = "database-dsn-and-credential-sentinel"
	ca, err := pki.LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	server := NewServer(ca, failingTokenStore{err: errors.New(secret)}, NewMemSeqTracker(), &captureSink{}, nil, log, Config{})
	_, csr := genKeyCSR(t)
	body, _ := json.Marshal(EnrollRequest{Token: "token", Hostname: "web01", CSRPEM: string(csr)})
	w := httptest.NewRecorder()
	server.handleEnroll(w, httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(body)))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(logs.String(), secret) {
		t.Fatalf("token failure result = %d logs=%q", w.Code, logs.String())
	}

	logs.Reset()
	server.store = &fakeAgentStore{exists: true, beatErr: errors.New(secret)}
	heartbeat := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(`{}`))
	heartbeat.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: "00000000-0000-4000-8000-000000000099"},
	}}}
	heartbeatResult := httptest.NewRecorder()
	server.handleHeartbeat(heartbeatResult, heartbeat)
	if heartbeatResult.Code != http.StatusServiceUnavailable || strings.Contains(logs.String(), secret) {
		t.Fatalf("heartbeat failure result = %d logs=%q", heartbeatResult.Code, logs.String())
	}
}

func TestNewServerClampsUnsafeBatchRequestLimit(t *testing.T) {
	server := NewServer(nil, nil, nil, nil, nil, nil, Config{MaxBatchByte: maxBatchRequestBytes + 1})
	if server.cfg.MaxBatchByte != maxBatchRequestBytes {
		t.Fatalf("MaxBatchByte = %d, want %d", server.cfg.MaxBatchByte, maxBatchRequestBytes)
	}
}

// 编译期断言测试使用的 Store 仍满足接口，避免后续扩展静默削弱用例。
var _ AgentStore = (*fakeAgentStore)(nil)
var _ storage.CommandStore = (*identityCommandStore)(nil)
