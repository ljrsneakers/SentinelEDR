package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// testCenter is a minimal stand-in for the center ingest server: it signs CSRs
// at /api/v1/enroll and dedups batches at /api/v1/events:batch, over the same
// mTLS contract the real center uses.
type testCenter struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey

	mu         sync.Mutex
	token      string // one-time
	enrollHits int
	highest    map[string]uint64 // agentID -> highest accepted seq
	ingested   []model.Event
	agentSeq   int
	beats      []beatRecord
	beatNotOK  bool // when true, /heartbeat replies ok=false

	// M2.6 command channel: queued is handed out on the next heartbeat (then
	// cleared); gotAcks accumulates every ack the agent echoes back.
	queued              []Command
	gotAcks             []CommandAck
	hostResponse        *HostResponseCommand
	gotHostResponseAcks []HostResponseAck
}

// beatRecord is one heartbeat the test center received, with the agent id taken
// from the presented client cert (proving mTLS identity, not a body field).
type beatRecord struct {
	agentID  string
	hostname string
	version  string
}

func newTestCenter(t *testing.T, token string) (*httptest.Server, *testCenter, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(der)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	tc := &testCenter{caCert: caCert, caKey: caKey, token: token, highest: map[string]uint64{}}

	// Server cert (ServerAuth, SAN 127.0.0.1) signed by the CA.
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ingest"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("server cert: %v", err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	ts := httptest.NewUnstartedServer(tc.handler())
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return ts, tc, caPath
}

func (tc *testCenter) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/enroll", tc.enroll)
	mux.HandleFunc("/api/v1/events:batch", tc.batch)
	mux.HandleFunc("/api/v1/heartbeat", tc.heartbeat)
	return mux
}

func (tc *testCenter) heartbeat(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client cert required", http.StatusUnauthorized)
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	var req heartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	tc.mu.Lock()
	tc.beats = append(tc.beats, beatRecord{agentID: agentID, hostname: req.Hostname, version: req.Version})
	tc.gotAcks = append(tc.gotAcks, req.Acks...)
	tc.gotHostResponseAcks = append(tc.gotHostResponseAcks, req.HostResponseAcks...)
	fail := tc.beatNotOK
	// Hand out queued commands once, then clear so a later beat doesn't re-send.
	cmds := tc.queued
	tc.queued = nil
	hostResponse := tc.hostResponse
	tc.mu.Unlock()
	writeJSON(w, heartbeatResponse{OK: !fail, Commands: cmds, HostResponse: hostResponse})
}

func (tc *testCenter) enroll(w http.ResponseWriter, r *http.Request) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.enrollHits++
	var req enrollRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Token == "" || req.Token != tc.token {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	tc.token = "" // one-time

	blk, _ := pem.Decode([]byte(req.CSRPEM))
	if blk == nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	tc.agentSeq++
	agentID := fmt.Sprintf("00000000-0000-4000-8000-%012x", tc.agentSeq)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(100 + tc.agentSeq)),
		Subject:      pkix.Name{CommonName: agentID},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tc.caCert, csr.PublicKey, tc.caKey)
	if err != nil {
		http.Error(w, "sign failed", http.StatusInternalServerError)
		return
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.caCert.Raw})
	fingerprint := sha256.Sum256(der)
	writeJSON(w, enrollResponse{
		AgentID: agentID, CertPEM: string(certPEM), CACertPEM: string(caPEM),
		Fingerprint: fmt.Sprintf("%x", fingerprint[:]), NotAfter: tmpl.NotAfter,
	})
}

func (tc *testCenter) batch(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client cert required", http.StatusUnauthorized)
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	var req batchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	high := tc.highest[agentID]
	accepted := 0
	var maxSeq uint64
	for _, e := range req.Events {
		if e.Seq > maxSeq {
			maxSeq = e.Seq
		}
		if e.Seq > high {
			tc.ingested = append(tc.ingested, e)
			accepted++
		}
	}
	if maxSeq > high {
		tc.highest[agentID] = maxSeq
	}
	writeJSON(w, batchResponse{AckedSeq: tc.highest[agentID], Accepted: accepted})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newClient(t *testing.T, ts *httptest.Server, caPath, token string) (*Client, string, string) {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")
	c, err := New(Config{
		Endpoint:    ts.URL,
		EnrollToken: token,
		CAPath:      caPath,
		CertPath:    certPath,
		KeyPath:     keyPath,
		Hostname:    "web01",
		Version:     "test",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c, certPath, keyPath
}

func TestEnrollOnFirstSendThenReuse(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "tok-1")
	c, certPath, _ := newClient(t, ts, caPath, "tok-1")

	if c.AgentID() != "" {
		t.Fatalf("agent id set before enroll")
	}
	ctx := context.Background()
	if err := c.Send(ctx, []model.Event{{Seq: 1, Type: model.EventSSH}}); err != nil {
		t.Fatalf("send 1: %v", err)
	}
	if c.AgentID() == "" {
		t.Fatalf("agent id empty after enroll")
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("client cert not persisted: %v", err)
	}

	// Second send reuses the mTLS client — no second enrollment.
	if err := c.Send(ctx, []model.Event{{Seq: 2, Type: model.EventFIM}}); err != nil {
		t.Fatalf("send 2: %v", err)
	}
	tc.mu.Lock()
	hits, ingested := tc.enrollHits, len(tc.ingested)
	tc.mu.Unlock()
	if hits != 1 {
		t.Fatalf("enroll hit %d times, want 1", hits)
	}
	if ingested != 2 {
		t.Fatalf("center ingested %d events, want 2", ingested)
	}
}

func TestCachedCertSkipsEnrollment(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "tok-2")
	dir := t.TempDir()
	cfg := Config{
		Endpoint: ts.URL, EnrollToken: "tok-2", CAPath: caPath,
		CertPath: filepath.Join(dir, "agent.crt"), KeyPath: filepath.Join(dir, "agent.key"),
		Hostname: "web01",
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	c1, err := New(cfg, log)
	if err != nil {
		t.Fatalf("new c1: %v", err)
	}
	if err := c1.Send(context.Background(), []model.Event{{Seq: 1}}); err != nil {
		t.Fatalf("c1 send: %v", err)
	}

	// A fresh client over the same key/cert files must not re-enroll (token is
	// already consumed) and must be immediately ready.
	c2, err := New(cfg, log)
	if err != nil {
		t.Fatalf("new c2: %v", err)
	}
	if c2.AgentID() == "" {
		t.Fatalf("c2 not ready from cached cert")
	}
	if err := c2.Send(context.Background(), []model.Event{{Seq: 2}}); err != nil {
		t.Fatalf("c2 send: %v", err)
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.enrollHits != 1 {
		t.Fatalf("enroll hit %d times across two clients, want 1", tc.enrollHits)
	}
}

func TestResendIsDeduplicated(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "tok-3")
	c, _, _ := newClient(t, ts, caPath, "tok-3")
	ctx := context.Background()
	batch := []model.Event{{Seq: 1}, {Seq: 2}, {Seq: 3}}
	if err := c.Send(ctx, batch); err != nil {
		t.Fatalf("send: %v", err)
	}
	// Resend the same seqs (simulates a lost ack): center dedups, no error.
	if err := c.Send(ctx, batch); err != nil {
		t.Fatalf("resend: %v", err)
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if len(tc.ingested) != 3 {
		t.Fatalf("center ingested %d events after resend, want 3 (deduped)", len(tc.ingested))
	}
}

func TestEnrollFailsWithBadToken(t *testing.T) {
	ts, _, caPath := newTestCenter(t, "right-token")
	c, _, _ := newClient(t, ts, caPath, "wrong-token")
	err := c.Send(context.Background(), []model.Event{{Seq: 1}})
	if err == nil {
		t.Fatalf("send succeeded with wrong enrollment token")
	}
}

func TestHeartbeatEnrollsThenBeats(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "hb-tok")
	c, _, _ := newClient(t, ts, caPath, "hb-tok")

	// A heartbeat on a not-yet-enrolled client lazily enrolls, then beats.
	if _, err := c.Heartbeat(context.Background(), nil); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	id := c.AgentID()
	if id == "" {
		t.Fatalf("agent id empty after heartbeat enroll")
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.enrollHits != 1 {
		t.Fatalf("enroll hits = %d, want 1", tc.enrollHits)
	}
	if len(tc.beats) != 1 {
		t.Fatalf("center got %d beats, want 1", len(tc.beats))
	}
	if b := tc.beats[0]; b.agentID != id || b.hostname != "web01" || b.version != "test" {
		t.Fatalf("beat = %+v, want agent=%s hostname=web01 version=test", b, id)
	}
}

func TestSendAndHeartbeatShareOneEnrollment(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "hb-tok2")
	c, _, _ := newClient(t, ts, caPath, "hb-tok2")
	ctx := context.Background()

	if err := c.Send(ctx, []model.Event{{Seq: 1}}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if _, err := c.Heartbeat(ctx, nil); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.enrollHits != 1 {
		t.Fatalf("enroll hits = %d across send+heartbeat, want 1 (cert reused)", tc.enrollHits)
	}
	if len(tc.beats) != 1 {
		t.Fatalf("beats = %d, want 1", len(tc.beats))
	}
}

func TestHeartbeatNotOKIsError(t *testing.T) {
	ts, tc, caPath := newTestCenter(t, "hb-tok3")
	tc.mu.Lock()
	tc.beatNotOK = true
	tc.mu.Unlock()
	c, _, _ := newClient(t, ts, caPath, "hb-tok3")

	if _, err := c.Heartbeat(context.Background(), nil); err == nil {
		t.Fatalf("expected error when center replies ok=false")
	}
}

// TestHeartbeatCarriesCommandsAndAcks exercises the M2.6 command channel end to
// end at the transport layer: the center queues a command, the agent receives it
// on the beat, then echoes an ack on the following beat which the center records.
func TestHeartbeatCarriesCommandsAndAcks(t *testing.T) {
	const commandID = "00000000-0000-4000-8000-000000000001"
	ts, tc, caPath := newTestCenter(t, "hb-cmd")
	c, _, _ := newClient(t, ts, caPath, "hb-cmd")
	ctx := context.Background()

	// Center has one pending block command for whoever beats next.
	tc.mu.Lock()
	tc.queued = []Command{{ID: commandID, Action: "block_ip", IP: "203.0.113.7", Reason: "ssh brute", TTLSec: 3600}}
	tc.mu.Unlock()

	// First beat (no acks yet) pulls the command down.
	cmds, err := c.Heartbeat(ctx, nil)
	if err != nil {
		t.Fatalf("heartbeat 1: %v", err)
	}
	if len(cmds) != 1 {
		t.Fatalf("got %d commands, want 1", len(cmds))
	}
	if cmds[0].ID != commandID || cmds[0].Action != "block_ip" || cmds[0].IP != "203.0.113.7" || cmds[0].TTLSec != 3600 {
		t.Fatalf("command = %+v, want %s/block_ip/203.0.113.7/3600", cmds[0], commandID)
	}

	// Second beat echoes the ack; center should record it and hand out nothing new.
	ack := []CommandAck{{ID: commandID, Status: "acked"}}
	cmds2, err := c.Heartbeat(ctx, ack)
	if err != nil {
		t.Fatalf("heartbeat 2: %v", err)
	}
	if len(cmds2) != 0 {
		t.Fatalf("got %d commands on 2nd beat, want 0 (already delivered)", len(cmds2))
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if len(tc.gotAcks) != 1 || tc.gotAcks[0].ID != commandID || tc.gotAcks[0].Status != "acked" {
		t.Fatalf("center acks = %+v, want one acked %s", tc.gotAcks, commandID)
	}
}

func TestHeartbeatHostResponseRequiresExplicitConsumerAndCarriesAck(t *testing.T) {
	const requestID = "37800000-0000-4000-8000-000000000001"
	ts, tc, caPath := newTestCenter(t, "hb-host-response")
	c, _, _ := newClient(t, ts, caPath, "hb-host-response")
	tc.mu.Lock()
	tc.hostResponse = &HostResponseCommand{
		RequestID: requestID, SourceEventID: "37800000-0000-4000-8000-000000000002",
		Action: "terminate_process", BootID: "37800000-0000-4000-8000-000000000003",
		PID: 42, ExpectedStartTicks: 43, ExpectedExecutableDevice: 44,
		ExpectedExecutableInode: 45, ExpectedUID: 1000,
	}
	tc.mu.Unlock()

	if _, _, _, err := c.HeartbeatControls(context.Background(), nil, nil, nil); err == nil {
		t.Fatal("legacy heartbeat silently discarded a host response")
	}
	_, upgrade, config, command, err := c.HeartbeatHostResponseControls(context.Background(), nil, nil, nil,
		[]HostResponseAck{{RequestID: requestID, Status: "executing"}})
	if err != nil || upgrade != nil || config != nil || command == nil || command.RequestID != requestID {
		t.Fatalf("host response heartbeat = upgrade:%+v config:%+v command:%+v err:%v", upgrade, config, command, err)
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if len(tc.gotHostResponseAcks) != 1 || tc.gotHostResponseAcks[0].RequestID != requestID ||
		tc.gotHostResponseAcks[0].Status != "executing" {
		t.Fatalf("host response acks = %+v", tc.gotHostResponseAcks)
	}
}

func TestMissingCAIsConfigError(t *testing.T) {
	_, err := New(Config{
		Endpoint: "https://localhost:8443", CAPath: filepath.Join(t.TempDir(), "absent.crt"),
		CertPath: filepath.Join(t.TempDir(), "c"), KeyPath: filepath.Join(t.TempDir(), "k"),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatalf("expected error when CA file is missing")
	}
}
