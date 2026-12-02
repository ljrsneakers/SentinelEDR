package ingest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/pki"
	"github.com/sentineledr/center/internal/storage"
)

const serverName = "sentineledr-ingest"

// captureSink records ingested events for assertions.
type captureSink struct {
	mu     sync.Mutex
	events []Event
	err    error
}

// identityCommandStore 记录 drainCommands 传给待发查询和 ACK 的证书 agent 身份,
// 并返回一条固定命令供响应映射断言。
type identityCommandStore struct {
	pendingAgent string
	ackAgents    []string
	acks         []storage.CommandResult
}

func (s *identityCommandStore) EnqueueCommand(context.Context, storage.CommandRow) (string, error) {
	return "", nil
}

func (s *identityCommandStore) PendingCommands(_ context.Context, agentID string, _ int) ([]storage.Command, error) {
	s.pendingAgent = agentID
	return []storage.Command{{
		ID: "00000000-0000-4000-8000-000000000002", Action: storage.CmdBlockIP,
		IP: "45.9.148.99", TTLSec: 60, EnqueueSeq: 1,
		CreatedAt: time.Date(2026, 8, 18, 3, 0, 0, 0, time.UTC),
	}}, nil
}

func (s *identityCommandStore) AckCommand(_ context.Context, agentID string, res storage.CommandResult) error {
	s.ackAgents = append(s.ackAgents, agentID)
	s.acks = append(s.acks, res)
	return nil
}

type failingTokenStore struct{ err error }

func (s failingTokenStore) Claim(context.Context, string, string, string, string) (storage.EnrollmentGrant, bool, error) {
	return storage.EnrollmentGrant{}, false, s.err
}

func (s *captureSink) Ingest(_ context.Context, _ string, evs []Event) error {
	if s.err != nil {
		return s.err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evs...)
	return nil
}

func (s *captureSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func genKeyCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func newTestServer(t *testing.T, tokens []string) (*httptest.Server, *captureSink, *pki.CA) {
	ts, sink, ca, _ := newTestServerWithStore(t, tokens, nil)
	return ts, sink, ca
}

// newTestServerWithStore is newTestServer with an injectable AgentStore so the
// heartbeat tests can assert persistence (nil store == bring-up mode).
func newTestServerWithStore(t *testing.T, tokens []string, store AgentStore) (*httptest.Server, *captureSink, *pki.CA, AgentStore) {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	sink := &captureSink{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(ca, NewMemTokenStore(tokens), NewMemSeqTracker(), sink, store, log,
		Config{ServerName: serverName, ServerDNS: []string{serverName}})
	tlsCfg, err := srv.TLSConfig()
	if err != nil {
		t.Fatalf("tls: %v", err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, sink, ca, store
}

// serverAuthClient trusts the CA but presents no client cert (for /enroll).
func serverAuthClient(ca *pki.CA) *http.Client {
	pool := ca.Pool()
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: serverName,
	}}}
}

// mtlsClient presents the issued client cert (for /events:batch).
func mtlsClient(t *testing.T, ca *pki.CA, key *ecdsa.PrivateKey, certPEM string) *http.Client {
	t.Helper()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		t.Fatalf("x509 keypair: %v", err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool(), ServerName: serverName, Certificates: []tls.Certificate{cert},
	}}}
}

func enroll(t *testing.T, c *http.Client, url, token string) (*http.Response, EnrollResponse) {
	t.Helper()
	_, csr := genKeyCSR(t)
	body, _ := json.Marshal(EnrollRequest{Token: token, Hostname: "web01", Version: "test", CSRPEM: string(csr)})
	resp, err := c.Post(url+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("enroll post: %v", err)
	}
	var er EnrollResponse
	_ = json.NewDecoder(resp.Body).Decode(&er)
	_ = resp.Body.Close()
	return resp, er
}

func postBatch(t *testing.T, c *http.Client, url string, evs []Event) (*http.Response, BatchResponse) {
	t.Helper()
	body, _ := json.Marshal(BatchRequest{Events: evs})
	resp, err := c.Post(url+"/api/v1/events:batch", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("batch post: %v", err)
	}
	var br BatchResponse
	_ = json.NewDecoder(resp.Body).Decode(&br)
	_ = resp.Body.Close()
	return resp, br
}

func postHeartbeat(t *testing.T, c *http.Client, url string, req HeartbeatRequest) (*http.Response, HeartbeatResponse) {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := c.Post(url+"/api/v1/heartbeat", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("heartbeat post: %v", err)
	}
	var hb HeartbeatResponse
	_ = json.NewDecoder(resp.Body).Decode(&hb)
	_ = resp.Body.Close()
	return resp, hb
}

// fakeAgentStore is a minimal AgentStore for heartbeat tests. It models one
// agent row that may or may not exist: UpdateHeartbeat returns ErrNotFound while
// absent (exercising the self-heal branch), and ProvisionAgent "creates" it.
// Every call is counted so tests can assert the exact code path taken.
type fakeAgentStore struct {
	mu          sync.Mutex
	exists      bool
	fingerprint string
	authErr     error
	provisions  int
	beats       []hbCall
	provErr     error // if set, ProvisionAgent fails (self-heal 503 path)
	beatErr     error // if set, UpdateHeartbeat fails for a present row (generic 503)
}

type hbCall struct{ agent, version, fingerprint string }

func (f *fakeAgentStore) AuthorizeAgent(_ context.Context, _ string, fingerprint string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authErr != nil {
		return f.authErr
	}
	if !f.exists {
		return storage.ErrNotFound
	}
	if f.fingerprint != "" && f.fingerprint != fingerprint {
		return storage.ErrAgentUnauthorized
	}
	return nil
}

func (f *fakeAgentStore) UpdateHeartbeat(_ context.Context, agent, version, fingerprint string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists {
		return storage.ErrNotFound
	}
	if f.authErr != nil {
		return f.authErr
	}
	if f.fingerprint != "" && f.fingerprint != fingerprint {
		return storage.ErrAgentUnauthorized
	}
	if f.beatErr != nil {
		return f.beatErr
	}
	f.beats = append(f.beats, hbCall{agent, version, fingerprint})
	return nil
}

func (f *fakeAgentStore) ProvisionAgent(_ context.Context, in storage.ProvisionInput) (storage.AgentRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.provisions++
	if f.provErr != nil {
		return storage.AgentRef{}, f.provErr
	}
	f.exists = true
	f.fingerprint = in.Fingerprint
	return storage.AgentRef{OrgID: storage.DefaultOrgID, ServerID: "srv-fake"}, nil
}

func (f *fakeAgentStore) snapshot() (provisions int, beats []hbCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.provisions, append([]hbCall(nil), f.beats...)
}

// resetTo clears the call counters and sets row presence. Enroll itself calls
// ProvisionAgent (store != nil), so tests reset after enroll to isolate what the
// heartbeat path does. It also models real state changing between enroll and the
// first beat (e.g. a center DB reset drops the row -> resetTo(false)).
func (f *fakeAgentStore) resetTo(exists bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exists = exists
	f.provisions = 0
	f.beats = nil
}

// enrollMTLS enrolls and returns an mTLS client plus the issued agent id.
func enrollMTLS(t *testing.T, ts *httptest.Server, ca *pki.CA, token string) (*http.Client, string) {
	t.Helper()
	key, csr := genKeyCSR(t)
	body, _ := json.Marshal(EnrollRequest{Token: token, Hostname: "web01", Version: "test", CSRPEM: string(csr)})
	resp, err := serverAuthClient(ca).Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	var er EnrollResponse
	_ = json.NewDecoder(resp.Body).Decode(&er)
	_ = resp.Body.Close()
	if er.AgentID == "" || er.CertPEM == "" {
		t.Fatalf("incomplete enroll response: %+v", er)
	}
	return mtlsClient(t, ca, key, er.CertPEM), er.AgentID
}

func TestHeartbeatRequiresClientCert(t *testing.T) {
	ts, _, ca := newTestServer(t, []string{"tok"})
	// serverAuthClient presents no client cert.
	r, _ := postHeartbeat(t, serverAuthClient(ca), ts.URL, HeartbeatRequest{})
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-cert heartbeat status = %d, want 401", r.StatusCode)
	}
}

func TestHeartbeatBringUpModeAcks(t *testing.T) {
	// nil store: liveness acknowledged but not persisted.
	ts, _, ca, _ := newTestServerWithStore(t, []string{"tok"}, nil)
	client, _ := enrollMTLS(t, ts, ca, "tok")
	r, hb := postHeartbeat(t, client, ts.URL, HeartbeatRequest{Version: "v9"})
	if r.StatusCode != http.StatusOK || !hb.OK {
		t.Fatalf("bring-up heartbeat = %d ok=%v, want 200 ok=true", r.StatusCode, hb.OK)
	}
}

func TestDrainCommandsBindsDeliveryAndAckToCertificateAgent(t *testing.T) {
	cmds := &identityCommandStore{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &Server{cmds: cmds, log: log}
	resp := HeartbeatResponse{OK: true}

	srv.drainCommands(context.Background(), "agent-cert-a", []CommandAck{{
		ID: "00000000-0000-4000-8000-000000000001", Status: storage.CmdAcked, Detail: "done",
	}}, &resp)

	if cmds.pendingAgent != "agent-cert-a" {
		t.Fatalf("pending identity = %q, want certificate agent", cmds.pendingAgent)
	}
	if len(cmds.ackAgents) != 1 || cmds.ackAgents[0] != "agent-cert-a" {
		t.Fatalf("ack identities = %v, want [agent-cert-a]", cmds.ackAgents)
	}
	if len(cmds.acks) != 1 || cmds.acks[0].ID != "00000000-0000-4000-8000-000000000001" {
		t.Fatalf("acks = %+v, want canonical command id", cmds.acks)
	}
	if len(resp.Commands) != 1 || resp.Commands[0].ID != "00000000-0000-4000-8000-000000000002" {
		t.Fatalf("response commands = %+v, want canonical pending command", resp.Commands)
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal heartbeat response: %v", err)
	}
	if bytes.Contains(encoded, []byte("created_at")) || bytes.Contains(encoded, []byte("enqueue_seq")) {
		t.Fatalf("internal command order metadata escaped to wire: %s", encoded)
	}
}

func TestHeartbeatUpdatesLiveness(t *testing.T) {
	store := &fakeAgentStore{}
	ts, _, ca, _ := newTestServerWithStore(t, []string{"tok"}, store)
	client, agentID := enrollMTLS(t, ts, ca, "tok")
	store.resetTo(true) // isolate the heartbeat path from enroll's provision; row present

	r, hb := postHeartbeat(t, client, ts.URL, HeartbeatRequest{Version: "v2.0.0"})
	if r.StatusCode != http.StatusOK || !hb.OK {
		t.Fatalf("heartbeat = %d ok=%v, want 200 ok=true", r.StatusCode, hb.OK)
	}
	provisions, beats := store.snapshot()
	if provisions != 0 {
		t.Fatalf("provisions = %d, want 0 (row present, no self-heal)", provisions)
	}
	if len(beats) != 1 {
		t.Fatalf("recorded %d beats, want 1", len(beats))
	}
	if beats[0].agent != agentID || beats[0].version != "v2.0.0" {
		t.Fatalf("beat = %+v, want {agent=%s v2.0.0}", beats[0], agentID)
	}
}

func TestHeartbeatSelfHealsMissingAgent(t *testing.T) {
	// Row missing at heartbeat time (idle host that never shipped an event, or a
	// center DB reset). The handler must provision then re-stamp the beat.
	store := &fakeAgentStore{}
	ts, _, ca, _ := newTestServerWithStore(t, []string{"tok"}, store)
	client, agentID := enrollMTLS(t, ts, ca, "tok")
	store.resetTo(false) // row dropped after enroll -> heartbeat must self-heal

	r, hb := postHeartbeat(t, client, ts.URL, HeartbeatRequest{Version: "v1"})
	if r.StatusCode != http.StatusOK || !hb.OK {
		t.Fatalf("self-heal heartbeat = %d ok=%v, want 200 ok=true", r.StatusCode, hb.OK)
	}
	provisions, beats := store.snapshot()
	if provisions != 1 {
		t.Fatalf("provisions = %d, want 1 (self-heal)", provisions)
	}
	if len(beats) != 1 || beats[0].agent != agentID {
		t.Fatalf("beats = %+v, want 1 for agent %s after self-heal", beats, agentID)
	}
}

func TestHeartbeatSelfHealProvisionFailureIs503(t *testing.T) {
	// Row missing and provisioning fails: the agent must get 503 and retry.
	store := &fakeAgentStore{}
	ts, _, ca, _ := newTestServerWithStore(t, []string{"tok"}, store)
	client, _ := enrollMTLS(t, ts, ca, "tok")
	store.resetTo(false) // keeps provErr; clears the enroll-time provision count
	store.provErr = errAlways

	r, _ := postHeartbeat(t, client, ts.URL, HeartbeatRequest{})
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when self-heal provision fails", r.StatusCode)
	}
}

func TestEnrollThenIngestEndToEnd(t *testing.T) {
	ts, sink, ca := newTestServer(t, []string{"tok-good"})

	// 1. Enroll with a fresh key/CSR (need the key to build the mTLS client).
	key, csr := genKeyCSR(t)
	body, _ := json.Marshal(EnrollRequest{Token: "tok-good", Hostname: "web01", CSRPEM: string(csr)})
	resp, err := serverAuthClient(ca).Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}
	var er EnrollResponse
	_ = json.NewDecoder(resp.Body).Decode(&er)
	_ = resp.Body.Close()
	if er.AgentID == "" || er.CertPEM == "" || er.CACertPEM == "" {
		t.Fatalf("incomplete enroll response: %+v", er)
	}

	// 2. Upload a batch over mTLS.
	client := mtlsClient(t, ca, key, er.CertPEM)
	evs := []Event{{Seq: 1, Type: "ssh"}, {Seq: 2, Type: "ssh"}, {Seq: 3, Type: "fim"}}
	r, br := postBatch(t, client, ts.URL, evs)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("batch status = %d", r.StatusCode)
	}
	if br.Accepted != 3 || br.AckedSeq != 3 {
		t.Fatalf("batch resp = %+v, want accepted=3 acked=3", br)
	}
	if sink.count() != 3 {
		t.Fatalf("sink got %d events, want 3", sink.count())
	}

	// 3. Resend the same batch — idempotent, nothing new ingested.
	_, br2 := postBatch(t, client, ts.URL, evs)
	if br2.Accepted != 0 || br2.AckedSeq != 3 {
		t.Fatalf("resend resp = %+v, want accepted=0 acked=3", br2)
	}
	if sink.count() != 3 {
		t.Fatalf("dedup failed: sink now has %d events", sink.count())
	}

	// 4. A new higher batch advances the cursor.
	_, br3 := postBatch(t, client, ts.URL, []Event{{Seq: 4, Type: "weblog"}})
	if br3.Accepted != 1 || br3.AckedSeq != 4 {
		t.Fatalf("advance resp = %+v, want accepted=1 acked=4", br3)
	}
}

func TestEnrollTokenBackendFailureReturnsServiceUnavailable(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(ca, failingTokenStore{err: errors.New("db down")}, NewMemSeqTracker(), &captureSink{}, nil, log,
		Config{ServerName: serverName, ServerDNS: []string{serverName}})
	tlsCfg, err := srv.TLSConfig()
	if err != nil {
		t.Fatalf("tls config: %v", err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	resp, _ := enroll(t, serverAuthClient(ca), ts.URL, "secret-never-logged")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
}

func TestOneTimeTokenCannotBeReused(t *testing.T) {
	ts, _, ca := newTestServer(t, []string{"tok-once"})
	c := serverAuthClient(ca)
	if resp, _ := enroll(t, c, ts.URL, "tok-once"); resp.StatusCode != http.StatusOK {
		t.Fatalf("first enroll status = %d", resp.StatusCode)
	}
	if resp, _ := enroll(t, c, ts.URL, "tok-once"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused token status = %d, want 401", resp.StatusCode)
	}
}

func TestExactEnrollmentRetryReusesAgentIdentity(t *testing.T) {
	ts, _, ca := newTestServer(t, []string{"tok-retry"})
	client := serverAuthClient(ca)
	_, csr := genKeyCSR(t)
	request := EnrollRequest{Token: "tok-retry", Hostname: "web01", Version: "test", CSRPEM: string(csr)}
	post := func() (int, EnrollResponse) {
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		var enrolled EnrollResponse
		_ = json.NewDecoder(response.Body).Decode(&enrolled)
		return response.StatusCode, enrolled
	}
	firstStatus, first := post()
	replayStatus, replay := post()
	if firstStatus != http.StatusOK || replayStatus != http.StatusOK || first.AgentID == "" ||
		first.AgentID != replay.AgentID || first.Fingerprint == replay.Fingerprint {
		t.Fatalf("exact retry status=%d/%d agent=%q/%q fingerprint_equal=%v",
			firstStatus, replayStatus, first.AgentID, replay.AgentID, first.Fingerprint == replay.Fingerprint)
	}
}

func TestBatchRequiresClientCert(t *testing.T) {
	ts, _, ca := newTestServer(t, []string{"tok"})
	// serverAuthClient has no client cert.
	r, _ := postBatch(t, serverAuthClient(ca), ts.URL, []Event{{Seq: 1}})
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-cert batch status = %d, want 401", r.StatusCode)
	}
}

func TestSinkFailureDoesNotAdvanceCursor(t *testing.T) {
	ts, sink, ca := newTestServer(t, []string{"tok"})
	key, csr := genKeyCSR(t)
	body, _ := json.Marshal(EnrollRequest{Token: "tok", CSRPEM: string(csr)})
	resp, _ := serverAuthClient(ca).Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	var er EnrollResponse
	_ = json.NewDecoder(resp.Body).Decode(&er)
	_ = resp.Body.Close()
	client := mtlsClient(t, ca, key, er.CertPEM)

	sink.err = errAlways
	r, _ := postBatch(t, client, ts.URL, []Event{{Seq: 1}})
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", r.StatusCode)
	}
	// Cursor unchanged: after sink recovers, the event is still deliverable.
	sink.err = nil
	_, br := postBatch(t, client, ts.URL, []Event{{Seq: 1}})
	if br.Accepted != 1 {
		t.Fatalf("post-recovery accepted = %d, want 1 (cursor must not have advanced)", br.Accepted)
	}
}

var errAlways = &staticErr{"sink down"}

type staticErr struct{ s string }

func (e *staticErr) Error() string { return e.s }
