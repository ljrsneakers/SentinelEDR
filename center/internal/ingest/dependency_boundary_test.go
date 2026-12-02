package ingest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/pki"
	"github.com/sentineledr/center/internal/storage"
)

const dependencyPanicSecret = "dependency-panic-secret-sentinel"

type panicLogHandler struct{}

func (panicLogHandler) Enabled(context.Context, slog.Level) bool  { panic(dependencyPanicSecret) }
func (panicLogHandler) Handle(context.Context, slog.Record) error { panic(dependencyPanicSecret) }
func (h panicLogHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h panicLogHandler) WithGroup(string) slog.Handler           { return h }

type panicTokenStore struct{}

func (panicTokenStore) Claim(context.Context, string, string, string, string) (storage.EnrollmentGrant, bool, error) {
	panic(dependencyPanicSecret)
}

type panicAgentStore struct{}

func (panicAgentStore) AuthorizeAgent(context.Context, string, string) error {
	panic(dependencyPanicSecret)
}

func (panicAgentStore) ProvisionAgent(context.Context, storage.ProvisionInput) (storage.AgentRef, error) {
	panic(dependencyPanicSecret)
}

func (panicAgentStore) UpdateHeartbeat(context.Context, string, string, string) error {
	panic(dependencyPanicSecret)
}

type panicSink struct{}

func (panicSink) Ingest(context.Context, string, []Event) error {
	panic(dependencyPanicSecret)
}

type panicSeqTracker struct{}

func (panicSeqTracker) Highest(string) uint64 {
	panic(dependencyPanicSecret)
}

func (panicSeqTracker) Advance(string, uint64) {
	panic(dependencyPanicSecret)
}

type boundaryCommandStore struct {
	ackCalls     int
	acked        []string
	panicFirst   bool
	panicPending bool
	pending      []storage.Command
}

func (*boundaryCommandStore) EnqueueCommand(context.Context, storage.CommandRow) (string, error) {
	return "", nil
}

func (s *boundaryCommandStore) AckCommand(_ context.Context, _ string, result storage.CommandResult) error {
	s.ackCalls++
	if s.panicFirst && s.ackCalls == 1 {
		panic(dependencyPanicSecret)
	}
	s.acked = append(s.acked, result.ID)
	return nil
}

func (s *boundaryCommandStore) PendingCommands(context.Context, string, int) ([]storage.Command, error) {
	if s.panicPending {
		panic(dependencyPanicSecret)
	}
	return s.pending, nil
}

func newBoundaryCA(t *testing.T) *pki.CA {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func boundaryTLSRequest(t *testing.T, path string, body any) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: "00000000-0000-4000-8000-000000000099"},
	}}}
	return r
}

func TestEnrollProvisionPanicIsRetryableFailure(t *testing.T) {
	tokens := NewMemTokenStore([]string{"token"})
	server := NewServer(newBoundaryCA(t), tokens, NewMemSeqTracker(), &captureSink{}, panicAgentStore{},
		slog.New(panicLogHandler{}), Config{})
	_, csr := genKeyCSR(t)
	w := httptest.NewRecorder()
	server.handleEnroll(w, httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(mustJSON(t, EnrollRequest{
		Token: "token", Hostname: "web01", Version: "test", CSRPEM: string(csr),
	}))))
	if w.Code != http.StatusServiceUnavailable || tokens.Len() != 0 {
		t.Fatalf("enroll result = %d token_count=%d", w.Code, tokens.Len())
	}
}

func TestTokenStorePanicReturnsSyntheticFailure(t *testing.T) {
	server := NewServer(newBoundaryCA(t), panicTokenStore{}, NewMemSeqTracker(), &captureSink{}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})
	_, csr := genKeyCSR(t)
	w := httptest.NewRecorder()
	server.handleEnroll(w, httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(mustJSON(t, EnrollRequest{
		Token: "token", Hostname: "web01", CSRPEM: string(csr),
	}))))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), dependencyPanicSecret) {
		t.Fatalf("token panic result = %d body=%q", w.Code, w.Body.String())
	}
}

func TestBatchSinkPanicPreservesCursorForRetry(t *testing.T) {
	seqs := NewMemSeqTracker()
	server := &Server{seqs: seqs, sink: panicSink{}, log: slog.New(panicLogHandler{}), cfg: Config{MaxBatchByte: maxBatchRequestBytes}}
	events := BatchRequest{Events: []Event{{Seq: 1, Type: "ssh"}}}
	first := httptest.NewRecorder()
	server.handleBatch(first, boundaryTLSRequest(t, "/api/v1/events:batch", events))
	if first.Code != http.StatusServiceUnavailable || seqs.Highest("00000000-0000-4000-8000-000000000099") != 0 {
		t.Fatalf("panic batch result = %d cursor=%d", first.Code, seqs.Highest("00000000-0000-4000-8000-000000000099"))
	}

	sink := &captureSink{}
	server.sink = sink
	second := httptest.NewRecorder()
	server.handleBatch(second, boundaryTLSRequest(t, "/api/v1/events:batch", events))
	var response BatchResponse
	if err := json.Unmarshal(second.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if second.Code != http.StatusOK || response.AckedSeq != 1 || response.Accepted != 1 || sink.count() != 1 {
		t.Fatalf("retry result = %d response=%+v sink=%d", second.Code, response, sink.count())
	}
}

func TestSequenceTrackerPanicIsSynthetic(t *testing.T) {
	tracker := panicSeqTracker{}
	if highest, completed := callSeqHighest(tracker, "agent"); completed || highest != 0 {
		t.Fatalf("callSeqHighest() = %d,%v", highest, completed)
	}
	if completed := callSeqAdvance(tracker, "agent", 1); completed {
		t.Fatal("callSeqAdvance() reported panicking tracker success")
	}
}

func TestHeartbeatStorePanicReturnsSyntheticFailure(t *testing.T) {
	server := &Server{store: panicAgentStore{}, log: slog.New(panicLogHandler{})}
	w := httptest.NewRecorder()
	server.handleHeartbeat(w, boundaryTLSRequest(t, "/api/v1/heartbeat", HeartbeatRequest{}))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), dependencyPanicSecret) {
		t.Fatalf("heartbeat panic result = %d body=%q", w.Code, w.Body.String())
	}
}

func TestCommandPanicIsPerAckAndPendingValuesAreBounded(t *testing.T) {
	created := time.Date(2026, 8, 18, 3, 0, 0, 0, time.UTC)
	store := &boundaryCommandStore{
		panicFirst: true,
		pending: []storage.Command{{
			ID: "00000000-0000-4000-8000-000000000003", Action: storage.CmdBlockIP,
			IP: "45.9.148.99", Reason: "automatic response", TTLSec: 60,
			EnqueueSeq: 1, CreatedAt: created,
		}},
	}
	server := &Server{cmds: store, log: slog.New(panicLogHandler{})}
	resp := HeartbeatResponse{OK: true}
	server.drainCommands(context.Background(), "agent", []CommandAck{
		{ID: testAckID1, Status: storage.CmdAcked},
		{ID: testAckID2, Status: storage.CmdFailed, Detail: "command execution failed"},
	}, &resp)
	if store.ackCalls != 2 || len(store.acked) != 1 || store.acked[0] != testAckID2 || len(resp.Commands) != 1 {
		t.Fatalf("command result: calls=%d acked=%v response=%+v", store.ackCalls, store.acked, resp.Commands)
	}

	store.pending = make([]storage.Command, maxCommandsPerBeat+1)
	resp.Commands = nil
	server.drainCommands(context.Background(), "agent", nil, &resp)
	if len(resp.Commands) != 0 {
		t.Fatalf("oversized pending commands escaped: %d", len(resp.Commands))
	}

	store.pending = []storage.Command{{ID: testAckID1, Action: "unknown", IP: "45.9.148.99"}}
	resp.Commands = nil
	server.drainCommands(context.Background(), "agent", nil, &resp)
	if len(resp.Commands) != 0 {
		t.Fatalf("malformed pending command escaped: %+v", resp.Commands)
	}

	store.panicPending = true
	resp.Commands = nil
	server.drainCommands(context.Background(), "agent", nil, &resp)
	if len(resp.Commands) != 0 {
		t.Fatalf("panicking pending store escaped: %+v", resp.Commands)
	}
}

func TestValidPendingCommandsBoundsSuccessfulValues(t *testing.T) {
	created := time.Date(2026, 8, 18, 3, 0, 0, 0, time.UTC)
	valid := storage.Command{
		ID: "00000000-0000-4000-8000-000000000003", Action: storage.CmdBlockIP,
		IP: "45.9.148.99", Reason: "automatic response", TTLSec: 60,
		EnqueueSeq: 1, CreatedAt: created,
	}
	if !validPendingCommands([]storage.Command{valid}) {
		t.Fatal("valid pending command rejected")
	}
	tests := [][]storage.Command{
		{{ID: "cmd", Action: storage.CmdBlockIP, IP: "45.9.148.99"}},
		{{ID: valid.ID, Action: "unknown", IP: "45.9.148.99"}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: "not-an-ip"}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: " 45.9.148.99"}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: "45.9.148.99", Reason: strings.Repeat("r", storage.MaxCommandReasonBytes+1)}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: "45.9.148.99", Reason: "unsafe\nreason"}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: "45.9.148.99", TTLSec: -1}},
		{{ID: valid.ID, Action: storage.CmdBlockIP, IP: "45.9.148.99", TTLSec: math.MaxInt32 + 1}},
		{valid, {ID: strings.ToUpper(valid.ID), Action: storage.CmdUnblockIP, IP: "45.9.148.99", EnqueueSeq: 2, CreatedAt: created.Add(time.Second)}},
	}
	zeroSequence := valid
	zeroSequence.EnqueueSeq = 0
	tests = append(tests, []storage.Command{zeroSequence})
	zeroTime := valid
	zeroTime.CreatedAt = time.Time{}
	tests = append(tests, []storage.Command{zeroTime})
	repeatedSequence := valid
	repeatedSequence.ID = "00000000-0000-4000-8000-000000000004"
	tests = append(tests, []storage.Command{valid, repeatedSequence})
	higherFirst := valid
	higherFirst.EnqueueSeq = 2
	reversedSequence := repeatedSequence
	reversedSequence.EnqueueSeq = 1
	tests = append(tests, []storage.Command{higherFirst, reversedSequence})
	tooMany := make([]storage.Command, maxCommandsPerBeat+1)
	tests = append(tests, tooMany)
	for _, commands := range tests {
		if validPendingCommands(commands) {
			t.Fatalf("unsafe pending commands accepted: %+v", commands)
		}
	}
	ordered := valid
	ordered.ID = "00000000-0000-4000-8000-000000000002"
	ordered.EnqueueSeq = 2
	ordered.CreatedAt = created.Add(-time.Second)
	if !validPendingCommands([]storage.Command{valid, ordered}) {
		t.Fatal("strict enqueue sequence was rejected because UUID/time order differed")
	}
}

func TestLogSinkPanicReturnsFixedFailure(t *testing.T) {
	err := (LogSink{Log: slog.New(panicLogHandler{})}).Ingest(context.Background(), "agent", []Event{{Seq: 1}})
	if !errors.Is(err, errLogSinkFailed) || strings.Contains(err.Error(), dependencyPanicSecret) {
		t.Fatalf("LogSink error = %q", err)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

var _ TokenStore = panicTokenStore{}
var _ AgentStore = panicAgentStore{}
var _ Sink = panicSink{}
var _ SeqTracker = panicSeqTracker{}
var _ storage.CommandStore = (*boundaryCommandStore)(nil)
