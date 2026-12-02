package ingest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type countingBody struct {
	reader io.Reader
	reads  int
}

func (b *countingBody) Read(p []byte) (int, error) {
	b.reads++
	return b.reader.Read(p)
}

func authorizedRequest(method, path, body string) (*http.Request, *countingBody) {
	tracked := &countingBody{reader: strings.NewReader(body)}
	request := httptest.NewRequest(method, path, tracked)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Raw:     []byte("authorization-test-certificate"),
		Subject: pkix.Name{CommonName: "00000000-0000-4000-8000-000000000099"},
	}}}
	return request, tracked
}

func TestRevokedAgentIsRejectedBeforeBodyRedisAndCommands(t *testing.T) {
	store := &fakeAgentStore{exists: true, authErr: storage.ErrAgentUnauthorized}
	sink := &captureSink{}
	commands := &identityCommandStore{}
	server := NewServer(nil, nil, NewMemSeqTracker(), sink, store,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{}).WithCommands(commands)

	batch, batchBody := authorizedRequest(http.MethodPost, "/api/v1/events:batch", `{"events":[{"seq":1}]}`)
	batchResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(batchResult, batch)
	if batchResult.Code != http.StatusForbidden || batchBody.reads != 0 || sink.count() != 0 {
		t.Fatalf("revoked batch = status:%d reads:%d sink:%d", batchResult.Code, batchBody.reads, sink.count())
	}

	heartbeat, heartbeatBody := authorizedRequest(http.MethodPost, "/api/v1/heartbeat", `{}`)
	heartbeatResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(heartbeatResult, heartbeat)
	provisions, beats := store.snapshot()
	if heartbeatResult.Code != http.StatusForbidden || heartbeatBody.reads != 0 ||
		provisions != 0 || len(beats) != 0 || len(commands.acks) != 0 || commands.pendingAgent != "" {
		t.Fatalf("revoked heartbeat = status:%d reads:%d provisions:%d beats:%d acks:%d pending:%q",
			heartbeatResult.Code, heartbeatBody.reads, provisions, len(beats), len(commands.acks), commands.pendingAgent)
	}
}

func TestUnknownAgentBatchWaitsButHeartbeatCanSelfHeal(t *testing.T) {
	store := &fakeAgentStore{}
	sink := &captureSink{}
	server := NewServer(nil, nil, NewMemSeqTracker(), sink, store,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})

	batch, batchBody := authorizedRequest(http.MethodPost, "/api/v1/events:batch", `{"events":[{"seq":1}]}`)
	batchResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(batchResult, batch)
	if batchResult.Code != http.StatusServiceUnavailable || batchBody.reads != 0 || sink.count() != 0 {
		t.Fatalf("unknown batch = status:%d reads:%d sink:%d", batchResult.Code, batchBody.reads, sink.count())
	}

	heartbeat, heartbeatBody := authorizedRequest(http.MethodPost, "/api/v1/heartbeat",
		`{"hostname":"web01","version":"v1"}`)
	heartbeatResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(heartbeatResult, heartbeat)
	provisions, beats := store.snapshot()
	if heartbeatResult.Code != http.StatusOK || heartbeatBody.reads == 0 || provisions != 1 || len(beats) != 1 {
		t.Fatalf("unknown heartbeat = status:%d reads:%d provisions:%d beats:%d",
			heartbeatResult.Code, heartbeatBody.reads, provisions, len(beats))
	}
	if store.fingerprint == "" || beats[0].fingerprint != store.fingerprint {
		t.Fatal("self-heal did not bind and reuse the presented certificate fingerprint")
	}
}

func TestAuthorizationFailureAndPanicAreSynthetic(t *testing.T) {
	const secret = "authorization-database-secret-sentinel"
	for _, store := range []AgentStore{
		&fakeAgentStore{exists: true, authErr: errors.New(secret)},
		panicAgentStore{},
	} {
		var logs bytes.Buffer
		sink := &captureSink{}
		server := NewServer(nil, nil, NewMemSeqTracker(), sink, store,
			slog.New(slog.NewTextHandler(&logs, nil)), Config{})
		request, body := authorizedRequest(http.MethodPost, "/api/v1/events:batch", `{"events":[{"seq":1}]}`)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusServiceUnavailable || body.reads != 0 || sink.count() != 0 ||
			strings.Contains(result.Body.String(), secret) || strings.Contains(logs.String(), secret) ||
			strings.Contains(logs.String(), dependencyPanicSecret) {
			t.Fatalf("unsafe authorization failure = status:%d reads:%d sink:%d body:%q logs:%q",
				result.Code, body.reads, sink.count(), result.Body.String(), logs.String())
		}
	}
}

func TestMatchingCertificateReachesBatch(t *testing.T) {
	store := &fakeAgentStore{exists: true}
	sink := &captureSink{}
	server := NewServer(nil, nil, NewMemSeqTracker(), sink, store,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})
	request, body := authorizedRequest(http.MethodPost, "/api/v1/events:batch", `{"events":[{"seq":1}]}`)
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || body.reads == 0 || sink.count() != 1 {
		t.Fatalf("authorized batch = status:%d reads:%d sink:%d", result.Code, body.reads, sink.count())
	}
}

func TestAtomicSinkWithoutAuthorizationStoreFailsBeforeBody(t *testing.T) {
	sink := &atomicBatchSink{acked: 1, accepted: 1}
	server := NewServer(nil, nil, NewMemSeqTracker(), sink, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), Config{})
	request, body := authorizedRequest(http.MethodPost, "/api/v1/events:batch", `{"events":[{"seq":1}]}`)
	result := httptest.NewRecorder()

	server.Handler().ServeHTTP(result, request)

	if result.Code != http.StatusServiceUnavailable || body.reads != 0 || sink.calls != 0 {
		t.Fatalf("status=%d body reads=%d sink calls=%d", result.Code, body.reads, sink.calls)
	}
}

func TestDifferentCertificateWithSameAgentIDIsRejected(t *testing.T) {
	store := &fakeAgentStore{}
	ts, sink, ca, _ := newTestServerWithStore(t, []string{"token"}, store)
	originalClient, agentID := enrollMTLS(t, ts, ca, "token")
	if response, _ := postBatch(t, originalClient, ts.URL, []Event{{Seq: 1}}); response.StatusCode != http.StatusOK {
		t.Fatalf("original certificate status = %d", response.StatusCode)
	}

	replacementKey, replacementCSR := genKeyCSR(t)
	replacement, err := ca.IssueClientCert(replacementCSR, agentID, time.Hour)
	if err != nil {
		t.Fatal("replacement certificate issue failed")
	}
	replacementClient := mtlsClient(t, ca, replacementKey, string(replacement.CertPEM))
	response, _ := postBatch(t, replacementClient, ts.URL, []Event{{Seq: 2}})
	if response.StatusCode != http.StatusForbidden || sink.count() != 1 {
		t.Fatalf("mismatched certificate = status:%d sink:%d", response.StatusCode, sink.count())
	}
}

func TestCallAuthorizeAgentRejectsNilContext(t *testing.T) {
	var absentContext context.Context
	if result := callAuthorizeAgent(absentContext, &fakeAgentStore{exists: true}, "agent", strings.Repeat("a", 64)); result != agentAuthorizationUnavailable {
		t.Fatalf("nil context authorization = %d", result)
	}
	if result := callAuthorizeAgent(context.Background(), nil, "agent", strings.Repeat("a", 64)); result != agentAuthorizationUnavailable {
		t.Fatalf("nil store authorization = %d", result)
	}
}
