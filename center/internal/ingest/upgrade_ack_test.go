package ingest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

type fakeAgentUpgradeStore struct {
	ackErr   error
	ackCalls int
	panicAck bool
}

func (*fakeAgentUpgradeStore) RegisterAgentRelease(context.Context, storage.AgentRelease) error {
	return nil
}
func (*fakeAgentUpgradeStore) ListAgentReleases(context.Context) ([]storage.AgentRelease, error) {
	return nil, nil
}
func (*fakeAgentUpgradeStore) EnqueueAgentUpgrade(context.Context, storage.AgentUpgradeRequest) (storage.AgentUpgradeJob, error) {
	return storage.AgentUpgradeJob{}, nil
}
func (*fakeAgentUpgradeStore) ListAgentUpgrades(context.Context, string) ([]storage.AgentUpgradeJob, error) {
	return nil, nil
}
func (*fakeAgentUpgradeStore) PendingAgentUpgrade(context.Context, string) (*storage.AgentUpgradeJob, error) {
	return nil, nil
}
func (f *fakeAgentUpgradeStore) AckAgentUpgrade(context.Context, string, string, storage.AgentUpgradeAck) error {
	f.ackCalls++
	if f.panicAck {
		panic("daemon-upgrade-ack-sensitive-panic")
	}
	return f.ackErr
}
func (*fakeAgentUpgradeStore) AuthorizeAgentRelease(context.Context, string, string) (bool, error) {
	return false, nil
}

func TestDaemonUpgradeAckFailureIsRetryableAndSynthetic(t *testing.T) {
	const secret = "daemon-upgrade-ack-sensitive-error"
	for _, store := range []*fakeAgentUpgradeStore{
		{ackErr: errors.New(secret)},
		{panicAck: true},
	} {
		var logs bytes.Buffer
		server := &Server{store: &fakeAgentStore{exists: true}, upgrades: store,
			log: slog.New(slog.NewTextHandler(&logs, nil))}
		body, err := json.Marshal(HeartbeatRequest{Version: "m4.413b", UpgradeAcks: []UpgradeAck{{
			JobID: testAckID1, ClaimEpoch: 2, SHA256: strings.Repeat("a", 64), Status: "staged",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", bytes.NewReader(body))
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
			Subject: pkix.Name{CommonName: testAckID2},
		}}}
		result := httptest.NewRecorder()
		server.handleHeartbeat(result, request)
		if result.Code != http.StatusServiceUnavailable || store.ackCalls != 1 ||
			strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), "sensitive-panic") {
			t.Fatalf("daemon ACK failure code=%d calls=%d logs=%q", result.Code, store.ackCalls, logs.String())
		}
	}
}
