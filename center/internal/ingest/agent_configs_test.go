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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type fakeAgentConfigStore struct {
	job        *storage.AgentConfigJob
	ack        storage.AgentConfigAck
	ackErr     error
	ackCalls   int
	panicAck   bool
	authorized bool
}

func (*fakeAgentConfigStore) RegisterAgentConfig(context.Context, storage.AgentConfigBundle) error {
	return nil
}
func (*fakeAgentConfigStore) ListAgentConfigs(context.Context) ([]storage.AgentConfigBundle, error) {
	return nil, nil
}
func (*fakeAgentConfigStore) EnqueueAgentConfig(context.Context, storage.AgentConfigRequest) (storage.AgentConfigJob, error) {
	return storage.AgentConfigJob{}, nil
}
func (*fakeAgentConfigStore) ListAgentConfigJobs(context.Context, string) ([]storage.AgentConfigJob, error) {
	return nil, nil
}
func (f *fakeAgentConfigStore) PendingAgentConfig(context.Context, string) (*storage.AgentConfigJob, error) {
	return f.job, nil
}
func (f *fakeAgentConfigStore) AckAgentConfig(_ context.Context, _ string, ack storage.AgentConfigAck) error {
	f.ackCalls++
	if f.panicAck {
		panic("config-ack-sensitive-panic")
	}
	f.ack = ack
	return f.ackErr
}

func TestConfigAckFailureIsRetryableAndSynthetic(t *testing.T) {
	const secret = "config-ack-sensitive-error"
	for _, store := range []*fakeAgentConfigStore{
		{ackErr: errors.New(secret)},
		{panicAck: true},
	} {
		var logs bytes.Buffer
		server := &Server{store: &fakeAgentStore{exists: true}, configs: store,
			log: slog.New(slog.NewTextHandler(&logs, nil))}
		body, err := json.Marshal(HeartbeatRequest{ConfigAcks: []ConfigAck{{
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
			t.Fatalf("config ACK failure code=%d calls=%d logs=%q", result.Code, store.ackCalls, logs.String())
		}
	}
}
func (f *fakeAgentConfigStore) AuthorizeAgentConfig(context.Context, string, string) (bool, error) {
	return f.authorized, nil
}

func TestDrainConfigsReturnsBoundedIdentityAndConsumesAck(t *testing.T) {
	now := time.Now()
	store := &fakeAgentConfigStore{job: &storage.AgentConfigJob{
		ID: "11111111-1111-4111-8111-111111111111", AgentID: "22222222-2222-4222-8222-222222222222",
		Bundle:       storage.AgentConfigBundle{ID: "prod-r7", Revision: 7, SHA256: strings.Repeat("a", 64), Size: 42, Signature: strings.Repeat("A", 86), CreatedAt: now},
		FromRevision: 6, Status: "delivered", ClaimEpoch: 1, CreatedAt: now,
	}}
	server := &Server{configs: store}
	response := HeartbeatResponse{OK: true}
	if !server.drainConfigs(t.Context(), store.job.AgentID, []ConfigAck{{
		JobID: store.job.ID, ClaimEpoch: 1, SHA256: store.job.Bundle.SHA256, Status: "staged",
	}}, &response) {
		t.Fatal("drainConfigs returned false")
	}
	if response.Config == nil || response.Config.ConfigID != "prod-r7" || response.Config.Revision != 7 ||
		response.Config.ClaimEpoch != 1 || store.ack.Status != "staged" || store.ack.ClaimEpoch != 1 {
		t.Fatalf("response=%+v ack=%+v", response.Config, store.ack)
	}
}

func TestConfigDownloadRequiresAuthorizationAndFixedDigestFile(t *testing.T) {
	directory := t.TempDir()
	digest := strings.Repeat("a", 64)
	body := []byte("managed config")
	if err := os.WriteFile(filepath.Join(directory, digest+".yaml"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	store := &fakeAgentConfigStore{authorized: true}
	server := &Server{configs: store, configDir: directory}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent-configs/"+digest, nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkixName("22222222-2222-4222-8222-222222222222")}}}
	recorder := httptest.NewRecorder()
	server.handleConfigDownload(recorder, req)
	result := recorder.Result()
	defer result.Body.Close()
	got, _ := io.ReadAll(result.Body)
	if result.StatusCode != http.StatusOK || string(got) != string(body) {
		t.Fatalf("status=%d body=%q", result.StatusCode, got)
	}
	store.authorized = false
	recorder = httptest.NewRecorder()
	server.handleConfigDownload(recorder, req)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unauthorized status=%d", recorder.Code)
	}
}

func pkixName(commonName string) pkix.Name { return pkix.Name{CommonName: commonName} }
