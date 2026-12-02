package ingest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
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

type fakeMaintenanceStore struct {
	job        *storage.MaintenanceUpgradeJob
	ackErr     error
	authorized bool
	authErr    error
	ackCalls   int
	panicAck   bool
}

func (*fakeMaintenanceStore) RegisterMaintenanceRelease(context.Context, storage.MaintenanceRelease) error {
	return nil
}
func (*fakeMaintenanceStore) ListMaintenanceReleases(context.Context) ([]storage.MaintenanceRelease, error) {
	return nil, nil
}
func (*fakeMaintenanceStore) EnqueueMaintenanceUpgrade(context.Context,
	storage.MaintenanceUpgradeRequest) (storage.MaintenanceUpgradeJob, error) {
	return storage.MaintenanceUpgradeJob{}, nil
}
func (*fakeMaintenanceStore) ListMaintenanceUpgrades(context.Context, string) ([]storage.MaintenanceUpgradeJob, error) {
	return nil, nil
}
func (f *fakeMaintenanceStore) PendingMaintenanceUpgrade(context.Context, string) (*storage.MaintenanceUpgradeJob, error) {
	return f.job, nil
}
func (f *fakeMaintenanceStore) AckMaintenanceUpgrade(context.Context, string, storage.MaintenanceUpgradeAck) error {
	f.ackCalls++
	if f.panicAck {
		panic("maintenance-ack-sensitive-panic")
	}
	return f.ackErr
}
func (f *fakeMaintenanceStore) AuthorizeMaintenanceRelease(context.Context, string, string) (bool, error) {
	return f.authorized, f.authErr
}

func TestDeliverMaintenanceUpgradeOmitsToolAndPathAuthority(t *testing.T) {
	now := time.Now().UTC()
	job := &storage.MaintenanceUpgradeJob{ID: testAckID1, AgentID: testAckID2,
		Release: storage.MaintenanceRelease{ID: "maintenance-a", Version: "m4.404a",
			Tool: storage.MaintenanceToolQuarantineKeyctl, Architecture: "amd64",
			SHA256: strings.Repeat("a", 64), Size: 1024,
			Signature: base64.RawStdEncoding.EncodeToString(make([]byte, 64)), CreatedAt: now},
		FromVersion: "m4.403a", Status: "delivered", CreatedAt: now}
	server := &Server{maintenance: &fakeMaintenanceStore{job: job}}
	response := HeartbeatResponse{OK: true}
	server.deliverMaintenanceUpgrade(context.Background(), testAckID2, &response)
	if response.Maintenance == nil || response.Maintenance.JobID != testAckID1 ||
		response.Maintenance.TargetVersion != "m4.404a" {
		t.Fatalf("maintenance response = %+v", response.Maintenance)
	}
}

func TestMaintenanceDownloadRequiresActiveAgentAuthorization(t *testing.T) {
	digest := strings.Repeat("a", 64)
	directory := t.TempDir()
	body := []byte("signed maintenance bytes")
	if err := os.WriteFile(filepath.Join(directory, digest+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	store := &fakeMaintenanceStore{authorized: true}
	server := &Server{maintenance: store, releaseDir: directory}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agent-maintenance-releases/"+digest, nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: testAckID2},
	}}}
	result := httptest.NewRecorder()
	server.handleMaintenanceReleaseDownload(result, request)
	if result.Code != http.StatusOK || result.Body.String() != string(body) {
		t.Fatalf("authorized download code=%d body=%q", result.Code, result.Body.String())
	}
	store.authorized = false
	result = httptest.NewRecorder()
	server.handleMaintenanceReleaseDownload(result, request)
	if result.Code != http.StatusNotFound || strings.Contains(result.Body.String(), digest) {
		t.Fatalf("unauthorized download code=%d body=%q", result.Code, result.Body.String())
	}
}

func TestMaintenanceAckFailureIsRetryableAndSynthetic(t *testing.T) {
	const secret = "maintenance-ack-sensitive-error"
	for _, store := range []*fakeMaintenanceStore{
		{ackErr: errors.New(secret)},
		{panicAck: true},
	} {
		var logs bytes.Buffer
		server := &Server{store: &fakeAgentStore{exists: true}, maintenance: store,
			log: slog.New(slog.NewTextHandler(&logs, nil))}
		body, err := json.Marshal(HeartbeatRequest{MaintenanceAcks: []MaintenanceUpgradeAck{{
			JobID: testAckID1, Status: "staged",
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
			t.Fatalf("maintenance ack failure code=%d calls=%d logs=%q",
				result.Code, store.ackCalls, logs.String())
		}
	}
}
