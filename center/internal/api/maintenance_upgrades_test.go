package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeMaintenanceUpgradeStore struct {
	releases   []storage.MaintenanceRelease
	jobs       []storage.MaintenanceUpgradeJob
	registered storage.MaintenanceRelease
	enqueued   storage.MaintenanceUpgradeRequest
	err        error
}

func (f *fakeMaintenanceUpgradeStore) RegisterMaintenanceRelease(_ context.Context, release storage.MaintenanceRelease) error {
	f.registered = release
	return f.err
}
func (f *fakeMaintenanceUpgradeStore) ListMaintenanceReleases(context.Context) ([]storage.MaintenanceRelease, error) {
	return f.releases, f.err
}
func (f *fakeMaintenanceUpgradeStore) EnqueueMaintenanceUpgrade(_ context.Context, request storage.MaintenanceUpgradeRequest) (storage.MaintenanceUpgradeJob, error) {
	f.enqueued = request
	if len(f.jobs) == 0 {
		return storage.MaintenanceUpgradeJob{}, f.err
	}
	return f.jobs[0], f.err
}

func maintenanceAPIHandler(t *testing.T, store *fakeMaintenanceUpgradeStore, role string) http.Handler {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("m"), 32), time.Hour, "maintenance-upgrade-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewMaintenanceUpgradesHandler(store, discardLogger()).
		WithReleaseVerifier(&fakeMaintenanceReleaseVerifier{}).Register(mux)
	guarded := auth.Middleware(issuer)(auth.RequireFullSession(auth.RequireRole("owner")(mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}
func (f *fakeMaintenanceUpgradeStore) ListMaintenanceUpgrades(context.Context, string) ([]storage.MaintenanceUpgradeJob, error) {
	return f.jobs, f.err
}
func (*fakeMaintenanceUpgradeStore) PendingMaintenanceUpgrade(context.Context, string) (*storage.MaintenanceUpgradeJob, error) {
	return nil, nil
}
func (*fakeMaintenanceUpgradeStore) AckMaintenanceUpgrade(context.Context, string, storage.MaintenanceUpgradeAck) error {
	return nil
}
func (*fakeMaintenanceUpgradeStore) AuthorizeMaintenanceRelease(context.Context, string, string) (bool, error) {
	return false, nil
}

type fakeMaintenanceReleaseVerifier struct {
	verified storage.MaintenanceRelease
	err      error
}

func (v *fakeMaintenanceReleaseVerifier) Verify(_ context.Context, release storage.MaintenanceRelease) error {
	v.verified = release
	return v.err
}

func testMaintenanceRelease() storage.MaintenanceRelease {
	return storage.MaintenanceRelease{ID: "quarantinekeyctl-m4405a", Version: "m4.405a",
		Tool: storage.MaintenanceToolQuarantineKeyctl, Architecture: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 4096, Signature: strings.Repeat("b", 86)}
}

func TestMaintenanceReleaseRegistrationVerifiesFixedToolBeforeStore(t *testing.T) {
	store := &fakeMaintenanceUpgradeStore{}
	verifier := &fakeMaintenanceReleaseVerifier{}
	handler := NewMaintenanceUpgradesHandler(store, discardLogger()).WithReleaseVerifier(verifier)
	body, err := json.Marshal(testMaintenanceRelease())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-maintenance-releases", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.registerRelease(rec, req)
	if rec.Code != http.StatusCreated || verifier.verified.Tool != storage.MaintenanceToolQuarantineKeyctl ||
		store.registered.ID == "" || strings.Contains(rec.Body.String(), "sha256") ||
		strings.Contains(rec.Body.String(), "signature") {
		t.Fatalf("status=%d verified=%+v registered=%+v body=%q", rec.Code, verifier.verified, store.registered, rec.Body.String())
	}
}

func TestMaintenanceReleaseRegistrationRejectsUnsafeRepresentations(t *testing.T) {
	handler := NewMaintenanceUpgradesHandler(&fakeMaintenanceUpgradeStore{}, discardLogger()).
		WithReleaseVerifier(&fakeMaintenanceReleaseVerifier{})
	valid := testMaintenanceRelease()
	body, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		strings.TrimSuffix(string(body), "}") + `,"tool":"quarantinekeyctl"}`,
		string(body) + `{}`,
		strings.Replace(string(body), `"tool":"quarantinekeyctl"`, `"tool":"retentionctl"`, 1),
		strings.TrimSuffix(string(body), "}") + `,"path":"/tmp/tool"}`,
	}
	for _, raw := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-maintenance-releases", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.registerRelease(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body=%q status=%d response=%q", raw, rec.Code, rec.Body.String())
		}
	}
}

func TestMaintenanceUpgradeListProjectionPreservesBlockingStatusWithoutArtifactAuthority(t *testing.T) {
	release := testMaintenanceRelease()
	release.CreatedAt = time.Now().UTC()
	job := storage.MaintenanceUpgradeJob{ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		AgentID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Release: release,
		FromVersion: "m4.404a", Status: "execution_unknown", CreatedAt: time.Now().UTC()}
	handler := NewMaintenanceUpgradesHandler(&fakeMaintenanceUpgradeStore{jobs: []storage.MaintenanceUpgradeJob{job}}, discardLogger())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent-maintenance-upgrades", nil)
	rec := httptest.NewRecorder()
	handler.listUpgrades(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"execution_unknown"`) ||
		strings.Contains(rec.Body.String(), "sha256") || strings.Contains(rec.Body.String(), "signature") {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestMaintenanceReleaseVerificationFailureIsSynthetic(t *testing.T) {
	store := &fakeMaintenanceUpgradeStore{}
	verifier := &fakeMaintenanceReleaseVerifier{err: errors.New("secret provider detail")}
	handler := NewMaintenanceUpgradesHandler(store, discardLogger()).WithReleaseVerifier(verifier)
	body, err := json.Marshal(testMaintenanceRelease())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-maintenance-releases", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.registerRelease(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "secret") || store.registered.ID != "" {
		t.Fatalf("status=%d body=%q registered=%+v", rec.Code, rec.Body.String(), store.registered)
	}
}

func TestMaintenanceUpgradeRouteRequiresOwnerAndUsesClaims(t *testing.T) {
	release := testMaintenanceRelease()
	release.CreatedAt = time.Now().UTC()
	job := storage.MaintenanceUpgradeJob{ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		AgentID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Release: release,
		FromVersion: "m4.404a", Status: "pending", CreatedAt: time.Now().UTC()}
	body := `{"agent_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","release_id":"quarantinekeyctl-m4405a"}`

	viewerStore := &fakeMaintenanceUpgradeStore{jobs: []storage.MaintenanceUpgradeJob{job}}
	viewerReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent-maintenance-upgrades", strings.NewReader(body))
	viewerReq.Header.Set("Content-Type", "application/json")
	viewerRec := httptest.NewRecorder()
	maintenanceAPIHandler(t, viewerStore, "viewer").ServeHTTP(viewerRec, viewerReq)
	if viewerRec.Code != http.StatusForbidden || viewerStore.enqueued.AgentID != "" {
		t.Fatalf("viewer status=%d input=%+v", viewerRec.Code, viewerStore.enqueued)
	}

	ownerStore := &fakeMaintenanceUpgradeStore{jobs: []storage.MaintenanceUpgradeJob{job}}
	ownerReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent-maintenance-upgrades", strings.NewReader(body))
	ownerReq.Header.Set("Content-Type", "application/json")
	ownerRec := httptest.NewRecorder()
	maintenanceAPIHandler(t, ownerStore, "owner").ServeHTTP(ownerRec, ownerReq)
	if ownerRec.Code != http.StatusCreated || ownerStore.enqueued.OrgID != accountTestOrgID ||
		ownerStore.enqueued.ActorUserID != accountTestUserID || ownerStore.enqueued.AgentID != job.AgentID {
		t.Fatalf("owner status=%d input=%+v body=%q", ownerRec.Code, ownerStore.enqueued, ownerRec.Body.String())
	}
}
