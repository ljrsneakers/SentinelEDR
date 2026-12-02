package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type fakeAgentUpgradeStore struct {
	releases     []storage.AgentRelease
	jobs         []storage.AgentUpgradeJob
	registered   storage.AgentRelease
	enqueueInput storage.AgentUpgradeRequest
	err          error
}

func (f *fakeAgentUpgradeStore) RegisterAgentRelease(_ context.Context, release storage.AgentRelease) error {
	f.registered = release
	return f.err
}
func (f *fakeAgentUpgradeStore) ListAgentReleases(context.Context) ([]storage.AgentRelease, error) {
	return f.releases, f.err
}
func (f *fakeAgentUpgradeStore) EnqueueAgentUpgrade(_ context.Context, request storage.AgentUpgradeRequest) (storage.AgentUpgradeJob, error) {
	f.enqueueInput = request
	if len(f.jobs) == 0 {
		return storage.AgentUpgradeJob{}, f.err
	}
	return f.jobs[0], f.err
}
func (f *fakeAgentUpgradeStore) ListAgentUpgrades(_ context.Context, _ string) ([]storage.AgentUpgradeJob, error) {
	return f.jobs, f.err
}
func (*fakeAgentUpgradeStore) PendingAgentUpgrade(context.Context, string) (*storage.AgentUpgradeJob, error) {
	return nil, nil
}
func (*fakeAgentUpgradeStore) AckAgentUpgrade(context.Context, string, string, storage.AgentUpgradeAck) error {
	return nil
}
func (*fakeAgentUpgradeStore) AuthorizeAgentRelease(context.Context, string, string) (bool, error) {
	return false, nil
}

type fakeReleaseVerifier struct {
	verified storage.AgentRelease
	err      error
}

func (v *fakeReleaseVerifier) Verify(_ context.Context, release storage.AgentRelease) error {
	v.verified = release
	return v.err
}

func testAgentRelease() storage.AgentRelease {
	return storage.AgentRelease{ID: "v2-linux-amd64", Version: "2.0.0", Architecture: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 4096, Signature: strings.Repeat("b", 86)}
}

func TestAgentReleaseRegistrationVerifiesBeforeStore(t *testing.T) {
	store := &fakeAgentUpgradeStore{}
	verifier := &fakeReleaseVerifier{}
	handler := NewAgentUpgradesHandler(store, discardLogger()).WithReleaseVerifier(verifier)
	body, err := json.Marshal(testAgentRelease())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-releases", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.Register(http.NewServeMux())
	handler.registerRelease(rec, req)
	if rec.Code != http.StatusCreated || verifier.verified.ID == "" || store.registered.ID == "" {
		t.Fatalf("status=%d verified=%+v registered=%+v", rec.Code, verifier.verified, store.registered)
	}
}

func TestAgentReleaseRegistrationRejectsFailedVerification(t *testing.T) {
	store := &fakeAgentUpgradeStore{}
	verifier := &fakeReleaseVerifier{err: errors.New("untrusted extension body")}
	handler := NewAgentUpgradesHandler(store, discardLogger()).WithReleaseVerifier(verifier)
	body, err := json.Marshal(testAgentRelease())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-releases", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.registerRelease(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || store.registered.ID != "" ||
		strings.Contains(rec.Body.String(), "untrusted") {
		t.Fatalf("status=%d body=%q registered=%+v", rec.Code, rec.Body.String(), store.registered)
	}
}

func TestAgentUpgradeListsUseBoundedStoreProjections(t *testing.T) {
	release := testAgentRelease()
	release.CreatedAt = time.Now().UTC()
	job := storage.AgentUpgradeJob{ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		AgentID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Release: release,
		FromVersion: "1.9.0", Status: "pending", CreatedAt: time.Now().UTC()}
	store := &fakeAgentUpgradeStore{releases: []storage.AgentRelease{release}, jobs: []storage.AgentUpgradeJob{job}}
	handler := NewAgentUpgradesHandler(store, discardLogger())
	for _, path := range []string{"/api/v1/agent-releases", "/api/v1/agent-upgrades"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		if strings.HasSuffix(path, "releases") {
			handler.listReleases(rec, req)
		} else {
			handler.listUpgrades(rec, req)
		}
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":1`) {
			t.Fatalf("path=%s status=%d body=%q", path, rec.Code, rec.Body.String())
		}
	}
}
