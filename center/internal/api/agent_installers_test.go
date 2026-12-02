package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/agentinstaller"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeInstallerStore struct {
	created storage.AgentInstallerCreate
	items   []storage.AgentInstallerProgress
	err     error
}

func (f *fakeInstallerStore) CreateAgentInstaller(_ context.Context, create storage.AgentInstallerCreate) (storage.AgentInstallerProgress, error) {
	f.created = create
	if f.err != nil {
		return storage.AgentInstallerProgress{}, f.err
	}
	return storage.AgentInstallerProgress{ID: create.ID, ServerID: "20000000-0000-4000-8000-000000000001",
		Hostname: create.Hostname, Architecture: create.Architecture, Status: "waiting_for_install",
		IssuedAt: time.Date(2026, 8, 28, 0, 0, 0, 0, time.UTC), ExpiresAt: create.ExpiresAt}, nil
}
func (f *fakeInstallerStore) ListAgentInstallers(context.Context, string) ([]storage.AgentInstallerProgress, error) {
	return f.items, f.err
}

type fakeInstallerRenderer struct{ request agentinstaller.Request }

func (f *fakeInstallerRenderer) Render(_ context.Context, request agentinstaller.Request) (agentinstaller.Result, error) {
	f.request = request
	pkg := []byte("#!/bin/sh\npackage\n")
	sum := sha256.Sum256(pkg)
	return agentinstaller.Result{Package: pkg, SHA256: hex.EncodeToString(sum[:])}, nil
}

func installerRequest(t *testing.T, h *AgentInstallersHandler, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, storage.DefaultOrgID, string(auth.RoleOwner), 1)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent-installers", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Middleware(issuer)(http.HandlerFunc(h.create)).ServeHTTP(rec, req)
	return rec
}

func TestAgentInstallerCreateReturnsOneShotPackage(t *testing.T) {
	store := &fakeInstallerStore{}
	renderer := &fakeInstallerRenderer{}
	h, err := NewAgentInstallersHandler(store, renderer, "https://edr.example:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.random = bytes.NewReader(make([]byte, 48))
	h.now = func() time.Time { return time.Date(2026, 8, 28, 0, 0, 0, 0, time.UTC) }
	rec := installerRequest(t, h, `{"hostname":"web-01.example","architecture":"amd64","ttl_hours":24}`)
	if rec.Code != http.StatusCreated || rec.Header().Get("Content-Type") != agentinstaller.MediaType ||
		rec.Header().Get("Cache-Control") != "no-store" || rec.Body.String() != "#!/bin/sh\npackage\n" {
		t.Fatalf("unexpected response code=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
	}
	if renderer.request.Token == "" || store.created.TokenHash == "" || strings.Contains(rec.Body.String(), renderer.request.Token) {
		t.Fatal("token boundary violated")
	}
}

func TestAgentInstallerCreateRejectsDuplicateKeysBeforeDependencies(t *testing.T) {
	store := &fakeInstallerStore{}
	renderer := &fakeInstallerRenderer{}
	h, err := NewAgentInstallersHandler(store, renderer, "https://edr.example:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := installerRequest(t, h, `{"hostname":"web-01.example","hostname":"web-02.example","architecture":"amd64","ttl_hours":24}`)
	if rec.Code != http.StatusBadRequest || renderer.request.Token != "" || store.created.ID != "" {
		t.Fatalf("code=%d renderer=%+v store=%+v", rec.Code, renderer.request, store.created)
	}
}

func TestAgentInstallerConflictReturnsNoPackage(t *testing.T) {
	store := &fakeInstallerStore{err: storage.ErrAgentInstallerConflict}
	renderer := &fakeInstallerRenderer{}
	h, err := NewAgentInstallersHandler(store, renderer, "https://edr.example:8443", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.random = bytes.NewReader(make([]byte, 48))
	rec := installerRequest(t, h, `{"hostname":"web-01.example","architecture":"amd64","ttl_hours":24}`)
	if rec.Code != http.StatusConflict || rec.Header().Get("Content-Type") == agentinstaller.MediaType {
		t.Fatalf("code=%d headers=%v", rec.Code, rec.Header())
	}
}
