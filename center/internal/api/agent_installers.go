package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/agentinstaller"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const maxAgentInstallerBody = 4 << 10

type agentInstallerRenderer interface {
	Render(context.Context, agentinstaller.Request) (agentinstaller.Result, error)
}

type AgentInstallersHandler struct {
	store    storage.AgentInstallerStore
	renderer agentInstallerRenderer
	endpoint string
	log      *slog.Logger
	random   io.Reader
	now      func() time.Time
}

func NewAgentInstallersHandler(store storage.AgentInstallerStore, renderer agentInstallerRenderer,
	endpoint string, log *slog.Logger) (*AgentInstallersHandler, error) {
	endpoint = strings.TrimSpace(endpoint)
	probe := agentinstaller.Request{Hostname: "probe.invalid", Architecture: "amd64", Endpoint: endpoint,
		Token: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
	if store == nil || renderer == nil || agentinstaller.ValidateRequest(probe) != nil {
		return nil, agentinstaller.ErrInvalidRequest
	}
	if log == nil {
		log = slog.Default()
	}
	return &AgentInstallersHandler{store: store, renderer: renderer, endpoint: strings.TrimSuffix(endpoint, "/"),
		log: log, random: rand.Reader, now: time.Now}, nil
}

func (h *AgentInstallersHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-installers", h.list)
	mux.HandleFunc("POST /api/v1/agent-installers", h.create)
}

func (h *AgentInstallersHandler) list(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "agent installer service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.AgentInstallerProgress, error) {
		return h.store.ListAgentInstallers(r.Context(), orgScope(r))
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureCategory("list_agent_installers"))
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items), "endpoint": h.endpoint})
}

type agentInstallerCreateBody struct {
	Hostname     string `json:"hostname"`
	Architecture string `json:"architecture"`
	TTLHours     int    `json:"ttl_hours"`
}

func (h *AgentInstallersHandler) create(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil || h.renderer == nil || h.random == nil || h.now == nil {
		writeErr(w, http.StatusServiceUnavailable, "agent installer service unavailable")
		return
	}
	body, ok := decodeAgentInstallerBody(w, r)
	if !ok {
		return
	}
	claims, claimsOK := auth.ClaimsFrom(r.Context())
	if !claimsOK || claims.UserID == "" {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	installID, token, ok := h.newIdentities()
	if !ok {
		logAPIFailure(h.log, apiFailureCategory("create_agent_installer_random"))
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	rendered, err := callAPIDependency(func() (agentinstaller.Result, error) {
		return h.renderer.Render(r.Context(), agentinstaller.Request{Hostname: body.Hostname,
			Architecture: body.Architecture, Endpoint: h.endpoint, Token: token})
	})
	if err != nil || agentinstaller.ValidateResult(rendered) != nil {
		logAPIFailure(h.log, apiFailureCategory("create_agent_installer_render"))
		writeErr(w, http.StatusServiceUnavailable, "agent installer generation unavailable")
		return
	}
	sum := sha256.Sum256([]byte(token))
	expiresAt := h.now().UTC().Add(time.Duration(body.TTLHours) * time.Hour).Truncate(time.Second)
	progress, err := callAPIDependency(func() (storage.AgentInstallerProgress, error) {
		return h.store.CreateAgentInstaller(r.Context(), storage.AgentInstallerCreate{
			ID: installID, OrgID: orgScope(r), ActorUserID: claims.UserID, Hostname: body.Hostname,
			Architecture: body.Architecture, TokenHash: hex.EncodeToString(sum[:]), ExpiresAt: expiresAt,
		})
	})
	switch {
	case isAPIError(err, storage.ErrAgentInstallerConflict):
		writeErr(w, http.StatusConflict, "an installer already exists for this hostname")
		return
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusForbidden, "installer issuance not permitted")
		return
	case err != nil:
		logAPIFailure(h.log, apiFailureCategory("create_agent_installer_store"))
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	case storage.ValidateAgentInstallerProgress(progress) != nil || progress.ID != installID ||
		progress.Hostname != body.Hostname || progress.Architecture != body.Architecture:
		logAPIFailure(h.log, apiFailureCategory("create_agent_installer_result"))
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	filename := "sentineledr-agent-" + body.Hostname + "-linux-" + body.Architecture + ".run"
	w.Header().Set("Content-Type", agentinstaller.MediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(rendered.Package)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-SentinelEDR-Installer-ID", progress.ID)
	w.Header().Set("X-SentinelEDR-SHA256", rendered.SHA256)
	w.Header().Set("X-SentinelEDR-Expires-At", progress.ExpiresAt.UTC().Format(time.RFC3339))
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(rendered.Package)
}

func decodeAgentInstallerBody(w http.ResponseWriter, r *http.Request) (agentInstallerCreateBody, bool) {
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return agentInstallerCreateBody{}, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentInstallerBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return agentInstallerCreateBody{}, false
	}
	var body *agentInstallerCreateBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return agentInstallerCreateBody{}, false
	}
	body.Hostname = strings.ToLower(strings.TrimSpace(body.Hostname))
	probe := agentinstaller.Request{Hostname: body.Hostname, Architecture: body.Architecture,
		Endpoint: "https://probe.invalid", Token: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
	if body.TTLHours < 1 || body.TTLHours > 168 || agentinstaller.ValidateRequest(probe) != nil {
		writeErr(w, http.StatusBadRequest, "invalid installer request")
		return agentInstallerCreateBody{}, false
	}
	return *body, true
}

func (h *AgentInstallersHandler) newIdentities() (string, string, bool) {
	var idBytes [16]byte
	var tokenBytes [32]byte
	if _, err := io.ReadFull(h.random, idBytes[:]); err != nil {
		return "", "", false
	}
	if _, err := io.ReadFull(h.random, tokenBytes[:]); err != nil {
		return "", "", false
	}
	idBytes[6] = idBytes[6]&0x0f | 0x40
	idBytes[8] = idBytes[8]&0x3f | 0x80
	id := hex.EncodeToString(idBytes[0:4]) + "-" + hex.EncodeToString(idBytes[4:6]) + "-" +
		hex.EncodeToString(idBytes[6:8]) + "-" + hex.EncodeToString(idBytes[8:10]) + "-" + hex.EncodeToString(idBytes[10:16])
	return id, base64.RawURLEncoding.EncodeToString(tokenBytes[:]), true
}
