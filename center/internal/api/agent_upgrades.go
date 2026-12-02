package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const maxAgentUpgradeBody = 4 << 10

type agentReleaseVerifier interface {
	Verify(context.Context, storage.AgentRelease) error
}

type AgentUpgradesHandler struct {
	store    storage.AgentUpgradeStore
	verifier agentReleaseVerifier
	log      *slog.Logger
}

func (h *AgentUpgradesHandler) WithReleaseVerifier(verifier agentReleaseVerifier) *AgentUpgradesHandler {
	if h != nil {
		h.verifier = verifier
	}
	return h
}

func NewAgentUpgradesHandler(store storage.AgentUpgradeStore, log *slog.Logger) *AgentUpgradesHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AgentUpgradesHandler{store: store, log: log}
}

func (h *AgentUpgradesHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-releases", h.listReleases)
	mux.HandleFunc("POST /api/v1/agent-upgrades", h.enqueue)
	mux.HandleFunc("GET /api/v1/agent-upgrades", h.listUpgrades)
	mux.HandleFunc("POST /api/v1/agent-releases", h.registerRelease)
}

func (h *AgentUpgradesHandler) listReleases(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "release service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.AgentRelease, error) {
		return h.store.ListAgentReleases(r.Context())
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAgentReleases)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

func (h *AgentUpgradesHandler) listUpgrades(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "upgrade service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.AgentUpgradeJob, error) {
		return h.store.ListAgentUpgrades(r.Context(), orgScope(r))
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAgentUpgrades)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

// agentReleaseRegistrationView 是登记 201 的响应投影。RegisterAgentRelease 只返回 error、不回传
// 入库时刻，请求体又要求 created_at 为零值；外层同名字段以 omitzero 遮蔽内嵌字段，省略 Go
// 零值而不是回显 0001-01-01（M4.506a / D-45）。权威登记时间以目录 GET 为准，Store 契约不变。
type agentReleaseRegistrationView struct {
	storage.AgentRelease
	CreatedAt time.Time `json:"created_at,omitzero"`
}

func (h *AgentUpgradesHandler) registerRelease(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil || h.verifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "release service unavailable")
		return
	}
	release, ok := decodeAgentRelease(w, r)
	if !ok {
		return
	}
	// 校验器会解析不可信 ELF 制品，其 panic 与 Store panic 一样只在本调用点合成为固定 500；
	// 普通校验失败仍是 422（#91/#112）。
	if err := callAPIDependencyError(func() error { return h.verifier.Verify(r.Context(), release) }); err != nil {
		if isAPIError(err, errAPIDependencyPanic) {
			logAPIFailure(h.log, apiFailureVerifyAgentRelease)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeErr(w, http.StatusUnprocessableEntity, "release verification failed")
		return
	}
	err := callAPIDependencyError(func() error { return h.store.RegisterAgentRelease(r.Context(), release) })
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, agentReleaseRegistrationView{AgentRelease: release, CreatedAt: release.CreatedAt})
	case isAPIError(err, storage.ErrAgentUpgradeConflict):
		writeErr(w, http.StatusConflict, "release identity conflict")
	case isAPIError(err, storage.ErrInvalidAgentRelease):
		writeErr(w, http.StatusUnprocessableEntity, "release verification failed")
	default:
		logAPIFailure(h.log, apiFailureRegisterAgentRelease)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeAgentRelease(w http.ResponseWriter, r *http.Request) (storage.AgentRelease, bool) {
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return storage.AgentRelease{}, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentUpgradeBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return storage.AgentRelease{}, false
	}
	var release *storage.AgentRelease
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&release) != nil || release == nil || decoder.Decode(&struct{}{}) != io.EOF ||
		storage.ValidateAgentRelease(*release) != nil || !release.CreatedAt.IsZero() {
		writeErr(w, http.StatusBadRequest, "invalid release manifest")
		return storage.AgentRelease{}, false
	}
	return *release, true
}

type agentUpgradeBody struct {
	AgentID   string `json:"agent_id"`
	ReleaseID string `json:"release_id"`
}

func (h *AgentUpgradesHandler) enqueue(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "upgrade service unavailable")
		return
	}
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentUpgradeBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var body *agentUpgradeBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.AgentID = strings.ToLower(strings.TrimSpace(body.AgentID))
	body.ReleaseID = strings.TrimSpace(body.ReleaseID)
	if !validAPIUUID(body.AgentID) || body.ReleaseID == "" || len(body.ReleaseID) > 64 ||
		strings.ContainsAny(body.ReleaseID, "\x00\r\n") {
		writeErr(w, http.StatusBadRequest, "invalid upgrade request")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || claims.UserID == "" {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	job, err := callAPIDependency(func() (storage.AgentUpgradeJob, error) {
		return h.store.EnqueueAgentUpgrade(r.Context(), storage.AgentUpgradeRequest{
			OrgID: orgScope(r), AgentID: body.AgentID, ReleaseID: body.ReleaseID, ActorUserID: claims.UserID,
		})
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, job)
	case isAPIError(err, storage.ErrAgentUpgradeConflict):
		writeErr(w, http.StatusConflict, "agent already has an active upgrade")
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "agent or release not found")
	default:
		logAPIFailure(h.log, apiFailureEnqueueAgentUpgrade)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}
