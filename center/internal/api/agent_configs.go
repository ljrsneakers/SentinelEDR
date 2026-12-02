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

const maxAgentConfigBody = 4 << 10

type agentConfigVerifier interface {
	Verify(context.Context, storage.AgentConfigBundle) error
}

type AgentConfigsHandler struct {
	store    storage.AgentConfigStore
	verifier agentConfigVerifier
	log      *slog.Logger
}

func NewAgentConfigsHandler(store storage.AgentConfigStore, log *slog.Logger) *AgentConfigsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AgentConfigsHandler{store: store, log: log}
}

func (h *AgentConfigsHandler) WithVerifier(verifier agentConfigVerifier) *AgentConfigsHandler {
	if h != nil {
		h.verifier = verifier
	}
	return h
}

func (h *AgentConfigsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agent-configs", h.listConfigs)
	mux.HandleFunc("POST /api/v1/agent-configs", h.registerConfig)
	mux.HandleFunc("GET /api/v1/agent-config-jobs", h.listJobs)
	mux.HandleFunc("POST /api/v1/agent-config-jobs", h.enqueue)
}

func (h *AgentConfigsHandler) listConfigs(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "config service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.AgentConfigBundle, error) {
		return h.store.ListAgentConfigs(r.Context())
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAgentConfigs)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

func (h *AgentConfigsHandler) listJobs(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "config service unavailable")
		return
	}
	items, err := callAPIDependency(func() ([]storage.AgentConfigJob, error) {
		return h.store.ListAgentConfigJobs(r.Context(), orgScope(r))
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAgentConfigJobs)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

// agentConfigRegistrationView 是登记 201 的响应投影：RegisterAgentConfig 只返回 error，请求体
// 要求 created_at 为零值，故以外层 omitzero 字段省略该零值（M4.506a / D-45），Store 契约不变。
type agentConfigRegistrationView struct {
	storage.AgentConfigBundle
	CreatedAt time.Time `json:"created_at,omitzero"`
}

func (h *AgentConfigsHandler) registerConfig(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil || h.verifier == nil {
		writeErr(w, http.StatusServiceUnavailable, "config service unavailable")
		return
	}
	bundle, ok := decodeAgentConfig(w, r)
	if !ok {
		return
	}
	// 校验器 panic 与 Store panic 一样只在本调用点合成为固定 500；普通校验失败仍是 422。
	if err := callAPIDependencyError(func() error { return h.verifier.Verify(r.Context(), bundle) }); err != nil {
		if isAPIError(err, errAPIDependencyPanic) {
			logAPIFailure(h.log, apiFailureVerifyAgentConfig)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeErr(w, http.StatusUnprocessableEntity, "config verification failed")
		return
	}
	err := callAPIDependencyError(func() error { return h.store.RegisterAgentConfig(r.Context(), bundle) })
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, agentConfigRegistrationView{AgentConfigBundle: bundle, CreatedAt: bundle.CreatedAt})
	case isAPIError(err, storage.ErrAgentConfigConflict):
		writeErr(w, http.StatusConflict, "config identity conflict")
	case isAPIError(err, storage.ErrInvalidAgentConfig):
		writeErr(w, http.StatusUnprocessableEntity, "config verification failed")
	default:
		logAPIFailure(h.log, apiFailureRegisterAgentConfig)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeAgentConfig(w http.ResponseWriter, r *http.Request) (storage.AgentConfigBundle, bool) {
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return storage.AgentConfigBundle{}, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentConfigBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return storage.AgentConfigBundle{}, false
	}
	var bundle *storage.AgentConfigBundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&bundle) != nil || bundle == nil || decoder.Decode(&struct{}{}) != io.EOF ||
		storage.ValidateAgentConfig(*bundle) != nil || !bundle.CreatedAt.IsZero() {
		writeErr(w, http.StatusBadRequest, "invalid config manifest")
		return storage.AgentConfigBundle{}, false
	}
	return *bundle, true
}

type agentConfigJobBody struct {
	AgentID  string `json:"agent_id"`
	ConfigID string `json:"config_id"`
}

func (h *AgentConfigsHandler) enqueue(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "config service unavailable")
		return
	}
	if !validSingleJSONContentType(r) || !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentConfigBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var body *agentConfigJobBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body == nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.AgentID = strings.ToLower(strings.TrimSpace(body.AgentID))
	body.ConfigID = strings.TrimSpace(body.ConfigID)
	if !validAPIUUID(body.AgentID) || body.ConfigID == "" || len(body.ConfigID) > 64 ||
		strings.ContainsAny(body.ConfigID, "\x00\r\n") {
		writeErr(w, http.StatusBadRequest, "invalid config request")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || claims.UserID == "" {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	job, err := callAPIDependency(func() (storage.AgentConfigJob, error) {
		return h.store.EnqueueAgentConfig(r.Context(), storage.AgentConfigRequest{
			OrgID: orgScope(r), AgentID: body.AgentID, ConfigID: body.ConfigID, ActorUserID: claims.UserID,
		})
	})
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, job)
	case isAPIError(err, storage.ErrAgentConfigConflict):
		writeErr(w, http.StatusConflict, "agent already has an active control task")
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "agent or config not found")
	default:
		logAPIFailure(h.log, apiFailureEnqueueAgentConfig)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}
