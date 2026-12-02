package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxAgentLifecycleBodyBytes = 1 << 10
	maxAgentLifecycleJSONBytes = 4 << 10
)

type AgentLifecycleHandler struct {
	store storage.AgentLifecycleStore
	log   *slog.Logger
}

type agentRevocationRequest struct {
	ExpectedLifecycleVersion int64
}

func NewAgentLifecycleHandler(store storage.AgentLifecycleStore, log *slog.Logger) *AgentLifecycleHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AgentLifecycleHandler{store: store, log: log}
}

func (h *AgentLifecycleHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/agents/{id}/revoke", h.revoke)
}

func (h *AgentLifecycleHandler) revoke(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	agentID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid agent id")
		return
	}
	request, ok := decodeAgentRevocationRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	result, err := callAPIDependency(func() (storage.AgentRevocation, error) {
		return h.store.RevokeAgent(r.Context(), storage.RevokeAgentInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, AgentID: agentID,
			ExpectedLifecycleVersion: request.ExpectedLifecycleVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAgentLifecycleActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "agent not found")
		case isAPIError(err, storage.ErrAgentLifecycleVersionConflict):
			writeErr(w, http.StatusConflict, "agent changed; refresh and retry")
		default:
			// ErrInvalidAssetResult 同时用于直接调用的坏输入与坏成功值；本路由已先验证 UUID 与
			// 版本区间、claims 由 JWT 证明规范，故到达这里只可能是 Store 坏成功值，属服务端错误，
			// 固定 500 与固定类别（M4.506a / D-45），不再伪装成客户端 400。
			logAPIFailure(h.log, apiFailureRevokeAgent)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateAgentRevocation(result) != nil || result.ID != agentID ||
		result.LifecycleVersion != request.ExpectedLifecycleVersion+1 || !writeAgentLifecycleJSON(w, result) {
		logAPIFailure(h.log, apiFailureRevokeAgent)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeAgentRevocationRequest(w http.ResponseWriter, r *http.Request) (agentRevocationRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAgentLifecycleBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return agentRevocationRequest{}, false
	}
	var wire struct {
		ExpectedLifecycleVersion *int64 `json:"expected_lifecycle_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.ExpectedLifecycleVersion == nil {
		return agentRevocationRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || *wire.ExpectedLifecycleVersion < 1 ||
		*wire.ExpectedLifecycleVersion >= 9007199254740991 {
		return agentRevocationRequest{}, false
	}
	return agentRevocationRequest{ExpectedLifecycleVersion: *wire.ExpectedLifecycleVersion}, true
}

func writeAgentLifecycleJSON(w http.ResponseWriter, value storage.AgentRevocation) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxAgentLifecycleJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
