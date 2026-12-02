package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxAccountSessionsResponseBytes = 32 << 10
	maxAccountSessionNameBodyBytes  = 512
)

type accountSessionView struct {
	ID          string `json:"id"`
	Generation  int64  `json:"generation"`
	SessionKind string `json:"session_kind"`
	AuthMethod  string `json:"auth_method"`
	DisplayName string `json:"display_name"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
	Current     bool   `json:"current"`
}

type accountSessionsResponse struct {
	Items []accountSessionView `json:"items"`
	Count int                  `json:"count"`
}

func (h *AccountHandler) listSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.sessions == nil {
		logAPIFailure(h.log, apiFailureListAccountSessions)
		writeErr(w, http.StatusServiceUnavailable, "account sessions unavailable")
		return
	}
	values, err := callAPIDependency(func() ([]storage.AccountSession, error) {
		return h.sessions.ListOwnSessions(r.Context(), claims.OrgID, claims.UserID, storage.MaxAccountSessionLimit)
	})
	if err != nil || storage.ValidateAccountSessions(values, claims.OrgID, claims.UserID, storage.MaxAccountSessionLimit) != nil {
		logAPIFailure(h.log, apiFailureListAccountSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]accountSessionView, len(values))
	for index, value := range values {
		items[index] = accountSessionView{ID: value.ID, Generation: value.Generation,
			SessionKind: value.SessionKind, AuthMethod: value.AuthMethod, DisplayName: value.DisplayName,
			CreatedAt: value.CreatedAt.UTC().Format(timeRFC3339),
			ExpiresAt: value.ExpiresAt.UTC().Format(timeRFC3339), Current: value.ID == claims.SessionID}
	}
	response := accountSessionsResponse{Items: items, Count: len(items)}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(response); err != nil || body.Len() > maxAccountSessionsResponseBytes {
		logAPIFailure(h.log, apiFailureListAccountSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
}

func (h *AccountHandler) setCurrentSessionDisplayName(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	displayName, ok := decodeAccountSessionDisplayName(w, r)
	if !ok || !storage.ValidAccountSessionDisplayName(displayName) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || !storage.ValidLoginUUID(claims.SessionID) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.sessions == nil {
		logAPIFailure(h.log, apiFailureSetAccountSessionName)
		writeErr(w, http.StatusServiceUnavailable, "account sessions unavailable")
		return
	}
	err := callAPIDependencyError(func() error {
		return h.sessions.SetOwnSessionDisplayName(r.Context(), claims.OrgID, claims.UserID,
			claims.SessionID, displayName)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "session not found")
			return
		}
		logAPIFailure(h.log, apiFailureSetAccountSessionName)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func decodeAccountSessionDisplayName(w http.ResponseWriter, r *http.Request) (string, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAccountSessionNameBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return "", false
	}
	var wire struct {
		DisplayName *string `json:"display_name"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.DisplayName == nil {
		return "", false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return "", false
	}
	return *wire.DisplayName, true
}

func (h *AccountHandler) revokeSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id, valid := normalizeUUIDSelector(r.PathValue("id"), false)
	if !valid {
		writeErr(w, http.StatusBadRequest, "invalid session id")
		return
	}
	if h.sessions == nil {
		logAPIFailure(h.log, apiFailureRevokeAccountSession)
		writeErr(w, http.StatusServiceUnavailable, "account sessions unavailable")
		return
	}
	err := callAPIDependencyError(func() error {
		return h.sessions.RevokeOwnSession(r.Context(), claims.OrgID, claims.UserID, id)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "session not found")
			return
		}
		logAPIFailure(h.log, apiFailureRevokeAccountSession)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccountHandler) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	if !emptyRequestBody(w, r) {
		writeErr(w, http.StatusBadRequest, "request body is not allowed")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok || !storage.ValidLoginUUID(claims.SessionID) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.sessions == nil {
		logAPIFailure(h.log, apiFailureRevokeOtherAccountSessions)
		writeErr(w, http.StatusServiceUnavailable, "account sessions unavailable")
		return
	}
	err := callAPIDependencyError(func() error {
		return h.sessions.RevokeOtherOwnSessions(r.Context(), claims.OrgID, claims.UserID,
			claims.SessionID)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		logAPIFailure(h.log, apiFailureRevokeOtherAccountSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

const timeRFC3339 = "2006-01-02T15:04:05Z07:00"
