package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	defaultLoginHistoryLimit     = 20
	maxLoginHistoryResponseBytes = 64 << 10
)

type loginHistoryItem struct {
	Generation  string `json:"generation"`
	Method      string `json:"method"`
	SessionKind string `json:"session_kind"`
	OccurredAt  string `json:"occurred_at"`
}

type loginHistoryResponse struct {
	Items                []loginHistoryItem `json:"items"`
	Count                int                `json:"count"`
	Limit                int                `json:"limit"`
	NextBeforeGeneration string             `json:"next_before_generation,omitempty"`
}

func (h *AccountHandler) listLoginHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_generation") {
		return
	}
	limit := defaultLoginHistoryLimit
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > storage.MaxLoginHistoryLimit || strconv.Itoa(parsed) != raw {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	var before int64
	if raw := strings.TrimSpace(query.Get("before_generation")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || parsed > storage.MaxLoginGeneration || strconv.FormatInt(parsed, 10) != raw {
			writeErr(w, http.StatusBadRequest, "invalid before_generation")
			return
		}
		before = parsed
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.history == nil {
		logAPIFailure(h.log, apiFailureListLoginHistory)
		writeErr(w, http.StatusServiceUnavailable, "account history temporarily unavailable")
		return
	}
	entries, err := callAPIDependency(func() ([]storage.LoginHistoryEntry, error) {
		return h.history.ListOwnLoginHistory(r.Context(), claims.OrgID, claims.UserID, before, limit)
	})
	if err != nil || storage.ValidateLoginHistoryPage(entries, claims.OrgID, claims.UserID, before, limit) != nil {
		logAPIFailure(h.log, apiFailureListLoginHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]loginHistoryItem, len(entries))
	for i := range entries {
		items[i] = loginHistoryItem{
			Generation: strconv.FormatInt(entries[i].Generation, 10),
			Method:     entries[i].Method, SessionKind: entries[i].SessionKind,
			OccurredAt: entries[i].OccurredAt.UTC().Format(time.RFC3339Nano),
		}
	}
	response := loginHistoryResponse{Items: items, Count: len(items), Limit: limit}
	if len(entries) == limit {
		response.NextBeforeGeneration = strconv.FormatInt(entries[len(entries)-1].Generation, 10)
	}
	if !writeLoginHistoryJSON(w, response) {
		logAPIFailure(h.log, apiFailureListLoginHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func writeLoginHistoryJSON(w http.ResponseWriter, response loginHistoryResponse) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(response); err != nil || body.Len() > maxLoginHistoryResponseBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
