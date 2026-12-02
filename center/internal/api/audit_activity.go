package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const maxAuditActivityJSONBytes = 1 << 20

type auditActivityPage struct {
	Items        []storage.AuditActivity `json:"items"`
	Count        int                     `json:"count"`
	Limit        int                     `json:"limit"`
	NextBeforeID string                  `json:"next_before_id,omitempty"`
}

type AuditActivityHandler struct {
	reader storage.AuditActivityReader
	log    *slog.Logger
}

func NewAuditActivityHandler(reader storage.AuditActivityReader, log *slog.Logger) *AuditActivityHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AuditActivityHandler{reader: reader, log: log}
}

func (h *AuditActivityHandler) Register(mux *http.ServeMux) {
	if h == nil || h.reader == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/audit-activities", h.list)
}

func (h *AuditActivityHandler) list(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_id", "target_type", "action", "actor", "target_id") {
		return
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	var beforeID int64
	if raw := strings.TrimSpace(query.Get("before_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != raw {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
		beforeID = parsed
	}
	targetType := strings.TrimSpace(query.Get("target_type"))
	action := strings.TrimSpace(query.Get("action"))
	actor := strings.TrimSpace(query.Get("actor"))
	if actor != "" && actor != storage.AuditActorKindSystem {
		var actorOK bool
		actor, actorOK = normalizeUUIDSelector(actor, false)
		if !actorOK {
			writeErr(w, http.StatusBadRequest, "invalid actor")
			return
		}
	}
	targetID := strings.TrimSpace(query.Get("target_id"))
	if targetID != "" {
		var targetOK bool
		targetID, targetOK = normalizeUUIDSelector(targetID, false)
		if !targetOK {
			writeErr(w, http.StatusBadRequest, "invalid target_id")
			return
		}
	}
	storageQuery := storage.AuditActivityQuery{
		OrgID: claims.OrgID, TargetType: targetType, Action: action, Actor: actor,
		TargetID: targetID, Limit: limit, BeforeAuditID: beforeID,
	}
	if storage.ValidateAuditActivityQuery(storageQuery) != nil {
		writeErr(w, http.StatusBadRequest, "invalid audit activity query")
		return
	}
	effectiveLimit := storage.ClampAuditActivityLimit(limit)
	items, err := callAPIDependency(func() ([]storage.AuditActivity, error) {
		return h.reader.ListAuditActivities(r.Context(), storageQuery)
	})
	if err != nil || storage.ValidateAuditActivities(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListAuditActivities)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.AuditActivity{}
	}
	response := auditActivityPage{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		response.NextBeforeID = items[len(items)-1].AuditID
	}
	if !writeAuditActivityJSON(w, response) {
		logAPIFailure(h.log, apiFailureListAuditActivities)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func writeAuditActivityJSON(w http.ResponseWriter, value auditActivityPage) bool {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil || body.Len() > maxAuditActivityJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(body.Bytes())
	return err == nil
}
