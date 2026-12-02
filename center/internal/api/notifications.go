package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxNotificationJSONBytes            = 128 << 10
	maxNotificationReadThroughBodyBytes = 1 << 10
	maxNotificationPreferencesBodyBytes = 1 << 10
)

type notificationPage struct {
	Items        []storage.Notification `json:"items"`
	Count        int                    `json:"count"`
	Limit        int                    `json:"limit"`
	NextBeforeID string                 `json:"next_before_id,omitempty"`
}

// NotificationsHandler 只服务 JWT 用户本人的持久收件箱。recipient identity 始终
// 来自已验证 claims，URL/query/body 都没有 user_id 覆盖入口。
type NotificationsHandler struct {
	store storage.NotificationStore
	log   *slog.Logger
}

func NewNotificationsHandler(store storage.NotificationStore, log *slog.Logger) *NotificationsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &NotificationsHandler{store: store, log: log}
}

func (h *NotificationsHandler) Register(mux *http.ServeMux) {
	if h == nil || h.store == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/notifications", h.list)
	mux.HandleFunc("GET /api/v1/notifications/unread-count", h.unreadCount)
	mux.HandleFunc("PUT /api/v1/notifications/read-through", h.markReadThrough)
	mux.HandleFunc("PUT /api/v1/notifications/{id}/read", h.markRead)
	mux.HandleFunc("GET /api/v1/notifications/preferences", h.getPreferences)
	mux.HandleFunc("PUT /api/v1/notifications/preferences", h.updatePreferences)
}

func (h *NotificationsHandler) getPreferences(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	value, err := callAPIDependency(func() (storage.NotificationPreferences, error) {
		return h.store.GetNotificationPreferences(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil || storage.ValidateNotificationPreferences(value) != nil || !writeNotificationJSON(w, value) {
		logAPIFailure(h.log, apiFailureGetNotificationPreferences)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *NotificationsHandler) updatePreferences(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	update, ok := decodeNotificationPreferencesUpdate(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid notification preferences")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	update.OrgID = claims.OrgID
	update.RecipientUserID = claims.UserID
	value, err := callAPIDependency(func() (storage.NotificationPreferences, error) {
		return h.store.UpdateNotificationPreferences(r.Context(), update)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotificationPreferencesConflict) {
			writeErr(w, http.StatusConflict, "notification preferences were changed; reload and retry")
			return
		}
		if isAPIError(err, storage.ErrInvalidNotificationPreferences) {
			writeErr(w, http.StatusBadRequest, "invalid notification preferences")
			return
		}
		logAPIFailure(h.log, apiFailureUpdateNotificationPreferences)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateNotificationPreferences(value) != nil || !writeNotificationJSON(w, value) {
		logAPIFailure(h.log, apiFailureUpdateNotificationPreferences)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeNotificationPreferencesUpdate(w http.ResponseWriter, r *http.Request) (storage.NotificationPreferencesUpdate, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxNotificationPreferencesBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return storage.NotificationPreferencesUpdate{}, false
	}
	var wire struct {
		StatusChanged   *bool  `json:"status_changed"`
		CommentAdded    *bool  `json:"comment_added"`
		ExpectedVersion *int64 `json:"expected_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.StatusChanged == nil || wire.CommentAdded == nil ||
		wire.ExpectedVersion == nil || *wire.ExpectedVersion < 0 ||
		*wire.ExpectedVersion >= storage.MaxNotificationPreferenceVersion {
		return storage.NotificationPreferencesUpdate{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return storage.NotificationPreferencesUpdate{}, false
	}
	return storage.NotificationPreferencesUpdate{StatusChanged: *wire.StatusChanged,
		CommentAdded: *wire.CommentAdded, ExpectedVersion: *wire.ExpectedVersion}, true
}

func (h *NotificationsHandler) unreadCount(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	value, err := callAPIDependency(func() (storage.NotificationUnreadCount, error) {
		return h.store.GetNotificationUnreadCount(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil || storage.ValidateNotificationUnreadCount(value) != nil || !writeNotificationJSON(w, value) {
		logAPIFailure(h.log, apiFailureGetNotificationUnreadCount)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *NotificationsHandler) list(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before_id") {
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
	effectiveLimit := storage.ClampNotificationLimit(limit)
	items, err := callAPIDependency(func() ([]storage.Notification, error) {
		return h.store.ListNotifications(r.Context(), storage.NotificationQuery{
			OrgID: claims.OrgID, RecipientUserID: claims.UserID, Limit: limit, BeforeID: beforeID,
		})
	})
	if err != nil || storage.ValidateNotifications(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListNotifications)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.Notification{}
	}
	response := notificationPage{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		response.NextBeforeID = items[len(items)-1].ID
	}
	if !writeNotificationJSON(w, response) {
		logAPIFailure(h.log, apiFailureListNotifications)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *NotificationsHandler) markRead(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	rawID := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != rawID {
		writeErr(w, http.StatusBadRequest, "invalid notification id")
		return
	}
	item, err := callAPIDependency(func() (storage.Notification, error) {
		return h.store.MarkNotificationRead(r.Context(), storage.NotificationRead{
			OrgID: claims.OrgID, RecipientUserID: claims.UserID, NotificationID: id,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "notification not found")
			return
		}
		logAPIFailure(h.log, apiFailureMarkNotificationRead)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if item.ID != rawID || item.ReadAt == nil || storage.ValidateNotifications([]storage.Notification{item}, 1) != nil ||
		!writeNotificationJSON(w, item) {
		logAPIFailure(h.log, apiFailureMarkNotificationRead)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *NotificationsHandler) markReadThrough(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	raw, id, ok := decodeNotificationReadThrough(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	result, err := callAPIDependency(func() (storage.NotificationReadThroughResult, error) {
		return h.store.MarkNotificationsReadThrough(r.Context(), storage.NotificationReadThrough{
			OrgID: claims.OrgID, RecipientUserID: claims.UserID, ThroughID: id,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "notification not found")
			return
		}
		logAPIFailure(h.log, apiFailureMarkNotificationsReadThrough)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if result.ThroughID != raw || storage.ValidateNotificationReadThroughResult(result) != nil ||
		!writeNotificationJSON(w, result) {
		logAPIFailure(h.log, apiFailureMarkNotificationsReadThrough)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeNotificationReadThrough(w http.ResponseWriter, r *http.Request) (string, int64, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxNotificationReadThroughBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return "", 0, false
	}
	var body struct {
		ThroughID string `json:"through_id"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return "", 0, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return "", 0, false
	}
	value := strings.TrimSpace(body.ThroughID)
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != value || value != body.ThroughID {
		return "", 0, false
	}
	return value, id, true
}

func writeNotificationJSON(w http.ResponseWriter, value any) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxNotificationJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return true
}
