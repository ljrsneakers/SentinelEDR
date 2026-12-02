package api

// Events 管理读面只服务安全索引。任意原始 JSON、trace_key 与 agent_seq 都不在
// Store 契约内，因此 Handler 不能因前端需求漂移而意外把敏感证据透传给浏览器。

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type EventsHandler struct {
	store eventReadStore
	log   *slog.Logger
}

type eventReadStore interface {
	storage.EventAssetReader
	storage.SSHEventEvidenceReader
	storage.ProcessEventEvidenceReader
	storage.NetworkEventEvidenceReader
	storage.FIMEventEvidenceReader
	storage.HoneypotEventEvidenceReader
	storage.WebShellEventEvidenceReader
	storage.WebLogEventEvidenceReader
	storage.PersistenceEventEvidenceReader
	storage.SSHResidencyEventEvidenceReader
	storage.CMSCoreIntegrityEventEvidenceReader
	storage.CMSDBAuditEventEvidenceReader
	storage.WordPressIntegrityEventEvidenceReader
	storage.EyouCMSIntegrityEventEvidenceReader
	storage.SecurityBaselineEventEvidenceReader
	storage.SiteIsolationEventEvidenceReader
	storage.PrivilegeSurfaceEventEvidenceReader
	storage.InventorySnapshotEventEvidenceReader
}

func NewEventsHandler(store eventReadStore, log *slog.Logger) *EventsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &EventsHandler{store: store, log: log}
}

func (h *EventsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/events", h.listEvents)
	mux.HandleFunc("GET /api/v1/events/{id}", h.getEvent)
	mux.HandleFunc("GET /api/v1/events/{id}/ssh", h.getSSHEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/process", h.getProcessEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/network", h.getNetworkEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/fim", h.getFIMEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/honeypot", h.getHoneypotEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/webshell", h.getWebShellEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/weblog", h.getWebLogEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/persistence", h.getPersistenceEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/ssh-residency", h.getSSHResidencyEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/cms-core", h.getCMSCoreIntegrityEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/cms-db-audit", h.getCMSDBAuditEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/wordpress-integrity", h.getWordPressIntegrityEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/eyoucms-integrity", h.getEyouCMSIntegrityEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/security-baseline", h.getSecurityBaselineEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/site-isolation", h.getSiteIsolationEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/privilege-surface", h.getPrivilegeSurfaceEventEvidence)
	mux.HandleFunc("GET /api/v1/events/{id}/inventory-snapshot", h.getInventorySnapshotEventEvidence)
}

type eventListResponse struct {
	Items        []storage.EventAsset `json:"items"`
	Count        int                  `json:"count"`
	Limit        int                  `json:"limit"`
	NextBefore   string               `json:"next_before,omitempty"`
	NextBeforeID string               `json:"next_before_id,omitempty"`
}

func (h *EventsHandler) listEvents(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "server_id", "site_id", "type", "from", "until",
		"limit", "before", "before_id") {
		return
	}
	query := r.URL.Query()
	serverID, ok := normalizeUUIDSelector(strings.TrimSpace(query.Get("server_id")), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	siteID, ok := normalizeUUIDSelector(strings.TrimSpace(query.Get("site_id")), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid site_id")
		return
	}
	eventType := strings.TrimSpace(query.Get("type"))
	if eventType != "" && !storage.ValidEventAssetType(eventType) {
		writeErr(w, http.StatusBadRequest, "invalid event type")
		return
	}
	limit, ok := parseEventInteger(query.Get("limit"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid limit")
		return
	}
	from, ok := parseOptionalEventTime(query.Get("from"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid from (want RFC3339)")
		return
	}
	until, ok := parseOptionalEventTime(query.Get("until"))
	if !ok || !from.IsZero() && !until.IsZero() && !from.Before(until) {
		writeErr(w, http.StatusBadRequest, "invalid until (want RFC3339 after from)")
		return
	}
	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeID := strings.TrimSpace(query.Get("before_id"))
	if (beforeRaw == "") != (beforeID == "") || beforeID != "" && !storage.ValidEventAssetID(beforeID) {
		writeErr(w, http.StatusBadRequest, "invalid event pagination")
		return
	}
	before, ok := parseOptionalEventTime(beforeRaw)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid before (want RFC3339)")
		return
	}

	request := storage.EventAssetQuery{
		OrgID: orgScope(r), ServerID: serverID, SiteID: siteID, Type: eventType,
		From: from, Until: until, Before: before, BeforeID: beforeID, Limit: limit,
	}
	if storage.ValidateEventAssetQuery(request) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event query")
		return
	}
	items, err := callAPIDependency(func() ([]storage.EventAsset, error) {
		return h.store.ListEventAssets(r.Context(), request)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListEvents)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampEventAssetLimit(limit)
	if storage.ValidateEventAssetList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListEvents)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = append([]storage.EventAsset(nil), items...)
	if items == nil {
		items = []storage.EventAsset{}
	}
	response := eventListResponse{Items: items, Count: len(items), Limit: effectiveLimit}
	if len(items) == effectiveLimit {
		last := items[len(items)-1]
		response.NextBefore = last.CreatedAt.UTC().Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	setEventReadHeaders(w)
	if !writeAssetJSON(w, response) {
		logAPIFailure(h.log, apiFailureListEvents)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getEvent(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.EventAsset, error) {
		return h.store.GetEventAsset(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.ID != id || !item.CreatedAt.Equal(at) || storage.ValidateEventAsset(item) != nil {
			logAPIFailure(h.log, apiFailureGetEvent)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetEvent)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "event not found")
	default:
		logAPIFailure(h.log, apiFailureGetEvent)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getSSHEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.SSHEventEvidence, error) {
		return h.store.GetSSHEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateSSHEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetSSHEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		item = storage.CloneSSHEventEvidence(item)
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetSSHEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "ssh event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetSSHEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getProcessEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.ProcessEventEvidence, error) {
		return h.store.GetProcessEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateProcessEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetProcessEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetProcessEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "process event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetProcessEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getNetworkEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.NetworkEventEvidence, error) {
		return h.store.GetNetworkEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateNetworkEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetNetworkEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetNetworkEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "network event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetNetworkEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getFIMEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.FIMEventEvidence, error) {
		return h.store.GetFIMEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateFIMEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetFIMEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetFIMEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "fim event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetFIMEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getHoneypotEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.HoneypotEventEvidence, error) {
		return h.store.GetHoneypotEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateHoneypotEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetHoneypotEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetHoneypotEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "honeypot event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetHoneypotEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getWebShellEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.WebShellEventEvidence, error) {
		return h.store.GetWebShellEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateWebShellEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetWebShellEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		item = storage.CloneWebShellEventEvidence(item)
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetWebShellEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "webshell event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetWebShellEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getWebLogEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.WebLogEventEvidence, error) {
		return h.store.GetWebLogEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateWebLogEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetWebLogEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		item = storage.CloneWebLogEventEvidence(item)
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetWebLogEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "weblog event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetWebLogEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getPersistenceEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.PersistenceEventEvidence, error) {
		return h.store.GetPersistenceEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidatePersistenceEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetPersistenceEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		item = storage.ClonePersistenceEventEvidence(item)
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetPersistenceEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "persistence event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetPersistenceEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getSSHResidencyEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.SSHResidencyEventEvidence, error) {
		return h.store.GetSSHResidencyEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateSSHResidencyEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetSSHResidencyEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		item = storage.CloneSSHResidencyEventEvidence(item)
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetSSHResidencyEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "ssh residency event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetSSHResidencyEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getCMSCoreIntegrityEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.CMSCoreIntegrityEventEvidence, error) {
		return h.store.GetCMSCoreIntegrityEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateCMSCoreIntegrityEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetCMSCoreIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetCMSCoreIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "cms core integrity event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetCMSCoreIntegrityEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getCMSDBAuditEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.CMSDBAuditEventEvidence, error) {
		return h.store.GetCMSDBAuditEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateCMSDBAuditEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetCMSDBAuditEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetCMSDBAuditEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "cms database audit event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetCMSDBAuditEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getWordPressIntegrityEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.WordPressIntegrityEventEvidence, error) {
		return h.store.GetWordPressIntegrityEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateWordPressIntegrityEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetWordPressIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetWordPressIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "wordpress integrity event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetWordPressIntegrityEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getEyouCMSIntegrityEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.EyouCMSIntegrityEventEvidence, error) {
		return h.store.GetEyouCMSIntegrityEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateEyouCMSIntegrityEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetEyouCMSIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetEyouCMSIntegrityEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "eyoucms integrity event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetEyouCMSIntegrityEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getSecurityBaselineEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.SecurityBaselineEventEvidence, error) {
		return h.store.GetSecurityBaselineEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateSecurityBaselineEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetSecurityBaselineEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetSecurityBaselineEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "security baseline event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetSecurityBaselineEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getSiteIsolationEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.SiteIsolationEventEvidence, error) {
		return h.store.GetSiteIsolationEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateSiteIsolationEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetSiteIsolationEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetSiteIsolationEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "site isolation event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetSiteIsolationEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getPrivilegeSurfaceEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.PrivilegeSurfaceEventEvidence, error) {
		return h.store.GetPrivilegeSurfaceEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidatePrivilegeSurfaceEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetPrivilegeSurfaceEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetPrivilegeSurfaceEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "privilege surface event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetPrivilegeSurfaceEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *EventsHandler) getInventorySnapshotEventEvidence(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "at") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !storage.ValidEventAssetID(id) {
		writeErr(w, http.StatusBadRequest, "invalid event id")
		return
	}
	at, ok := parseEventIdentityTime(r.URL.Query().Get("at"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid at (want RFC3339)")
		return
	}
	orgID := orgScope(r)
	if storage.ValidateEventAssetQuery(storage.EventAssetQuery{OrgID: orgID, Before: at, BeforeID: id}) != nil {
		writeErr(w, http.StatusBadRequest, "invalid event identity")
		return
	}
	item, err := callAPIDependency(func() (storage.InventorySnapshotEventEvidence, error) {
		return h.store.GetInventorySnapshotEventEvidence(r.Context(), orgID, id, at)
	})
	switch {
	case err == nil:
		if item.EventID != id || !item.CreatedAt.Equal(at) || storage.ValidateInventorySnapshotEventEvidence(item) != nil {
			logAPIFailure(h.log, apiFailureGetInventorySnapshotEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		setEventReadHeaders(w)
		if !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetInventorySnapshotEventEvidence)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "inventory snapshot event evidence not found")
	default:
		logAPIFailure(h.log, apiFailureGetInventorySnapshotEventEvidence)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func parseEventInteger(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	value, err := strconv.Atoi(raw)
	return value, err == nil
}

func parseOptionalEventTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, true
	}
	value, err := time.Parse(time.RFC3339, raw)
	return value, err == nil && !value.IsZero()
}

// parseEventIdentityTime 解析单事件读取的必选 at。事件身份是 (id,created_at) 精确相等，而
// PostgreSQL TIMESTAMPTZ 只保存到微秒：带非零亚微秒分量的 at 不可能等于任何事件时间，但 pgx
// 编码时会截断到微秒并命中真实事件，随后成功值复验 CreatedAt.Equal(at) 失败而得 500。故在
// API 边界按客户端语义冲突固定 400、零 Store 调用（M4.506a / D-45，#380）；不做微秒规范化，
// 否则会接受一个并不等于事件时间的 at。
func parseEventIdentityTime(raw string) (time.Time, bool) {
	value, ok := parseOptionalEventTime(raw)
	if !ok || value.IsZero() || value.Nanosecond()%int(time.Microsecond) != 0 {
		return time.Time{}, false
	}
	return value, true
}

func setEventReadHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
