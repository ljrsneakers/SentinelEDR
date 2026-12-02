package api

// Sites 管理读面与 Worker 的站点清册写面完全分离。这里只接受 viewer 可读的
// 冻结投影，不暴露 labels，也不提供任何修改、重扫或替换清册的入口。

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type SitesHandler struct {
	store storage.SiteAssetReader
	log   *slog.Logger
}

func NewSitesHandler(store storage.SiteAssetReader, log *slog.Logger) *SitesHandler {
	if log == nil {
		log = slog.Default()
	}
	return &SitesHandler{store: store, log: log}
}

func (h *SitesHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/sites", h.listSites)
	mux.HandleFunc("GET /api/v1/sites/{id}", h.getSite)
}

type siteListResponse struct {
	Items        []storage.SiteAsset `json:"items"`
	Count        int                 `json:"count"`
	Limit        int                 `json:"limit"`
	Offset       int                 `json:"offset"`
	NextBefore   string              `json:"next_before,omitempty"`
	NextBeforeID string              `json:"next_before_id,omitempty"`
}

func (h *SitesHandler) listSites(w http.ResponseWriter, r *http.Request) {
	if !requireSingletonQuery(w, r.URL.Query(), "server_id", "limit", "offset", "before", "before_id") {
		return
	}
	query := r.URL.Query()
	serverID, ok := normalizeUUIDSelector(strings.TrimSpace(query.Get("server_id")), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	limit, ok := parseSiteInteger(query.Get("limit"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid limit")
		return
	}
	offset, ok := parseSiteInteger(query.Get("offset"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid offset")
		return
	}
	if offset < 0 {
		offset = 0
	}
	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeIDRaw := strings.TrimSpace(query.Get("before_id"))
	_, offsetProvided := query["offset"]
	if (beforeRaw == "") != (beforeIDRaw == "") || (beforeRaw != "" && offsetProvided) {
		writeErr(w, http.StatusBadRequest, "invalid site pagination")
		return
	}
	var before time.Time
	if beforeRaw != "" {
		parsed, err := time.Parse(time.RFC3339, beforeRaw)
		if err != nil || parsed.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before (want RFC3339)")
			return
		}
		before = parsed
	}
	beforeID, ok := normalizeUUIDSelector(beforeIDRaw, true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid before_id")
		return
	}

	q := storage.SiteAssetQuery{
		OrgID: orgScope(r), ServerID: serverID, Limit: limit, Offset: offset,
		Before: before, BeforeID: beforeID,
	}
	items, err := callAPIDependency(func() ([]storage.SiteAsset, error) {
		return h.store.ListSiteAssets(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListSites)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampSiteAssetLimit(q.Limit)
	if storage.ValidateSiteAssetList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListSites)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneSiteAssetList(items)
	if items == nil {
		items = []storage.SiteAsset{}
	}
	response := siteListResponse{Items: items, Count: len(items), Limit: effectiveLimit, Offset: q.Offset}
	if len(items) == effectiveLimit {
		last := items[len(items)-1]
		response.NextBefore = last.CreatedAt.UTC().Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if !writeAssetJSON(w, response) {
		logAPIFailure(h.log, apiFailureListSites)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *SitesHandler) getSite(w http.ResponseWriter, r *http.Request) {
	id, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	item, err := callAPIDependency(func() (storage.SiteAsset, error) {
		return h.store.GetSiteAsset(r.Context(), orgScope(r), id)
	})
	switch {
	case err == nil:
		if storage.ValidateSiteAsset(item) != nil || !writeAssetJSON(w, item) {
			logAPIFailure(h.log, apiFailureGetSite)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
	case isAPIError(err, storage.ErrNotFound):
		writeErr(w, http.StatusNotFound, "site not found")
	default:
		logAPIFailure(h.log, apiFailureGetSite)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func parseSiteInteger(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	value, err := strconv.Atoi(raw)
	return value, err == nil
}

func cloneSiteAssetList(items []storage.SiteAsset) []storage.SiteAsset {
	if items == nil {
		return nil
	}
	return append([]storage.SiteAsset(nil), items...)
}
