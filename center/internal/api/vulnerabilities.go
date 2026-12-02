package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/sentineledr/center/internal/storage"
)

const maxVulnerabilityListJSONBytes = 32 << 20

var errVulnerabilityListResponseTooLarge = errors.New("vulnerability list response too large")

// VulnerabilitiesHandler 提供租户隔离的软件包漏洞事实列表。
type VulnerabilitiesHandler struct {
	store storage.VulnerabilityReader
	log   *slog.Logger
}

// NewVulnerabilitiesHandler 装配只读处理器。
func NewVulnerabilitiesHandler(store storage.VulnerabilityReader, log *slog.Logger) *VulnerabilitiesHandler {
	if log == nil {
		log = slog.Default()
	}
	return &VulnerabilitiesHandler{store: store, log: log}
}

// Register 挂载 GET /api/v1/vulnerabilities。
func (h *VulnerabilitiesHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/vulnerabilities", h.list)
}

type vulnerabilityListResponse struct {
	Items  []storage.Vulnerability `json:"items"`
	Count  int                     `json:"count"`
	Limit  int                     `json:"limit"`
	Offset int                     `json:"offset"`
}

func (h *VulnerabilitiesHandler) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "offset", "server_id", "fixed") {
		return
	}
	severities, bad, ok := parseEnumParam(query["severity"], validListSeverities)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid severity: %q", bad))
		return
	}
	limit, ok := parseIntegerQuery(w, query.Get("limit"), "limit")
	if !ok {
		return
	}
	offset, ok := parseIntegerQuery(w, query.Get("offset"), "offset")
	if !ok {
		return
	}
	if offset < 0 {
		offset = 0
	}

	active := false
	fixed := &active
	switch value := strings.ToLower(strings.TrimSpace(query.Get("fixed"))); value {
	case "", "false", "active":
	case "true", "fixed":
		resolved := true
		fixed = &resolved
	case "all":
		fixed = nil
	default:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid fixed: %q", value))
		return
	}

	serverID, ok := normalizeUUIDSelector(query.Get("server_id"), true)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	q := storage.VulnerabilityQuery{
		OrgID:    orgScope(r),
		ServerID: serverID,
		Severity: severities,
		Fixed:    fixed,
		Limit:    limit,
		Offset:   offset,
	}
	items, err := callAPIDependency(func() ([]storage.Vulnerability, error) {
		return h.store.ListVulnerabilities(r.Context(), q)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListVulnerabilities)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampVulnerabilityLimit(limit)
	if err := storage.ValidateVulnerabilityList(items, effectiveLimit); err != nil {
		logAPIFailure(h.log, apiFailureListVulnerabilities)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = cloneVulnerabilityList(items)
	if items == nil {
		items = []storage.Vulnerability{}
	}
	response := vulnerabilityListResponse{Items: items, Count: len(items), Limit: effectiveLimit, Offset: offset}
	if err := writeBoundedVulnerabilityListJSON(w, response); err != nil {
		logAPIFailure(h.log, apiFailureListVulnerabilities)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneVulnerabilityList(items []storage.Vulnerability) []storage.Vulnerability {
	if items == nil {
		return nil
	}
	cloned := append([]storage.Vulnerability(nil), items...)
	for i := range cloned {
		if cloned[i].Detail == nil {
			continue
		}
		detail := make(map[string]any, len(cloned[i].Detail))
		for key, value := range cloned[i].Detail {
			switch typed := value.(type) {
			case []string:
				detail[key] = append([]string(nil), typed...)
			default:
				detail[key] = typed
			}
		}
		cloned[i].Detail = detail
	}
	return cloned
}

// vulnerabilityListJSONBuffer 在提交状态码前完成编码。4 MiB 动态输入即使全部按
// JSON 控制字符最坏六倍转义，连同 200 行固定结构仍被 32 MiB 信封覆盖。
type vulnerabilityListJSONBuffer struct {
	bytes.Buffer
}

func (b *vulnerabilityListJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxVulnerabilityListJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errVulnerabilityListResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeBoundedVulnerabilityListJSON(w http.ResponseWriter, response vulnerabilityListResponse) error {
	var body vulnerabilityListJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(response); err != nil {
		return errVulnerabilityListResponseTooLarge
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
	return nil
}

func parseIntegerQuery(w http.ResponseWriter, raw, name string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid %s: %q", name, raw))
		return 0, false
	}
	return value, true
}
