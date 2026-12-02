package api

// 租户增量检测规则 API。管理面只接受受限 event-v1 AND 条件；规则运行时只能新建或
// 抬升 finding，不提供放行、降级、覆盖内置规则或删除证据的动作。

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/rules"
	"github.com/sentineledr/center/internal/storage"
)

var securityRuleIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const (
	maxSecurityRuleBodyBytes = 16 << 10
	maxSecurityRuleJSONBytes = 16 << 20
)

var errSecurityRuleResponseTooLarge = errors.New("security rule response too large")

// SecurityRulesHandler 提供 viewer 可读、admin 可写的规则端点。
type SecurityRulesHandler struct {
	store storage.SecurityRuleStore
	log   *slog.Logger
}

func NewSecurityRulesHandler(store storage.SecurityRuleStore, log *slog.Logger) *SecurityRulesHandler {
	if log == nil {
		log = slog.Default()
	}
	return &SecurityRulesHandler{store: store, log: log}
}

func (h *SecurityRulesHandler) RegisterRead(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/rules", h.list)
}

func (h *SecurityRulesHandler) RegisterWrite(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/rules", h.create)
	mux.HandleFunc("PUT /api/v1/rules/{id}", h.update)
}

type securityRuleListResponse struct {
	Items  []rules.Rule `json:"items"`
	Count  int          `json:"count"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

type securityRuleConditionsBody struct {
	MinSourceScore     *int              `json:"min_source_score"`
	SourceSeverities   []string          `json:"source_severities,omitempty"`
	RequiredEntityKeys []string          `json:"required_entity_keys,omitempty"`
	DataEquals         map[string]string `json:"data_equals,omitempty"`
}

type securityRuleBody struct {
	Name       string                     `json:"name"`
	Category   string                     `json:"category"`
	Conditions securityRuleConditionsBody `json:"conditions"`
	Score      *int                       `json:"score"`
	Severity   string                     `json:"severity"`
	Enabled    *bool                      `json:"enabled"`
	Version    int                        `json:"version,omitempty"`
}

func (h *SecurityRulesHandler) list(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	if !requireSingletonQuery(w, values, "limit", "offset") {
		return
	}
	limit, ok := parseIntegerQuery(w, values.Get("limit"), "limit")
	if !ok {
		return
	}
	offset, ok := parseIntegerQuery(w, values.Get("offset"), "offset")
	if !ok {
		return
	}
	if offset < 0 {
		offset = 0
	}
	query := storage.SecurityRuleQuery{
		OrgID: orgScope(r), Limit: limit, Offset: offset,
	}
	items, err := callAPIDependency(func() ([]rules.Rule, error) {
		return h.store.ListSecurityRules(r.Context(), query)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListSecurityRules)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	effectiveLimit := storage.ClampSecurityRuleLimit(limit)
	if storage.ValidateSecurityRuleList(items, effectiveLimit) != nil {
		logAPIFailure(h.log, apiFailureListSecurityRules)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = storage.CloneSecurityRules(items)
	if items == nil {
		items = []rules.Rule{}
	}
	if !writeSecurityRuleJSON(w, http.StatusOK, securityRuleListResponse{
		Items: items, Count: len(items), Limit: effectiveLimit, Offset: offset,
	}) {
		logAPIFailure(h.log, apiFailureListSecurityRules)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *SecurityRulesHandler) create(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	body, ok := decodeSecurityRuleBody(w, r)
	if !ok {
		return
	}
	in, err := normalizeSecurityRuleBody(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := callAPIDependency(func() (rules.Rule, error) {
		return h.store.CreateSecurityRule(r.Context(), orgScope(r), securityRuleActor(r), in)
	})
	if err != nil {
		h.writeStoreError(w, apiFailureCreateSecurityRule, err)
		return
	}
	if storage.ValidateSecurityRule(created) != nil ||
		!writeSecurityRuleJSON(w, http.StatusCreated, cloneSecurityRule(created)) {
		logAPIFailure(h.log, apiFailureCreateSecurityRule)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *SecurityRulesHandler) update(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if !securityRuleIDPattern.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	body, ok := decodeSecurityRuleBody(w, r)
	if !ok {
		return
	}
	// security_rules.version 是 PostgreSQL INT（int4）。大于 MaxInt32 的 expected 不可能是真实
	// 版本，交给 Store 只会在 pgx 参数编码处失败而得 500；在 API 边界按客户端错误 400 拒绝且零
	// Store 调用（M4.506a / D-45）。
	if body.Version < 1 || body.Version > math.MaxInt32 {
		writeErr(w, http.StatusBadRequest, "version must be between 1 and 2147483647")
		return
	}
	in, err := normalizeSecurityRuleBody(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := callAPIDependency(func() (rules.Rule, error) {
		return h.store.UpdateSecurityRule(r.Context(), orgScope(r), securityRuleActor(r), id, body.Version, in)
	})
	if err != nil {
		h.writeStoreError(w, apiFailureUpdateSecurityRule, err)
		return
	}
	if storage.ValidateSecurityRule(updated) != nil ||
		!writeSecurityRuleJSON(w, http.StatusOK, cloneSecurityRule(updated)) {
		logAPIFailure(h.log, apiFailureUpdateSecurityRule)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func cloneSecurityRule(item rules.Rule) rules.Rule {
	return storage.CloneSecurityRules([]rules.Rule{item})[0]
}

type securityRuleJSONBuffer struct {
	bytes.Buffer
}

func (b *securityRuleJSONBuffer) Write(p []byte) (int, error) {
	remaining := maxSecurityRuleJSONBytes - b.Len()
	if remaining < 0 || len(p) > remaining {
		return 0, errSecurityRuleResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeSecurityRuleJSON(w http.ResponseWriter, status int, value any) bool {
	var body securityRuleJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}

func decodeSecurityRuleBody(w http.ResponseWriter, r *http.Request) (securityRuleBody, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecurityRuleBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return securityRuleBody{}, false
	}
	var body securityRuleBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return securityRuleBody{}, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return securityRuleBody{}, false
	}
	return body, true
}

func normalizeSecurityRuleBody(body securityRuleBody) (rules.Input, error) {
	if body.Conditions.MinSourceScore == nil {
		return rules.Input{}, errors.New("min_source_score is required")
	}
	if body.Score == nil {
		return rules.Input{}, errors.New("score is required")
	}
	if body.Enabled == nil {
		return rules.Input{}, errors.New("enabled is required")
	}
	return rules.NormalizeAndValidate(rules.Input{
		Name:     body.Name,
		Category: body.Category,
		Conditions: rules.Conditions{
			Schema:             rules.SchemaEventV1,
			MinSourceScore:     *body.Conditions.MinSourceScore,
			SourceSeverities:   body.Conditions.SourceSeverities,
			RequiredEntityKeys: body.Conditions.RequiredEntityKeys,
			DataEquals:         body.Conditions.DataEquals,
		},
		Score:    *body.Score,
		Severity: body.Severity,
		Enabled:  *body.Enabled,
	})
}

func (h *SecurityRulesHandler) writeStoreError(w http.ResponseWriter, category apiFailureCategory, err error) {
	switch {
	case isAPIError(err, storage.ErrSecurityRuleNameConflict):
		writeErr(w, http.StatusConflict, "a rule with this name already exists")
	case isAPIError(err, storage.ErrSecurityRuleVersionConflict):
		writeErr(w, http.StatusConflict, "rule was changed or no longer exists; reload and retry")
	case isAPIError(err, storage.ErrSecurityRuleEnabledCapacity):
		writeErr(w, http.StatusConflict, "enabled rule capacity reached")
	case isAPIError(err, storage.ErrSecurityRuleActorUnauthorized):
		writeErr(w, http.StatusUnauthorized, "unauthorized")
	default:
		logAPIFailure(h.log, category)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func securityRuleActor(r *http.Request) string {
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		return claims.UserID
	}
	return ""
}
