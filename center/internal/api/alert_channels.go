package api

// 告警路由策略与凭据状态 API。凭据写入后只进入加密服务，响应永不包含原文或密文。

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxAlertPolicyBodyBytes     = 4 << 10
	maxAlertCredentialBodyBytes = 16 << 10
	maxAlertPolicyJSONBytes     = 64 << 10
)

var (
	errInvalidAlertPolicyRequest   = errors.New("invalid alert policy request")
	errAlertPolicyResponseTooLarge = errors.New("alert policy response too large")
)

// AlertChannelsHandler 服务控制台告警路由策略。读写共用窄存储接口，但注册函数拆开，
// 便于装配层分别施加 viewer 与 admin 门禁。
type AlertChannelsHandler struct {
	store       storage.AlertChannelPolicyStore
	tests       storage.AlertChannelTestAPIStore
	history     storage.AlertDeliveryHistoryReader
	retries     storage.AlertDeliveryRetryAPIStore
	credentials *alertconfig.Service
	log         *slog.Logger
}

func (h *AlertChannelsHandler) WithCredentials(service *alertconfig.Service) *AlertChannelsHandler {
	h.credentials = service
	return h
}

// NewAlertChannelsHandler 装配处理器。nil logger 回落到 slog.Default()。
func NewAlertChannelsHandler(store storage.AlertChannelPolicyStore, log *slog.Logger) *AlertChannelsHandler {
	if log == nil {
		log = slog.Default()
	}
	tests, _ := store.(storage.AlertChannelTestAPIStore)
	history, _ := store.(storage.AlertDeliveryHistoryReader)
	retries, _ := store.(storage.AlertDeliveryRetryAPIStore)
	return &AlertChannelsHandler{store: store, tests: tests, history: history, retries: retries, log: log}
}

// RegisterRead 挂载 viewer 可读的策略列表。
func (h *AlertChannelsHandler) RegisterRead(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/alert-channels", h.list)
	if h.history != nil {
		mux.HandleFunc("GET /api/v1/alert-deliveries", h.listDeliveryHistory)
	}
}

// RegisterWrite 挂载 admin 可写的按通道 upsert 端点。
func (h *AlertChannelsHandler) RegisterWrite(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/v1/alert-channels/{kind}", h.upsert)
}

// RegisterTest 挂载 admin/owner 的异步连接测试创建与精确状态查询。注册层必须把
// 这两个端点放在 admin 守卫后；无 JWT 的开发直通模式不得挂载。
func (h *AlertChannelsHandler) RegisterTest(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/alert-channels/{kind}/test", h.createTest)
	mux.HandleFunc("GET /api/v1/alert-channels/{kind}/test/{request_id}", h.getTest)
}

// RegisterCredentials 只能挂在 full-session admin/owner 守卫后；开发直通模式不得挂载。
func (h *AlertChannelsHandler) RegisterCredentials(mux *http.ServeMux) {
	if h.credentials == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/alert-channels/{kind}/credentials", h.getCredentials)
	mux.HandleFunc("PUT /api/v1/alert-channels/{kind}/credentials", h.updateCredentials)
}

// RegisterRetry 只能挂在full-session admin/owner守卫后。API仅写入无正文请求；
// 密文解密、通道凭据和真正sender调用全部留在Worker。
func (h *AlertChannelsHandler) RegisterRetry(mux *http.ServeMux) {
	if h.retries == nil {
		return
	}
	mux.HandleFunc("POST /api/v1/alert-deliveries/{id}/retry", h.createDeliveryRetry)
	mux.HandleFunc("GET /api/v1/alert-delivery-retries/{request_id}", h.getDeliveryRetry)
}

type alertCredentialBody struct {
	ExpectedVersion *int64  `json:"expected_version"`
	Clear           *bool   `json:"clear"`
	BotToken        *string `json:"bot_token"`
	ChatID          *string `json:"chat_id"`
	URL             *string `json:"url"`
	HMACSecret      *string `json:"hmac_secret"`
	SMTPServer      *string `json:"smtp_server"`
	SMTPUsername    *string `json:"smtp_username"`
	SMTPPassword    *string `json:"smtp_password"`
	FromAddress     *string `json:"from_address"`
	Recipients      *string `json:"recipients"`
}

func (h *AlertChannelsHandler) getCredentials(w http.ResponseWriter, r *http.Request) {
	kind, ok := alertCredentialKind(r.PathValue("kind"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "unsupported alert channel kind")
		return
	}
	view, err := callAPIDependency(func() (alertconfig.View, error) {
		return h.credentials.Settings(r.Context(), orgScope(r), kind)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureGetAlertCredentials)
		writeErr(w, http.StatusServiceUnavailable, "alert credentials unavailable")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, view); err != nil {
		logAPIFailure(h.log, apiFailureGetAlertCredentials)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) updateCredentials(w http.ResponseWriter, r *http.Request) {
	kind, ok := alertCredentialKind(r.PathValue("kind"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "unsupported alert channel kind")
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
	update, ok := decodeAlertCredentialUpdate(w, r, kind)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid alert credentials")
		return
	}
	view, err := callAPIDependency(func() (alertconfig.View, error) {
		return h.credentials.Update(r.Context(), orgScope(r), alertPolicyActor(r), kind, update)
	})
	if err != nil {
		switch {
		case safeErrorsIs(err, alertconfig.ErrVersionConflict):
			writeErr(w, http.StatusConflict, "alert channel was changed; reload and retry")
		case safeErrorsIs(err, alertconfig.ErrActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case safeErrorsIs(err, alertconfig.ErrInvalid):
			writeErr(w, http.StatusBadRequest, "invalid alert credentials")
		default:
			logAPIFailure(h.log, apiFailureUpdateAlertCredentials)
			writeErr(w, http.StatusServiceUnavailable, "alert credentials unavailable")
		}
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, view); err != nil {
		logAPIFailure(h.log, apiFailureUpdateAlertCredentials)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeAlertCredentialUpdate(w http.ResponseWriter, r *http.Request, kind string) (alertconfig.Update, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAlertCredentialBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return alertconfig.Update{}, false
	}
	var body alertCredentialBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		body.ExpectedVersion == nil || body.Clear == nil || *body.ExpectedVersion < 1 ||
		*body.ExpectedVersion >= storage.MaxAlertPolicyVersion {
		return alertconfig.Update{}, false
	}
	update := alertconfig.Update{ExpectedVersion: *body.ExpectedVersion, Clear: *body.Clear}
	if update.Clear {
		if body.BotToken != nil || body.ChatID != nil || body.URL != nil || body.HMACSecret != nil ||
			body.SMTPServer != nil || body.SMTPUsername != nil || body.SMTPPassword != nil ||
			body.FromAddress != nil || body.Recipients != nil {
			return alertconfig.Update{}, false
		}
		return update, true
	}
	switch kind {
	case storage.AlertChannelTelegram:
		if body.BotToken == nil || body.ChatID == nil || body.URL != nil || body.HMACSecret != nil ||
			hasEmailCredentialFields(body) {
			return alertconfig.Update{}, false
		}
		update.TelegramToken, update.TelegramChatID = *body.BotToken, *body.ChatID
	case storage.AlertChannelWebhook:
		if body.URL == nil || body.HMACSecret == nil || body.BotToken != nil || body.ChatID != nil ||
			hasEmailCredentialFields(body) {
			return alertconfig.Update{}, false
		}
		update.WebhookURL, update.WebhookSecret = *body.URL, *body.HMACSecret
	case storage.AlertChannelEmail:
		if body.SMTPServer == nil || body.SMTPUsername == nil || body.SMTPPassword == nil ||
			body.FromAddress == nil || body.Recipients == nil || body.BotToken != nil ||
			body.ChatID != nil || body.URL != nil || body.HMACSecret != nil {
			return alertconfig.Update{}, false
		}
		update.SMTPServer, update.SMTPUsername, update.SMTPPassword =
			*body.SMTPServer, *body.SMTPUsername, *body.SMTPPassword
		update.FromAddress, update.Recipients = *body.FromAddress, *body.Recipients
	default:
		return alertconfig.Update{}, false
	}
	return update, true
}

func alertCredentialKind(raw string) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(raw))
	return kind, kind == storage.AlertChannelTelegram || kind == storage.AlertChannelWebhook ||
		kind == storage.AlertChannelEmail
}

func hasEmailCredentialFields(body alertCredentialBody) bool {
	return body.SMTPServer != nil || body.SMTPUsername != nil || body.SMTPPassword != nil ||
		body.FromAddress != nil || body.Recipients != nil
}

type alertPolicyListResponse struct {
	Items []storage.AlertChannelPolicy `json:"items"`
	Count int                          `json:"count"`
}

type alertDeliveryHistoryResponse struct {
	Items        []storage.AlertDeliveryHistoryItem `json:"items"`
	Count        int                                `json:"count"`
	Limit        int                                `json:"limit"`
	Contract     alertDeliveryHistoryContract       `json:"contract"`
	NextBefore   string                             `json:"next_before,omitempty"`
	NextBeforeID string                             `json:"next_before_id,omitempty"`
}

// alertDeliveryHistoryContract makes the negative guarantees machine-readable:
// upstream acceptance is not a delivery/read receipt, and unknown is never an
// automatic retry trigger. Only a full-session admin/owner can explicitly queue
// one body-free new attempt after confirming duplicate-delivery risk.
type alertDeliveryHistoryContract struct {
	AcceptedEvidence string `json:"accepted_evidence"`
	DeliveryReceipt  string `json:"delivery_receipt"`
	UnknownRetry     string `json:"unknown_retry"`
}

var fixedAlertDeliveryHistoryContract = alertDeliveryHistoryContract{
	AcceptedEvidence: "upstream_acceptance",
	DeliveryReceipt:  "unsupported",
	UnknownRetry:     "manual_confirmation_only",
}

type alertDeliveryRetryBody struct {
	RequestID            string `json:"request_id"`
	ConfirmDuplicateRisk *bool  `json:"confirm_duplicate_risk"`
}

func (h *AlertChannelsHandler) createDeliveryRetry(w http.ResponseWriter, r *http.Request) {
	sourceAttemptID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid alert delivery attempt")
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
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid retry request")
		return
	}
	var body alertDeliveryRetryBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		body.ConfirmDuplicateRisk == nil || !*body.ConfirmDuplicateRisk {
		writeErr(w, http.StatusBadRequest, "duplicate risk confirmation is required")
		return
	}
	body.RequestID = strings.ToLower(strings.TrimSpace(body.RequestID))
	in := storage.AlertDeliveryRetryInput{RequestID: body.RequestID, OrgID: orgScope(r),
		ActorUserID: alertPolicyActor(r), SourceAttemptID: sourceAttemptID}
	if storage.ValidateAlertDeliveryRetryInput(in) != nil {
		writeErr(w, http.StatusBadRequest, "invalid retry request")
		return
	}
	retry, err := callAPIDependency(func() (storage.AlertDeliveryRetry, error) {
		return h.retries.CreateAlertDeliveryRetry(r.Context(), in)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAlertDeliveryRetryNotFound):
			writeErr(w, http.StatusNotFound, "alert delivery attempt not found")
		case isAPIError(err, storage.ErrAlertDeliveryRetryExpired):
			writeErr(w, http.StatusGone, "retry payload expired")
		case isAPIError(err, storage.ErrAlertDeliveryRetryConflict):
			writeErr(w, http.StatusConflict, "alert delivery is not eligible for retry")
		case isAPIError(err, storage.ErrAlertDeliveryRetryActor):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureCreateAlertDeliveryRetry)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateAlertDeliveryRetry(retry) != nil || retry.RequestID != body.RequestID ||
		retry.SourceAttemptID != sourceAttemptID {
		logAPIFailure(h.log, apiFailureCreateAlertDeliveryRetry)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusAccepted, retry); err != nil {
		logAPIFailure(h.log, apiFailureCreateAlertDeliveryRetry)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) getDeliveryRetry(w http.ResponseWriter, r *http.Request) {
	requestID, ok := normalizeUUIDSelector(r.PathValue("request_id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid alert delivery retry")
		return
	}
	retry, err := callAPIDependency(func() (storage.AlertDeliveryRetry, error) {
		return h.retries.GetAlertDeliveryRetry(r.Context(), orgScope(r), requestID)
	})
	if err != nil {
		if isAPIError(err, storage.ErrAlertDeliveryRetryNotFound) {
			writeErr(w, http.StatusNotFound, "alert delivery retry not found")
			return
		}
		logAPIFailure(h.log, apiFailureGetAlertDeliveryRetry)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateAlertDeliveryRetry(retry) != nil || retry.RequestID != requestID {
		logAPIFailure(h.log, apiFailureGetAlertDeliveryRetry)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, retry); err != nil {
		logAPIFailure(h.log, apiFailureGetAlertDeliveryRetry)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) listDeliveryHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "kind", "status", "limit", "before", "before_id") {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(query.Get("kind")))
	if kind != "" && kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
		kind != storage.AlertChannelEmail {
		writeErr(w, http.StatusBadRequest, "invalid alert delivery kind")
		return
	}
	status := strings.ToLower(strings.TrimSpace(query.Get("status")))
	if status != "" && status != storage.AlertDeliveryRunning &&
		status != storage.AlertDeliveryAccepted && status != storage.AlertDeliveryUnknown {
		writeErr(w, http.StatusBadRequest, "invalid alert delivery status")
		return
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = value
	}
	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeID, ok := normalizeUUIDSelector(query.Get("before_id"), true)
	if !ok || (beforeRaw == "") != (beforeID == "") {
		writeErr(w, http.StatusBadRequest, "invalid alert delivery pagination")
		return
	}
	var before time.Time
	if beforeRaw != "" {
		parsed, err := time.Parse(time.RFC3339, beforeRaw)
		if err != nil || parsed.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid alert delivery pagination")
			return
		}
		before = parsed
	}
	listQuery := storage.AlertDeliveryHistoryQuery{
		OrgID: orgScope(r), Kind: kind, Status: status, Limit: limit,
		Before: before, BeforeID: beforeID,
	}
	items, err := callAPIDependency(func() ([]storage.AlertDeliveryHistoryItem, error) {
		return h.history.ListAlertDeliveryHistory(r.Context(), listQuery)
	})
	if err != nil || storage.ValidateAlertDeliveryHistory(items, listQuery.Limit) != nil {
		logAPIFailure(h.log, apiFailureListAlertDeliveryHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.AlertDeliveryHistoryItem{}
	}
	effectiveLimit := storage.ClampAlertDeliveryHistoryLimit(limit)
	response := alertDeliveryHistoryResponse{
		Items: items, Count: len(items), Limit: effectiveLimit,
		Contract: fixedAlertDeliveryHistoryContract,
	}
	if len(items) == effectiveLimit {
		last := items[len(items)-1]
		response.NextBefore = last.AttemptedAt.UTC().Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, response); err != nil {
		logAPIFailure(h.log, apiFailureListAlertDeliveryHistory)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

type alertPolicyUpsertBody struct {
	Name            string `json:"name"`
	MinSeverity     string `json:"min_severity"`
	Enabled         *bool  `json:"enabled"`
	ExpectedVersion *int64 `json:"expected_version"`
}

type alertChannelTestBody struct {
	RequestID       string `json:"request_id"`
	ExpectedVersion *int64 `json:"expected_version"`
}

func (h *AlertChannelsHandler) createTest(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	if kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
		kind != storage.AlertChannelEmail {
		writeErr(w, http.StatusBadRequest, "unsupported alert channel kind")
		return
	}
	if h.tests == nil {
		logAPIFailure(h.log, apiFailureCreateAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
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
	var body alertChannelTestBody
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAlertPolicyBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || body.ExpectedVersion == nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	body.RequestID = strings.ToLower(strings.TrimSpace(body.RequestID))
	in := storage.AlertChannelTestInput{
		RequestID: body.RequestID, Kind: kind, ExpectedVersion: *body.ExpectedVersion,
	}
	if storage.ValidateAlertChannelTestInput(in) != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	test, err := callAPIDependency(func() (storage.AlertChannelTest, error) {
		return h.tests.CreateAlertChannelTest(r.Context(), orgScope(r), alertPolicyActor(r), in)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAlertChannelTestConflict):
			writeErr(w, http.StatusConflict, "test request conflicts with current policy or an active test")
		case isAPIError(err, storage.ErrAlertChannelTestActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureCreateAlertChannelTest)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateAlertChannelTestForInput(test, in) != nil {
		logAPIFailure(h.log, apiFailureCreateAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusAccepted, test); err != nil {
		logAPIFailure(h.log, apiFailureCreateAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) getTest(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	requestID := strings.ToLower(strings.TrimSpace(r.PathValue("request_id")))
	if (kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
		kind != storage.AlertChannelEmail) ||
		!storage.ValidLoginUUID(requestID) {
		writeErr(w, http.StatusBadRequest, "invalid alert channel test")
		return
	}
	if h.tests == nil {
		logAPIFailure(h.log, apiFailureGetAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// 路径通道进入 Store 谓词（M4.507a/M4.506a）：未知、他组织与同组织其它通道的 request_id
	// 统一 404，不再因成功值 kind 复检失败而 500；下方 kind 复检保留为替代 Store 的纵深防御。
	test, err := callAPIDependency(func() (storage.AlertChannelTest, error) {
		return h.tests.GetAlertChannelTestForKind(r.Context(), orgScope(r), alertPolicyActor(r), kind, requestID)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAlertChannelTestNotFound):
			writeErr(w, http.StatusNotFound, "alert channel test not found")
		case isAPIError(err, storage.ErrAlertChannelTestActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureGetAlertChannelTest)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateAlertChannelTest(test) != nil || test.RequestID != requestID || test.Kind != kind {
		logAPIFailure(h.log, apiFailureGetAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, test); err != nil {
		logAPIFailure(h.log, apiFailureGetAlertChannelTest)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) list(w http.ResponseWriter, r *http.Request) {
	items, err := callAPIDependency(func() ([]storage.AlertChannelPolicy, error) {
		return h.store.ListAlertChannelPolicies(r.Context(), orgScope(r))
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureListAlertPolicies)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := storage.ValidateAlertChannelPolicyList(items); err != nil {
		logAPIFailure(h.log, apiFailureListAlertPolicies)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	items = storage.CloneAlertChannelPolicies(items)
	if items == nil {
		items = []storage.AlertChannelPolicy{}
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, alertPolicyListResponse{Items: items, Count: len(items)}); err != nil {
		logAPIFailure(h.log, apiFailureListAlertPolicies)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AlertChannelsHandler) upsert(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	if kind != storage.AlertChannelTelegram && kind != storage.AlertChannelWebhook &&
		kind != storage.AlertChannelEmail {
		writeErr(w, http.StatusBadRequest, "unsupported alert channel kind")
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

	body, err := decodeAlertPolicyUpsertBody(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	body.Name = strings.TrimSpace(body.Name)
	body.MinSeverity = strings.ToLower(strings.TrimSpace(body.MinSeverity))
	if body.Name == "" {
		writeErr(w, http.StatusBadRequest, "name must be 1-80 characters")
		return
	}
	if _, ok := validListSeverities[body.MinSeverity]; !ok {
		writeErr(w, http.StatusBadRequest, "invalid min_severity")
		return
	}
	input := storage.AlertChannelPolicyInput{
		Name:            body.Name,
		Kind:            kind,
		MinSeverity:     body.MinSeverity,
		Enabled:         *body.Enabled,
		ExpectedVersion: *body.ExpectedVersion,
	}
	if err := storage.ValidateAlertChannelPolicyInput(input); err != nil {
		writeErr(w, http.StatusBadRequest, "name must be 1-80 characters")
		return
	}

	policy, err := callAPIDependency(func() (storage.AlertChannelPolicy, error) {
		return h.store.UpsertAlertChannelPolicy(r.Context(), orgScope(r), alertPolicyActor(r), input)
	})
	if err != nil {
		if isAPIError(err, storage.ErrAlertChannelPolicyVersionConflict) {
			writeErr(w, http.StatusConflict, "alert policy was changed or no longer exists; reload and retry")
			return
		}
		if isAPIError(err, storage.ErrAlertChannelPolicyActorUnauthorized) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		logAPIFailure(h.log, apiFailureUpsertAlertPolicy)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := storage.ValidateAlertChannelPolicyForInput(policy, input); err != nil {
		logAPIFailure(h.log, apiFailureUpsertAlertPolicy)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := writeBoundedAlertPolicyJSON(w, http.StatusOK, policy); err != nil {
		logAPIFailure(h.log, apiFailureUpsertAlertPolicy)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

// decodeAlertPolicyUpsertBody 在强类型解码前冻结原始信封。标准库会替换非法
// UTF-8，并对重复键采用 last-key-wins；两者都不能决定告警通道的启停状态。
func decodeAlertPolicyUpsertBody(w http.ResponseWriter, r *http.Request) (alertPolicyUpsertBody, error) {
	var body alertPolicyUpsertBody
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAlertPolicyBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return body, errInvalidAlertPolicyRequest
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return body, errInvalidAlertPolicyRequest
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || body.Enabled == nil || body.ExpectedVersion == nil ||
		*body.ExpectedVersion < 0 || *body.ExpectedVersion >= storage.MaxAlertPolicyVersion {
		return alertPolicyUpsertBody{}, errInvalidAlertPolicyRequest
	}
	return body, nil
}

func alertPolicyActor(r *http.Request) string {
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		return claims.UserID
	}
	return ""
}

type alertPolicyJSONBuffer struct {
	bytes.Buffer
}

func (b *alertPolicyJSONBuffer) Write(p []byte) (int, error) {
	if len(p) > maxAlertPolicyJSONBytes-b.Len() {
		return 0, errAlertPolicyResponseTooLarge
	}
	return b.Buffer.Write(p)
}

func writeBoundedAlertPolicyJSON(w http.ResponseWriter, status int, value any) error {
	var body alertPolicyJSONBuffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil {
		return errAlertPolicyResponseTooLarge
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return nil
}
