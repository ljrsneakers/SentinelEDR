package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/aiconfig"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxAISettingsBodyBytes       = 12 << 10
	maxAIConnectionTestBodyBytes = 1 << 10
)

type aiSettingsService interface {
	Settings(context.Context, string) (aiconfig.View, error)
	Update(context.Context, string, string, aiconfig.Update) (aiconfig.View, error)
	TestConnection(context.Context, string, int64) (aiconfig.ConnectionTestResult, error)
}

type AISettingsHandler struct {
	service             aiSettingsService
	log                 *slog.Logger
	connectionAdmission *aiConnectionAdmission
}

func NewAISettingsHandler(service aiSettingsService, log *slog.Logger) *AISettingsHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AISettingsHandler{service: service, log: log, connectionAdmission: processAIConnectionAdmission}
}

func (h *AISettingsHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings/ai", h.get)
	mux.HandleFunc("PUT /api/v1/settings/ai", h.update)
	mux.HandleFunc("POST /api/v1/settings/ai/test", h.testConnection)
}

func (h *AISettingsHandler) testConnection(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	expectedVersion, ok := decodeAIConnectionTest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid AI connection test")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	release, admitted := h.connectionAdmission.tryAcquire(claims.OrgID)
	if !admitted {
		w.Header().Set("Retry-After", aiConnectionTestRetryAfter)
		writeErr(w, http.StatusTooManyRequests, "AI connection test temporarily unavailable")
		return
	}
	defer release()

	result, err := callAPIDependency(func() (aiconfig.ConnectionTestResult, error) {
		return h.service.TestConnection(r.Context(), claims.OrgID, expectedVersion)
	})
	if err != nil {
		switch {
		case safeErrorsIs(err, aiconfig.ErrVersionConflict):
			writeErr(w, http.StatusConflict, "AI settings were changed; reload and retry")
		case safeErrorsIs(err, aiconfig.ErrConnectionNotTestable):
			writeErr(w, http.StatusConflict, "saved AI settings are not testable")
		case safeErrorsIs(err, aiconfig.ErrInvalid):
			writeErr(w, http.StatusBadRequest, "invalid AI connection test")
		default:
			logAPIFailure(h.log, apiFailureTestAIConnection)
			writeErr(w, http.StatusServiceUnavailable, "AI connection test failed")
		}
		return
	}
	if result.Status != "ok" || result.TestedVersion != expectedVersion ||
		result.TestedVersion <= 0 || result.TestedVersion > storage.MaxAISettingsVersion {
		logAPIFailure(h.log, apiFailureTestAIConnection)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !writeBoundedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureTestAIConnection)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AISettingsHandler) get(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	view, err := callAPIDependency(func() (aiconfig.View, error) {
		return h.service.Settings(r.Context(), claims.OrgID)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureGetAISettings)
		writeErr(w, http.StatusServiceUnavailable, "AI settings unavailable")
		return
	}
	if !writeBoundedAccountJSON(w, http.StatusOK, view) {
		logAPIFailure(h.log, apiFailureGetAISettings)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AISettingsHandler) update(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	update, ok := decodeAISettingsUpdate(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid AI settings")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	view, err := callAPIDependency(func() (aiconfig.View, error) {
		return h.service.Update(r.Context(), claims.OrgID, claims.UserID, update)
	})
	if err != nil {
		if safeErrorsIs(err, aiconfig.ErrVersionConflict) {
			writeErr(w, http.StatusConflict, "AI settings were changed; reload and retry")
			return
		}
		if safeErrorsIs(err, aiconfig.ErrActorUnauthorized) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if safeErrorsIs(err, aiconfig.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, "invalid AI settings")
			return
		}
		logAPIFailure(h.log, apiFailureUpdateAISettings)
		writeErr(w, http.StatusServiceUnavailable, "AI settings unavailable")
		return
	}
	if !writeBoundedAccountJSON(w, http.StatusOK, view) {
		logAPIFailure(h.log, apiFailureUpdateAISettings)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeAISettingsUpdate(w http.ResponseWriter, r *http.Request) (aiconfig.Update, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAISettingsBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return aiconfig.Update{}, false
	}
	var wire struct {
		Enabled         *bool   `json:"enabled"`
		Provider        *string `json:"provider"`
		Model           *string `json:"model"`
		Endpoint        *string `json:"endpoint"`
		APIKey          *string `json:"api_key"`
		ClearAPIKey     bool    `json:"clear_api_key"`
		ExpectedVersion *int64  `json:"expected_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.Enabled == nil || wire.Provider == nil ||
		wire.Model == nil || wire.Endpoint == nil || wire.ExpectedVersion == nil ||
		*wire.ExpectedVersion < 0 || *wire.ExpectedVersion >= storage.MaxAISettingsVersion ||
		wire.ClearAPIKey && wire.APIKey != nil {
		return aiconfig.Update{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return aiconfig.Update{}, false
	}
	key := wire.APIKey
	if wire.ClearAPIKey {
		empty := ""
		key = &empty
	}
	return aiconfig.Update{Enabled: *wire.Enabled, Provider: *wire.Provider,
		Model: *wire.Model, Endpoint: *wire.Endpoint, APIKey: key,
		ExpectedVersion: *wire.ExpectedVersion}, true
}

func decodeAIConnectionTest(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAIConnectionTestBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return 0, false
	}
	var wire struct {
		ExpectedVersion *int64 `json:"expected_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.ExpectedVersion == nil ||
		*wire.ExpectedVersion <= 0 || *wire.ExpectedVersion > storage.MaxAISettingsVersion {
		return 0, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return 0, false
	}
	return *wire.ExpectedVersion, true
}

func safeErrorsIs(err, target error) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	return errors.Is(err, target)
}
