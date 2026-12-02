package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	maxManagedAccountBodyBytes = 9 << 10
	maxManagedAccountJSONBytes = 8 << 20
)

type AccountManagementHandler struct {
	store     storage.AccountManagementStore
	log       *slog.Logger
	admission *loginAdmission
	passwords loginPasswordWork
}

type managedAccountListResponse struct {
	Items        []storage.ManagedAccount `json:"items"`
	Count        int                      `json:"count"`
	Limit        int                      `json:"limit"`
	NextBefore   string                   `json:"next_before,omitempty"`
	NextBeforeID string                   `json:"next_before_id,omitempty"`
}

type managedDeletedAccountListResponse struct {
	Items        []storage.ManagedDeletedAccount `json:"items"`
	Count        int                             `json:"count"`
	Limit        int                             `json:"limit"`
	NextBefore   string                          `json:"next_before,omitempty"`
	NextBeforeID string                          `json:"next_before_id,omitempty"`
}

type managedAccountCreateRequest struct {
	Username string
	Password string
	Role     string
}

type managedAccountUpdateRequest struct {
	ExpectedAuthVersion int64
	Role                *string
	IsActive            *bool
}

type managedAccountPasswordResetRequest struct {
	ExpectedAuthVersion int64
	TemporaryPassword   string
}

type managedAccountDeleteRequest struct {
	ExpectedAuthVersion int64
}

func NewAccountManagementHandler(store storage.AccountManagementStore, log *slog.Logger) *AccountManagementHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AccountManagementHandler{
		store: store, log: log, admission: processAccountPasswordAdmission,
		passwords: loginPasswordWork{hash: auth.HashPassword, verify: auth.VerifyPassword},
	}
}

func (h *AccountManagementHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/accounts", h.list)
	mux.HandleFunc("GET /api/v1/accounts/deleted", h.listDeleted)
	mux.HandleFunc("POST /api/v1/accounts", h.create)
	mux.HandleFunc("PATCH /api/v1/accounts/{id}", h.update)
	mux.HandleFunc("PUT /api/v1/accounts/{id}/password", h.resetPassword)
	mux.HandleFunc("PUT /api/v1/accounts/{id}/mfa/reset", h.resetMFA)
	mux.HandleFunc("PUT /api/v1/accounts/{id}/restore", h.restore)
	mux.HandleFunc("POST /api/v1/accounts/{id}/sessions/revoke", h.revokeSessions)
	mux.HandleFunc("DELETE /api/v1/accounts/{id}", h.delete)
}

func (h *AccountManagementHandler) resetMFA(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountDeleteRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if targetID == claims.UserID {
		writeErr(w, http.StatusBadRequest, "use the current-account MFA flow")
		return
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.ResetManagedAccountMFA(r.Context(), storage.ResetManagedAccountMFAInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
			ExpectedAuthVersion: request.ExpectedAuthVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "account not found")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrAccountMFAConflict):
			writeErr(w, http.StatusConflict, "multi-factor authentication is not enabled")
		case isAPIError(err, storage.ErrInvalidManagedAccounts):
			writeErr(w, http.StatusBadRequest, "invalid MFA reset")
		default:
			logAPIFailure(h.log, apiFailureResetManagedAccountMFA)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateManagedAccount(result) != nil || result.ID != targetID || result.MFAEnabled ||
		result.AuthVersion != request.ExpectedAuthVersion+1 || !writeManagedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureResetManagedAccountMFA)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) revokeSessions(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountDeleteRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if targetID == claims.UserID {
		writeErr(w, http.StatusBadRequest, "use the current-account session revocation flow")
		return
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.RevokeManagedAccountSessions(r.Context(), storage.RevokeManagedAccountSessionsInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
			ExpectedAuthVersion: request.ExpectedAuthVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "account not found")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrInvalidManagedAccounts):
			writeErr(w, http.StatusBadRequest, "invalid session revocation")
		default:
			logAPIFailure(h.log, apiFailureRevokeManagedAccountSessions)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateManagedAccount(result) != nil || result.ID != targetID ||
		result.AuthVersion != request.ExpectedAuthVersion+1 || !writeManagedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureRevokeManagedAccountSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) restore(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountPasswordResetRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if targetID == claims.UserID {
		writeErr(w, http.StatusBadRequest, "current account cannot be restored")
		return
	}
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", loginRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account restore temporarily unavailable")
		return
	}
	defer release()
	hash, err := callLoginHash(h.passwords, request.TemporaryPassword)
	if err != nil || !auth.ValidPasswordHash(hash) {
		logAPIFailure(h.log, apiFailureRestoreManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.RestoreManagedAccount(r.Context(), storage.RestoreManagedAccountInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
			ExpectedAuthVersion: request.ExpectedAuthVersion, PasswordHash: hash,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "deleted account not found")
		case isAPIError(err, storage.ErrAccountUsernameConflict):
			writeErr(w, http.StatusConflict, "username is already used by another account")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrInvalidManagedAccounts):
			writeErr(w, http.StatusBadRequest, "invalid account restore")
		default:
			logAPIFailure(h.log, apiFailureRestoreManagedAccount)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateManagedAccount(result) != nil || result.ID != targetID || result.IsActive ||
		!result.MustChangePassword || result.AuthVersion != request.ExpectedAuthVersion+1 ||
		!writeManagedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureRestoreManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) delete(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountDeleteRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if targetID == claims.UserID {
		writeErr(w, http.StatusBadRequest, "current account cannot be deleted")
		return
	}
	result, err := callAPIDependency(func() (storage.DeletedManagedAccount, error) {
		return h.store.DeleteManagedAccount(r.Context(), storage.DeleteManagedAccountInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
			ExpectedAuthVersion: request.ExpectedAuthVersion,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "account not found")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrLastActiveOwner):
			writeErr(w, http.StatusConflict, "organization must retain an active owner")
		case isAPIError(err, storage.ErrInvalidManagedAccounts):
			writeErr(w, http.StatusBadRequest, "invalid account deletion")
		default:
			logAPIFailure(h.log, apiFailureDeleteManagedAccount)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateDeletedManagedAccount(result) != nil || result.ID != targetID ||
		result.AuthVersion != request.ExpectedAuthVersion+1 {
		logAPIFailure(h.log, apiFailureDeleteManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccountManagementHandler) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountPasswordResetRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if targetID == claims.UserID {
		writeErr(w, http.StatusBadRequest, "use the current-account password change flow")
		return
	}
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", loginRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "password reset temporarily unavailable")
		return
	}
	defer release()
	hash, err := callLoginHash(h.passwords, request.TemporaryPassword)
	if err != nil || !auth.ValidPasswordHash(hash) {
		logAPIFailure(h.log, apiFailureResetManagedAccountPassword)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.ResetManagedAccountPassword(r.Context(), storage.ResetManagedAccountPasswordInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
			ExpectedAuthVersion: request.ExpectedAuthVersion, PasswordHash: hash,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "account not found")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrInvalidManagedAccounts):
			writeErr(w, http.StatusBadRequest, "invalid password reset")
		default:
			logAPIFailure(h.log, apiFailureResetManagedAccountPassword)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateManagedAccount(result) != nil || result.ID != targetID ||
		result.AuthVersion != request.ExpectedAuthVersion+1 || !result.MustChangePassword ||
		!writeManagedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureResetManagedAccountPassword)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) update(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	targetID, ok := normalizeUUIDSelector(r.PathValue("id"), false)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid account id")
		return
	}
	request, ok := decodeManagedAccountUpdateRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	input := storage.UpdateManagedAccountInput{
		OrgID: claims.OrgID, ActorUserID: claims.UserID, TargetUserID: targetID,
		ExpectedAuthVersion: request.ExpectedAuthVersion,
	}
	if request.Role != nil {
		input.ChangeRole, input.Role = true, *request.Role
	}
	if request.IsActive != nil {
		input.ChangeActive, input.IsActive = true, *request.IsActive
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.UpdateManagedAccount(r.Context(), input)
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		case isAPIError(err, storage.ErrNotFound):
			writeErr(w, http.StatusNotFound, "account not found")
		case isAPIError(err, storage.ErrAccountVersionConflict):
			writeErr(w, http.StatusConflict, "account changed; refresh and retry")
		case isAPIError(err, storage.ErrLastActiveOwner):
			writeErr(w, http.StatusConflict, "organization must retain an active owner")
		default:
			logAPIFailure(h.log, apiFailureUpdateManagedAccount)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	versionOK := result.AuthVersion == request.ExpectedAuthVersion ||
		result.AuthVersion == request.ExpectedAuthVersion+1
	requestedValuesOK := (request.Role == nil || result.Role == *request.Role) &&
		(request.IsActive == nil || result.IsActive == *request.IsActive)
	if storage.ValidateManagedAccount(result) != nil || result.ID != targetID || !versionOK ||
		!requestedValuesOK || !writeManagedAccountJSON(w, http.StatusOK, result) {
		logAPIFailure(h.log, apiFailureUpdateManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) list(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before", "before_id") {
		return
	}
	limit := storage.DefaultManagedAccountLimit
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > storage.MaxManagedAccountLimit {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = value
	}
	var before time.Time
	beforeID := ""
	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeIDRaw := strings.TrimSpace(query.Get("before_id"))
	if (beforeRaw == "") != (beforeIDRaw == "") {
		writeErr(w, http.StatusBadRequest, "before and before_id must be used together")
		return
	}
	if beforeRaw != "" {
		var err error
		before, err = time.Parse(time.RFC3339Nano, beforeRaw)
		if err != nil || before.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before")
			return
		}
		beforeID, ok = normalizeUUIDSelector(beforeIDRaw, false)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
	}
	items, err := callAPIDependency(func() ([]storage.ManagedAccount, error) {
		return h.store.ListManagedAccounts(r.Context(), storage.ManagedAccountQuery{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, Limit: limit, Before: before, BeforeID: beforeID,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrAccountActorUnauthorized) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		logAPIFailure(h.log, apiFailureListManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateManagedAccounts(items, limit) != nil {
		logAPIFailure(h.log, apiFailureListManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.ManagedAccount{}
	}
	response := managedAccountListResponse{Items: items, Count: len(items), Limit: limit}
	if len(items) == limit {
		last := items[len(items)-1]
		response.NextBefore = last.CreatedAt.Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if !writeManagedAccountJSON(w, http.StatusOK, response) {
		logAPIFailure(h.log, apiFailureListManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) listDeleted(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	query := r.URL.Query()
	if !requireSingletonQuery(w, query, "limit", "before", "before_id") {
		return
	}
	limit := storage.DefaultManagedAccountLimit
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > storage.MaxManagedAccountLimit {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = value
	}
	var before time.Time
	beforeID := ""
	beforeRaw := strings.TrimSpace(query.Get("before"))
	beforeIDRaw := strings.TrimSpace(query.Get("before_id"))
	if (beforeRaw == "") != (beforeIDRaw == "") {
		writeErr(w, http.StatusBadRequest, "before and before_id must be used together")
		return
	}
	if beforeRaw != "" {
		var err error
		before, err = time.Parse(time.RFC3339Nano, beforeRaw)
		if err != nil || before.IsZero() {
			writeErr(w, http.StatusBadRequest, "invalid before")
			return
		}
		beforeID, ok = normalizeUUIDSelector(beforeIDRaw, false)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid before_id")
			return
		}
	}
	items, err := callAPIDependency(func() ([]storage.ManagedDeletedAccount, error) {
		return h.store.ListDeletedManagedAccounts(r.Context(), storage.ManagedDeletedAccountQuery{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, Limit: limit, Before: before, BeforeID: beforeID,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrAccountActorUnauthorized) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		logAPIFailure(h.log, apiFailureListDeletedManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateManagedDeletedAccounts(items, limit) != nil {
		logAPIFailure(h.log, apiFailureListDeletedManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if items == nil {
		items = []storage.ManagedDeletedAccount{}
	}
	response := managedDeletedAccountListResponse{Items: items, Count: len(items), Limit: limit}
	if len(items) == limit {
		last := items[len(items)-1]
		response.NextBefore = last.DeletedAt.Format(time.RFC3339Nano)
		response.NextBeforeID = last.ID
	}
	if !writeManagedAccountJSON(w, http.StatusOK, response) {
		logAPIFailure(h.log, apiFailureListDeletedManagedAccounts)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountManagementHandler) create(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	request, ok := decodeManagedAccountCreateRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", loginRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account creation temporarily unavailable")
		return
	}
	defer release()
	hash, err := callLoginHash(h.passwords, request.Password)
	if err != nil || !auth.ValidPasswordHash(hash) {
		logAPIFailure(h.log, apiFailureCreateManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	result, err := callAPIDependency(func() (storage.ManagedAccount, error) {
		return h.store.CreateManagedAccount(r.Context(), storage.CreateManagedAccountInput{
			OrgID: claims.OrgID, ActorUserID: claims.UserID, Username: request.Username,
			PasswordHash: hash, Role: request.Role,
		})
	})
	if err != nil {
		switch {
		case isAPIError(err, storage.ErrAccountUsernameConflict):
			writeErr(w, http.StatusConflict, "username already exists")
		case isAPIError(err, storage.ErrAccountActorUnauthorized):
			writeErr(w, http.StatusUnauthorized, "unauthorized")
		default:
			logAPIFailure(h.log, apiFailureCreateManagedAccount)
			writeErr(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if storage.ValidateManagedAccount(result) != nil || result.Username != request.Username ||
		result.Role != request.Role || !result.IsActive || !writeManagedAccountJSON(w, http.StatusCreated, result) {
		logAPIFailure(h.log, apiFailureCreateManagedAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeManagedAccountCreateRequest(w http.ResponseWriter, r *http.Request) (managedAccountCreateRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManagedAccountBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return managedAccountCreateRequest{}, false
	}
	var wire struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
		Role     *string `json:"role"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.Username == nil || wire.Password == nil || wire.Role == nil {
		return managedAccountCreateRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return managedAccountCreateRequest{}, false
	}
	request := managedAccountCreateRequest{Username: *wire.Username, Password: *wire.Password, Role: *wire.Role}
	if !validManagedAccountUsername(request.Username) || !validAccountPassword(request.Password) {
		return managedAccountCreateRequest{}, false
	}
	switch request.Role {
	case "owner", "admin", "analyst", "viewer":
		return request, true
	default:
		return managedAccountCreateRequest{}, false
	}
}

func decodeManagedAccountUpdateRequest(w http.ResponseWriter, r *http.Request) (managedAccountUpdateRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManagedAccountBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return managedAccountUpdateRequest{}, false
	}
	var wire struct {
		ExpectedAuthVersion *int64  `json:"expected_auth_version"`
		Role                *string `json:"role"`
		IsActive            *bool   `json:"is_active"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.ExpectedAuthVersion == nil ||
		(wire.Role == nil && wire.IsActive == nil) {
		return managedAccountUpdateRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || *wire.ExpectedAuthVersion < 1 ||
		*wire.ExpectedAuthVersion > 9007199254740991 {
		return managedAccountUpdateRequest{}, false
	}
	if wire.Role != nil {
		switch *wire.Role {
		case "owner", "admin", "analyst", "viewer":
		default:
			return managedAccountUpdateRequest{}, false
		}
	}
	return managedAccountUpdateRequest{
		ExpectedAuthVersion: *wire.ExpectedAuthVersion, Role: wire.Role, IsActive: wire.IsActive,
	}, true
}

func decodeManagedAccountPasswordResetRequest(w http.ResponseWriter, r *http.Request) (managedAccountPasswordResetRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManagedAccountBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return managedAccountPasswordResetRequest{}, false
	}
	var wire struct {
		ExpectedAuthVersion *int64  `json:"expected_auth_version"`
		TemporaryPassword   *string `json:"temporary_password"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.ExpectedAuthVersion == nil || wire.TemporaryPassword == nil {
		return managedAccountPasswordResetRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || *wire.ExpectedAuthVersion < 1 ||
		*wire.ExpectedAuthVersion > 9007199254740991 || !validAccountPassword(*wire.TemporaryPassword) {
		return managedAccountPasswordResetRequest{}, false
	}
	return managedAccountPasswordResetRequest{
		ExpectedAuthVersion: *wire.ExpectedAuthVersion, TemporaryPassword: *wire.TemporaryPassword,
	}, true
}

func decodeManagedAccountDeleteRequest(w http.ResponseWriter, r *http.Request) (managedAccountDeleteRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManagedAccountBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return managedAccountDeleteRequest{}, false
	}
	var wire struct {
		ExpectedAuthVersion *int64 `json:"expected_auth_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.ExpectedAuthVersion == nil {
		return managedAccountDeleteRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF || *wire.ExpectedAuthVersion < 1 ||
		*wire.ExpectedAuthVersion > 9007199254740991 {
		return managedAccountDeleteRequest{}, false
	}
	return managedAccountDeleteRequest{ExpectedAuthVersion: *wire.ExpectedAuthVersion}, true
}

func validManagedAccountUsername(value string) bool {
	if !storage.ValidLoginUsername(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func writeManagedAccountJSON(w http.ResponseWriter, status int, value any) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxManagedAccountJSONBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
	return true
}
