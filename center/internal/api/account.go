package api

// 当前登录账户的自助安全入口。该处理器只允许读取自己的最小资料、验证当前口令并
// 修改自己的 password_hash；它不具备创建用户、改角色、启停或跨用户重置能力。
//
// 已通过会话中间件的请求若当前口令证明失败（口令错误，或账户在中间件之后被并发
// 停用/删除），统一返回 422 "current credentials are invalid"，与 MFA 自助入口同口径
// （M4.514a / D-44①）。401 只表示会话本身失效（JWT 无效/过期/授权版本变化），客户端
// 会据此刷新并在失败后登出；口令错误若用 401，前端会把它当会话过期而强制登出且多耗
// 一次 Argon2 与持续速率 token。

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	minAccountPasswordBytes          = 8
	maxAccountPasswordBytes          = storage.MaxLoginRequestBytes
	maxAccountPasswordBody           = 9 << 10
	maxAccountResponseBytes          = 8 << 10
	accountPasswordRateBurst         = 4
	accountPasswordRateRefillEvery   = time.Second
	accountPasswordRetryAfterSeconds = "1"
)

var (
	processAccountPasswordAdmission = newLoginAdmission(maxConcurrentLoginWork)
	// 本人安全操作使用独立于公开登录的进程级持续预算，避免匿名流量消耗已认证用户的预算。
	processAccountPasswordRate = newLoginRateLimiter(accountPasswordRateBurst,
		accountPasswordRateRefillEvery, time.Now)
)

type AccountHandler struct {
	store     storage.AccountSecurityStore
	mfaStore  storage.AccountMFAStore
	history   storage.AccountLoginHistoryStore
	sessions  storage.AccountSessionStore
	mfa       *auth.MFAService
	log       *slog.Logger
	admission *loginAdmission
	rate      *loginRateLimiter
	passwords loginPasswordWork
}

type accountProfile struct {
	ID                        string `json:"id"`
	OrgID                     string `json:"org_id"`
	Username                  string `json:"username"`
	Role                      string `json:"role"`
	MustChangePassword        bool   `json:"must_change_password"`
	MFAEnabled                bool   `json:"mfa_enabled"`
	MFARecoveryCodesRemaining int    `json:"mfa_recovery_codes_remaining"`
}

func (h *AccountHandler) WithMFA(store storage.AccountMFAStore, service *auth.MFAService) *AccountHandler {
	h.mfaStore = store
	h.mfa = service
	return h
}

func (h *AccountHandler) WithLoginHistory(store storage.AccountLoginHistoryStore) *AccountHandler {
	h.history = store
	return h
}

func (h *AccountHandler) WithSessions(store storage.AccountSessionStore) *AccountHandler {
	h.sessions = store
	return h
}

type accountPasswordRequest struct {
	CurrentPassword string
	NewPassword     string
}

type accountSessionRevocationRequest struct {
	CurrentPassword string
}

func NewAccountHandler(store storage.AccountSecurityStore, log *slog.Logger) *AccountHandler {
	if log == nil {
		log = slog.Default()
	}
	return &AccountHandler{
		store:     store,
		log:       log,
		admission: processAccountPasswordAdmission,
		rate:      processAccountPasswordRate,
		passwords: loginPasswordWork{hash: auth.HashPassword, verify: auth.VerifyPassword},
	}
}

func (h *AccountHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/account", h.get)
	mux.HandleFunc("GET /api/v1/account/login-history", h.listLoginHistory)
	mux.HandleFunc("GET /api/v1/account/sessions", h.listSessions)
	mux.HandleFunc("PUT /api/v1/account/sessions/current/name", h.setCurrentSessionDisplayName)
	mux.HandleFunc("POST /api/v1/account/sessions/revoke-others", h.revokeOtherSessions)
	mux.HandleFunc("DELETE /api/v1/account/sessions/{id}", h.revokeSession)
	mux.HandleFunc("PUT /api/v1/account/password", h.changePassword)
	mux.HandleFunc("POST /api/v1/account/sessions/revoke", h.revokeSessions)
	mux.HandleFunc("POST /api/v1/account/mfa/totp/setup", h.setupMFA)
	mux.HandleFunc("DELETE /api/v1/account/mfa/totp/setup", h.cancelMFASetup)
	mux.HandleFunc("POST /api/v1/account/mfa/totp/confirm", h.confirmMFA)
	mux.HandleFunc("POST /api/v1/account/mfa/recovery-codes/regenerate", h.regenerateMFARecoveryCodes)
	mux.HandleFunc("POST /api/v1/account/mfa/disable", h.disableMFA)
}

func (h *AccountHandler) revokeSessions(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	req, ok := decodeAccountSessionRevocationRequest(w, r)
	if !ok || !validAccountPassword(req.CurrentPassword) {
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
		writeErr(w, http.StatusTooManyRequests, "session revocation temporarily unavailable")
		return
	}
	defer release()
	if !h.rate.allow() {
		w.Header().Set("Retry-After", accountPasswordRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account password verification temporarily unavailable")
		return
	}
	user, err := callAPIDependency(func() (storage.UserRow, error) {
		return h.store.UserByID(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil || storage.ValidateLoginAccount(user, claims.OrgID) != nil ||
		user.ID != claims.UserID || !user.IsActive {
		if err != nil && !isAPIError(err, storage.ErrNotFound) {
			logAPIFailure(h.log, apiFailureRevokeOwnSessions)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	verified, err := callLoginVerify(h.passwords, user.PasswordHash, req.CurrentPassword)
	if err != nil || !verified {
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	nextVersion, err := callAPIDependency(func() (int64, error) {
		return h.store.RevokeOwnSessions(r.Context(), claims.OrgID, claims.UserID,
			user.PasswordHash, user.AuthVersion)
	})
	if err != nil {
		if isAPIError(err, storage.ErrAccountPasswordConflict) {
			writeErr(w, http.StatusConflict, "account changed; sign in again")
			return
		}
		logAPIFailure(h.log, apiFailureRevokeOwnSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if nextVersion != user.AuthVersion+1 {
		logAPIFailure(h.log, apiFailureRevokeOwnSessions)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccountHandler) get(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	user, err := callAPIDependency(func() (storage.UserRow, error) {
		return h.store.UserByID(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		logAPIFailure(h.log, apiFailureGetAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateLoginAccount(user, claims.OrgID) != nil || user.ID != claims.UserID || !user.IsActive {
		logAPIFailure(h.log, apiFailureGetAccount)
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	profile := accountProfile{ID: user.ID, OrgID: user.OrgID, Username: user.Username, Role: user.Role,
		MustChangePassword: user.MustChangePassword, MFAEnabled: user.MFAEnabled,
		MFARecoveryCodesRemaining: user.MFARecoveryCodesRemaining}
	if !writeBoundedAccountJSON(w, http.StatusOK, profile) {
		logAPIFailure(h.log, apiFailureGetAccount)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountHandler) changePassword(w http.ResponseWriter, r *http.Request) {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	req, ok := decodeAccountPasswordRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validAccountPassword(req.CurrentPassword) || !validAccountPassword(req.NewPassword) ||
		req.CurrentPassword == req.NewPassword {
		writeErr(w, http.StatusBadRequest, "password requirements not met")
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
		writeErr(w, http.StatusTooManyRequests, "password change temporarily unavailable")
		return
	}
	defer release()
	if !h.rate.allow() {
		w.Header().Set("Retry-After", accountPasswordRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account password verification temporarily unavailable")
		return
	}

	user, err := callAPIDependency(func() (storage.UserRow, error) {
		return h.store.UserByID(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
			return
		}
		logAPIFailure(h.log, apiFailureChangePassword)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if storage.ValidateLoginAccount(user, claims.OrgID) != nil || user.ID != claims.UserID || !user.IsActive {
		logAPIFailure(h.log, apiFailureChangePassword)
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	verified, err := callLoginVerify(h.passwords, user.PasswordHash, req.CurrentPassword)
	if err != nil || !verified {
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	newHash, err := callLoginHash(h.passwords, req.NewPassword)
	if err != nil || !auth.ValidPasswordHash(newHash) {
		logAPIFailure(h.log, apiFailureChangePassword)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	err = callAPIDependencyError(func() error {
		return h.store.ChangeOwnPassword(r.Context(), claims.OrgID, claims.UserID, user.PasswordHash, newHash)
	})
	if err != nil {
		if isAPIError(err, storage.ErrAccountPasswordConflict) {
			writeErr(w, http.StatusConflict, "account changed; sign in again")
			return
		}
		logAPIFailure(h.log, apiFailureChangePassword)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeAccountPasswordRequest(w http.ResponseWriter, r *http.Request) (accountPasswordRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAccountPasswordBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return accountPasswordRequest{}, false
	}
	var wire struct {
		CurrentPassword *string `json:"current_password"`
		NewPassword     *string `json:"new_password"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.CurrentPassword == nil || wire.NewPassword == nil {
		return accountPasswordRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return accountPasswordRequest{}, false
	}
	return accountPasswordRequest{CurrentPassword: *wire.CurrentPassword, NewPassword: *wire.NewPassword}, true
}

func decodeAccountSessionRevocationRequest(w http.ResponseWriter, r *http.Request) (accountSessionRevocationRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAccountPasswordBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return accountSessionRevocationRequest{}, false
	}
	var wire struct {
		CurrentPassword *string `json:"current_password"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.CurrentPassword == nil {
		return accountSessionRevocationRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return accountSessionRevocationRequest{}, false
	}
	return accountSessionRevocationRequest{CurrentPassword: *wire.CurrentPassword}, true
}

func validAccountPassword(value string) bool {
	return len(value) >= minAccountPasswordBytes && len(value) <= maxAccountPasswordBytes && utf8.ValidString(value)
}

func writeBoundedAccountJSON(w http.ResponseWriter, code int, value any) bool {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil || body.Len() > maxAccountResponseBytes {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(body.Bytes())
	return true
}
