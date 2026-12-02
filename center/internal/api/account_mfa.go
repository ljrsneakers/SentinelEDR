package api

// 当前账户的 TOTP MFA 自助入口。设置与停用都复用本人安全操作的 Argon2
// admission/rate 预算；恢复码只在确认成功响应中出现一次，数据库只保存域分离摘要。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type mfaPasswordRequest struct {
	CurrentPassword string
}

type mfaCodeRequest struct {
	Code string
}

type mfaDisableRequest struct {
	CurrentPassword string
	Code            string
}

type mfaSetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

type mfaConfirmResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
	AuthVersion   int64    `json:"auth_version"`
}

func (h *AccountHandler) setupMFA(w http.ResponseWriter, r *http.Request) {
	if !validAccountMFAEnvelope(w, r) {
		return
	}
	req, ok := decodeMFAPasswordRequest(w, r)
	if !ok || !validAccountPassword(req.CurrentPassword) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, ok := h.loadMFAUser(w, r, req.CurrentPassword, true, apiFailureMFASetup)
	if !ok {
		return
	}
	if user.MFAEnabled {
		writeErr(w, http.StatusConflict, "multi-factor authentication is already enabled")
		return
	}
	enrollment, err := callAPIDependency(func() (auth.MFAEnrollment, error) {
		return h.mfa.GenerateEnrollment(user.OrgID, user.ID, user.Username)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureMFASetup)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	err = callAPIDependencyError(func() error {
		return h.mfaStore.BeginMFAEnrollment(r.Context(), storage.MFAEnrollmentInput{
			OrgID: user.OrgID, UserID: user.ID, ExpectedPasswordHash: user.PasswordHash,
			ExpectedAuthVersion: user.AuthVersion, Ciphertext: enrollment.Ciphertext, Nonce: enrollment.Nonce,
			SecretKeyIdentity: enrollment.KeyIdentity,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrMFAConflict) {
			writeErr(w, http.StatusConflict, "account changed; sign in again")
			return
		}
		logAPIFailure(h.log, apiFailureMFASetup)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !writeBoundedAccountJSON(w, http.StatusOK, mfaSetupResponse{Secret: enrollment.Secret, OTPAuthURI: enrollment.URI}) {
		logAPIFailure(h.log, apiFailureMFASetup)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountHandler) cancelMFASetup(w http.ResponseWriter, r *http.Request) {
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	if !emptyRequestBody(w, r) {
		writeErr(w, http.StatusBadRequest, "request body is not allowed")
		return
	}
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.mfaStore == nil {
		logAPIFailure(h.log, apiFailureMFACancel)
		writeErr(w, http.StatusServiceUnavailable, "multi-factor authentication temporarily unavailable")
		return
	}
	err := callAPIDependencyError(func() error {
		return h.mfaStore.CancelMFAEnrollment(r.Context(), storage.MFACancelInput{
			OrgID: claims.OrgID, UserID: claims.UserID, ExpectedAuthVersion: claims.AuthVersion,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrMFAConflict) {
			writeErr(w, http.StatusConflict, "multi-factor enrollment cannot be cancelled")
			return
		}
		logAPIFailure(h.log, apiFailureMFACancel)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccountHandler) confirmMFA(w http.ResponseWriter, r *http.Request) {
	if !validAccountMFAEnvelope(w, r) {
		return
	}
	req, ok := decodeMFACodeRequest(w, r)
	if !ok || !validMFAFactorText(req.Code) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, ok := h.loadMFAUser(w, r, "", false, apiFailureMFAConfirm)
	if !ok {
		return
	}
	if user.MFAEnabled || len(user.MFASecretCiphertext) == 0 || len(user.MFASecretNonce) == 0 {
		writeErr(w, http.StatusConflict, "multi-factor enrollment is not pending")
		return
	}
	verificationTime, err := currentMFAVerificationTime(r.Context(), h.mfaStore)
	if err != nil {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	secret, err := callAPIDependency(func() ([]byte, error) {
		return h.mfa.OpenSecretForIdentity(user.OrgID, user.ID, user.MFASecretCiphertext,
			user.MFASecretNonce, user.MFASecretKeyIdentity)
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer clear(secret)
	counter, verified := h.mfa.VerifyTOTP(secret, strings.TrimSpace(req.Code), verificationTime)
	if !verified {
		writeErr(w, http.StatusUnprocessableEntity, "verification code is invalid")
		return
	}
	codes, hashes, err := callAPIDependency2(func() ([]string, [][]byte, error) {
		return h.mfa.GenerateRecoveryCodes()
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	recoveryIdentity, err := h.mfa.KeyIdentity()
	if err != nil {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer clear(recoveryIdentity)
	nextVersion, err := callAPIDependency(func() (int64, error) {
		return h.mfaStore.ConfirmMFAEnrollment(r.Context(), storage.MFAConfirmationInput{
			OrgID: user.OrgID, UserID: user.ID, ExpectedAuthVersion: user.AuthVersion,
			TOTPCounter: counter, Ciphertext: user.MFASecretCiphertext, Nonce: user.MFASecretNonce,
			SecretKeyIdentity: user.MFASecretKeyIdentity, RecoveryHashes: hashes,
			RecoveryKeyIdentity: recoveryIdentity,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrMFAConflict) {
			writeErr(w, http.StatusConflict, "multi-factor enrollment expired or changed; start setup again")
			return
		}
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if nextVersion != user.AuthVersion+1 {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !writeBoundedAccountJSON(w, http.StatusOK,
		mfaConfirmResponse{RecoveryCodes: codes, AuthVersion: nextVersion}) {
		logAPIFailure(h.log, apiFailureMFAConfirm)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountHandler) disableMFA(w http.ResponseWriter, r *http.Request) {
	if !validAccountMFAEnvelope(w, r) {
		return
	}
	req, ok := decodeMFADisableRequest(w, r)
	if !ok || !validAccountPassword(req.CurrentPassword) || !validMFAFactorText(req.Code) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, ok := h.loadMFAUser(w, r, req.CurrentPassword, true, apiFailureMFADisable)
	if !ok {
		return
	}
	if !user.MFAEnabled {
		writeErr(w, http.StatusConflict, "multi-factor authentication is not enabled")
		return
	}
	proof, valid, proofErr := buildMFAProof(r.Context(), h.mfaStore, h.mfa, user, req.Code)
	if proofErr != nil {
		logAPIFailure(h.log, apiFailureMFADisable)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !valid {
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	nextVersion, err := callAPIDependency(func() (int64, error) {
		return h.mfaStore.DisableMFA(r.Context(), storage.MFADisableInput{
			MFAProofInput: proof, ExpectedPasswordHash: user.PasswordHash,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrMFAConflict) || isAPIError(err, storage.ErrMFAInvalidProof) {
			writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
			return
		}
		logAPIFailure(h.log, apiFailureMFADisable)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if nextVersion != user.AuthVersion+1 {
		logAPIFailure(h.log, apiFailureMFADisable)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccountHandler) regenerateMFARecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if !validAccountMFAEnvelope(w, r) {
		return
	}
	req, ok := decodeMFADisableRequest(w, r)
	if !ok || !validAccountPassword(req.CurrentPassword) || !validMFATOTPText(req.Code) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, ok := h.loadMFAUser(w, r, req.CurrentPassword, true, apiFailureMFARegenerateRecoveryCodes)
	if !ok {
		return
	}
	if !user.MFAEnabled {
		writeErr(w, http.StatusConflict, "multi-factor authentication is not enabled")
		return
	}
	proof, valid, proofErr := buildMFAProof(r.Context(), h.mfaStore, h.mfa, user, req.Code)
	if proofErr != nil {
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !valid || proof.UseRecovery {
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return
	}
	codes, hashes, err := callAPIDependency2(func() ([]string, [][]byte, error) {
		return h.mfa.GenerateRecoveryCodes()
	})
	if err != nil {
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	recoveryIdentity, err := h.mfa.KeyIdentity()
	if err != nil {
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer clear(recoveryIdentity)
	nextVersion, err := callAPIDependency(func() (int64, error) {
		return h.mfaStore.RegenerateMFARecoveryCodes(r.Context(), storage.MFARecoveryRegenerationInput{
			MFAProofInput: proof, ExpectedPasswordHash: user.PasswordHash, RecoveryHashes: hashes,
			RecoveryKeyIdentity: recoveryIdentity,
		})
	})
	if err != nil {
		if isAPIError(err, storage.ErrMFAConflict) || isAPIError(err, storage.ErrMFAInvalidProof) {
			writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
			return
		}
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if nextVersion != user.AuthVersion+1 {
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !writeBoundedAccountJSON(w, http.StatusOK,
		mfaConfirmResponse{RecoveryCodes: codes, AuthVersion: nextVersion}) {
		logAPIFailure(h.log, apiFailureMFARegenerateRecoveryCodes)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

func (h *AccountHandler) loadMFAUser(w http.ResponseWriter, r *http.Request, currentPassword string,
	verifyPassword bool, failure apiFailureCategory) (storage.UserRow, bool) {
	claims, ok := auth.ClaimsFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return storage.UserRow{}, false
	}
	if h.mfaStore == nil || h.mfa == nil {
		logAPIFailure(h.log, failure)
		writeErr(w, http.StatusServiceUnavailable, "multi-factor authentication temporarily unavailable")
		return storage.UserRow{}, false
	}
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", accountPasswordRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account verification temporarily unavailable")
		return storage.UserRow{}, false
	}
	defer release()
	if !h.rate.allow() {
		w.Header().Set("Retry-After", accountPasswordRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "account verification temporarily unavailable")
		return storage.UserRow{}, false
	}
	user, err := callAPIDependency(func() (storage.UserRow, error) {
		return h.store.UserByID(r.Context(), claims.OrgID, claims.UserID)
	})
	if err != nil || storage.ValidateLoginAccount(user, claims.OrgID) != nil ||
		user.ID != claims.UserID || !user.IsActive {
		if err != nil && !isAPIError(err, storage.ErrNotFound) {
			logAPIFailure(h.log, failure)
			writeErr(w, http.StatusInternalServerError, "internal error")
			return storage.UserRow{}, false
		}
		writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
		return storage.UserRow{}, false
	}
	if verifyPassword {
		verified, verifyErr := callLoginVerify(h.passwords, user.PasswordHash, currentPassword)
		if verifyErr != nil || !verified {
			writeErr(w, http.StatusUnprocessableEntity, "current credentials are invalid")
			return storage.UserRow{}, false
		}
	}
	return user, true
}

// currentMFAVerificationTime 将不可信Store的panic/error/畸形成功值折叠为固定失败。
// 不与本机时钟比较：应用副本时钟正是本边界要移除的授权来源。
func currentMFAVerificationTime(ctx context.Context, store storage.AccountMFAStore) (time.Time, error) {
	if store == nil {
		return time.Time{}, errors.New("mfa verification time failed")
	}
	value, err := callAPIDependency(func() (time.Time, error) {
		return store.CurrentMFAVerificationTime(ctx)
	})
	if err != nil || value.IsZero() || value.Unix() < 0 {
		return time.Time{}, errors.New("mfa verification time failed")
	}
	if _, marshalErr := value.MarshalJSON(); marshalErr != nil {
		return time.Time{}, errors.New("mfa verification time failed")
	}
	return value.UTC(), nil
}

// buildMFAProof 只返回数据库可原子消费的证明，不让明文 secret 或恢复码越过当前调用。
// 实时TOTP取PostgreSQL权威时刻；一次性恢复码不依赖时钟，也不额外访问数据库时钟。
func buildMFAProof(ctx context.Context, store storage.AccountMFAStore, service *auth.MFAService,
	user storage.UserRow, code string) (proof storage.MFAProofInput, valid bool, err error) {
	defer func() {
		if recover() != nil {
			proof = storage.MFAProofInput{}
			valid = false
			err = errors.New("mfa proof failed")
		}
	}()
	proof.OrgID = user.OrgID
	proof.UserID = user.ID
	proof.ExpectedAuthVersion = user.AuthVersion
	proof.TOTPCounter = -1
	code = strings.TrimSpace(code)
	if len(code) == 6 {
		now, timeErr := currentMFAVerificationTime(ctx, store)
		if timeErr != nil {
			return storage.MFAProofInput{}, false, errors.New("mfa proof failed")
		}
		secret, openErr := service.OpenSecretForIdentity(user.OrgID, user.ID,
			user.MFASecretCiphertext, user.MFASecretNonce, user.MFASecretKeyIdentity)
		if openErr != nil {
			return storage.MFAProofInput{}, false, errors.New("mfa proof failed")
		}
		defer clear(secret)
		counter, ok := service.VerifyTOTP(secret, code, now)
		if !ok {
			return proof, false, nil
		}
		proof.TOTPCounter = counter
		return proof, true, nil
	}
	hash, ok := service.HashRecoveryCodeForIdentity(code, user.MFARecoveryKeyIdentity)
	if !ok {
		return proof, false, nil
	}
	proof.UseRecovery = true
	proof.RecoveryHash = hash
	return proof, true, nil
}

func validAccountMFAEnvelope(w http.ResponseWriter, r *http.Request) bool {
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return false
	}
	return true
}

func validMFAFactorText(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && len(value) <= 64 && utf8.ValidString(value)
}

func validMFATOTPText(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) != 6 {
		return false
	}
	for index := range value {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func decodeMFAPasswordRequest(w http.ResponseWriter, r *http.Request) (mfaPasswordRequest, bool) {
	var wire struct {
		CurrentPassword *string `json:"current_password"`
	}
	if !decodeAccountMFAJSON(w, r, &wire) || wire.CurrentPassword == nil {
		return mfaPasswordRequest{}, false
	}
	return mfaPasswordRequest{CurrentPassword: *wire.CurrentPassword}, true
}

func decodeMFACodeRequest(w http.ResponseWriter, r *http.Request) (mfaCodeRequest, bool) {
	var wire struct {
		Code *string `json:"code"`
	}
	if !decodeAccountMFAJSON(w, r, &wire) || wire.Code == nil {
		return mfaCodeRequest{}, false
	}
	return mfaCodeRequest{Code: *wire.Code}, true
}

func decodeMFADisableRequest(w http.ResponseWriter, r *http.Request) (mfaDisableRequest, bool) {
	var wire struct {
		CurrentPassword *string `json:"current_password"`
		Code            *string `json:"code"`
	}
	if !decodeAccountMFAJSON(w, r, &wire) || wire.CurrentPassword == nil || wire.Code == nil {
		return mfaDisableRequest{}, false
	}
	return mfaDisableRequest{CurrentPassword: *wire.CurrentPassword, Code: *wire.Code}, true
}

func decodeAccountMFAJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAccountPasswordBody))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) || !hasUniqueJSONObjectKeys(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	return decoder.Decode(&struct{}{}) == io.EOF
}
