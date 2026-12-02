package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- 测试 RFC 6238 兼容 TOTP。
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeAccountMFAStore struct {
	account           *fakeAccountSecurityStore
	beginInput        storage.MFAEnrollmentInput
	confirmInput      storage.MFAConfirmationInput
	proofInput        storage.MFAProofInput
	disableInput      storage.MFADisableInput
	cancelInput       storage.MFACancelInput
	regenerateInput   storage.MFARecoveryRegenerationInput
	verificationTime  time.Time
	verificationErr   error
	verificationPanic bool
	cancelErr         error
	confirmErr        error
	regenerateErr     error
	beginCalls        int
	cancelCalls       int
	confirmCalls      int
	proofCalls        int
	disableCalls      int
	regenerateCalls   int
	verificationCalls int
}

func (s *fakeAccountMFAStore) CurrentMFAVerificationTime(_ context.Context) (time.Time, error) {
	s.verificationCalls++
	if s.verificationPanic {
		panic("mfa-clock-secret-sentinel")
	}
	if s.verificationErr != nil {
		return time.Time{}, s.verificationErr
	}
	return s.verificationTime, nil
}

func (s *fakeAccountMFAStore) CancelMFAEnrollment(_ context.Context, in storage.MFACancelInput) error {
	s.cancelCalls++
	s.cancelInput = in
	if s.cancelErr != nil {
		return s.cancelErr
	}
	if s.account != nil {
		if s.account.user.MFAEnabled {
			return storage.ErrMFAConflict
		}
		s.account.user.MFASecretCiphertext = nil
		s.account.user.MFASecretNonce = nil
		s.account.user.MFASecretKeyIdentity = nil
	}
	return nil
}

func (s *fakeAccountMFAStore) BeginMFAEnrollment(_ context.Context, in storage.MFAEnrollmentInput) error {
	s.beginCalls++
	s.beginInput = in
	if s.account != nil {
		s.account.user.MFASecretCiphertext = bytes.Clone(in.Ciphertext)
		s.account.user.MFASecretNonce = bytes.Clone(in.Nonce)
		s.account.user.MFASecretKeyIdentity = bytes.Clone(in.SecretKeyIdentity)
	}
	return nil
}

func (s *fakeAccountMFAStore) ConfirmMFAEnrollment(_ context.Context, in storage.MFAConfirmationInput) (int64, error) {
	s.confirmCalls++
	s.confirmInput = in
	if s.confirmErr != nil {
		return 0, s.confirmErr
	}
	if s.account != nil {
		s.account.user.MFAEnabled = true
		s.account.user.MFARecoveryCodesRemaining = len(in.RecoveryHashes)
		s.account.user.MFARecoveryKeyIdentity = bytes.Clone(in.RecoveryKeyIdentity)
		s.account.user.AuthVersion++
		return s.account.user.AuthVersion, nil
	}
	return in.ExpectedAuthVersion + 1, nil
}

func TestConfirmMFAEnrollmentMapsExpiredOrChangedStateToFixedConflict(t *testing.T) {
	service := newTestMFAService(t)
	user := makeUser(t, accountTestOrgID)
	user.ID = accountTestUserID
	user.Role = "owner"
	enrollment, err := service.GenerateEnrollment(user.OrgID, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	user.MFASecretCiphertext = enrollment.Ciphertext
	user.MFASecretNonce = enrollment.Nonce
	user.MFASecretKeyIdentity = enrollment.KeyIdentity
	accountStore := &fakeAccountSecurityStore{user: user}
	now := time.Unix(1_700_000_000, 0).UTC()
	mfaStore := &fakeAccountMFAStore{account: accountStore, confirmErr: storage.ErrMFAConflict,
		verificationTime: now}
	h := newTestAccountHandler(accountStore, discardLogger()).WithMFA(mfaStore, service)
	mux := http.NewServeMux()
	h.Register(mux)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", user.AuthVersion)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/mfa/totp/confirm",
		strings.NewReader(`{"code":"`+testTOTPCode(t, enrollment.Secret, now)+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	auth.Middleware(issuer)(auth.RequireRole("viewer")(mux)).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || mfaStore.confirmCalls != 1 ||
		!strings.Contains(rec.Body.String(), "multi-factor enrollment expired or changed") ||
		strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, mfaStore.confirmCalls, rec.Body.String())
	}
}

func (s *fakeAccountMFAStore) UseMFAProof(_ context.Context, in storage.MFAProofInput) error {
	s.proofCalls++
	s.proofInput = in
	return nil
}

func (s *fakeAccountMFAStore) DisableMFA(_ context.Context, in storage.MFADisableInput) (int64, error) {
	s.disableCalls++
	s.disableInput = in
	return in.ExpectedAuthVersion + 1, nil
}

func (s *fakeAccountMFAStore) RegenerateMFARecoveryCodes(_ context.Context,
	in storage.MFARecoveryRegenerationInput) (int64, error) {
	s.regenerateCalls++
	s.regenerateInput = in
	if s.regenerateErr != nil {
		return 0, s.regenerateErr
	}
	if s.account != nil {
		s.account.user.AuthVersion++
		return s.account.user.AuthVersion, nil
	}
	return in.ExpectedAuthVersion + 1, nil
}

func newTestMFAService(t *testing.T) *auth.MFAService {
	t.Helper()
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x63}, 32))
	service, err := auth.NewMFAService(key)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestLoginMFARequiresAndConsumesRecoveryProofBeforeIssuing(t *testing.T) {
	service := newTestMFAService(t)
	user := makeUser(t, storage.DefaultOrgID)
	enrollment, err := service.GenerateEnrollment(user.OrgID, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	codes, _, err := service.GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	user.MFAEnabled = true
	user.MFASecretCiphertext = enrollment.Ciphertext
	user.MFASecretNonce = enrollment.Nonce
	user.MFASecretKeyIdentity = enrollment.KeyIdentity
	user.MFARecoveryCodesRemaining = len(codes)
	user.MFARecoveryKeyIdentity = enrollment.KeyIdentity
	now := time.Unix(1_700_000_000, 0).UTC()
	mfaStore := &fakeAccountMFAStore{verificationTime: now}
	users := &fakeAccountReader{user: user}
	h := withPermissiveLoginRate(NewLoginHandler(users, newTestIssuer(t), discardLogger()).
		WithMFA(mfaStore, service))
	h.admission = newLoginAdmission(maxConcurrentLoginWork)
	mux := http.NewServeMux()
	h.Register(mux)

	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	missing := request(`{"username":"alice","password":"` + loginTestPassword + `"}`)
	if missing.Code != http.StatusPreconditionRequired || mfaStore.proofCalls != 0 {
		t.Fatalf("missing status=%d proof_calls=%d body=%q", missing.Code, mfaStore.proofCalls, missing.Body.String())
	}
	accepted := request(`{"username":"alice","password":"` + loginTestPassword + `","mfa_code":"` + codes[0] + `"}`)
	if accepted.Code != http.StatusOK || mfaStore.proofCalls != 1 || !mfaStore.proofInput.UseRecovery ||
		len(mfaStore.proofInput.RecoveryHash) != 32 || users.historyCalls != 1 ||
		mfaStore.verificationCalls != 0 ||
		users.historyInput.Method != storage.LoginMethodPasswordRecovery ||
		users.historyInput.SessionKind != storage.LoginSessionFull {
		t.Fatalf("accepted status=%d proof=%#v body=%q", accepted.Code, mfaStore.proofInput, accepted.Body.String())
	}
	totpAccepted := request(`{"username":"alice","password":"` + loginTestPassword + `","mfa_code":"` +
		testTOTPCode(t, enrollment.Secret, now) + `"}`)
	if totpAccepted.Code != http.StatusOK || users.historyCalls != 2 ||
		mfaStore.verificationCalls != 1 ||
		users.historyInput.Method != storage.LoginMethodPasswordTOTP || users.historyInput.SessionKind != storage.LoginSessionFull {
		t.Fatalf("totp status=%d history=%#v body=%q", totpAccepted.Code, users.historyInput, totpAccepted.Body.String())
	}
}

func TestMFAVerificationTimeFailurePreventsLoginProofConsumption(t *testing.T) {
	service := newTestMFAService(t)
	user := makeUser(t, storage.DefaultOrgID)
	enrollment, err := service.GenerateEnrollment(user.OrgID, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	user.MFAEnabled = true
	user.MFASecretCiphertext = enrollment.Ciphertext
	user.MFASecretNonce = enrollment.Nonce
	user.MFASecretKeyIdentity = enrollment.KeyIdentity
	for _, tc := range []struct {
		name       string
		storeError error
		panic      bool
	}{
		{name: "store error", storeError: errors.New("mfa-clock-secret-sentinel")},
		{name: "store panic", panic: true},
		{name: "invalid success"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mfaStore := &fakeAccountMFAStore{verificationErr: tc.storeError, verificationPanic: tc.panic}
			h := withPermissiveLoginRate(NewLoginHandler(&fakeAccountReader{user: user},
				newTestIssuer(t), discardLogger()).WithMFA(mfaStore, service))
			h.admission = newLoginAdmission(maxConcurrentLoginWork)
			mux := http.NewServeMux()
			h.Register(mux)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(
				`{"username":"alice","password":"`+loginTestPassword+`","mfa_code":"000000"}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable || mfaStore.verificationCalls != 1 ||
				mfaStore.proofCalls != 0 || strings.Contains(rec.Body.String(), "sentinel") {
				t.Fatalf("status=%d time_calls=%d proof_calls=%d body=%q", rec.Code,
					mfaStore.verificationCalls, mfaStore.proofCalls, rec.Body.String())
			}
		})
	}
}

func TestMFAVerificationTimeFailurePreventsAccountMFAStateChanges(t *testing.T) {
	service := newTestMFAService(t)
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	base := storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin",
		PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 4}
	enrollment, err := service.GenerateEnrollment(base.OrgID, base.ID, base.Username)
	if err != nil {
		t.Fatal(err)
	}
	base.MFASecretCiphertext = enrollment.Ciphertext
	base.MFASecretNonce = enrollment.Nonce
	base.MFASecretKeyIdentity = enrollment.KeyIdentity
	for _, tc := range []struct {
		name        string
		path        string
		body        string
		enabled     bool
		wantConfirm int
		wantDisable int
		wantRegen   int
	}{
		{name: "confirm", path: "/api/v1/account/mfa/totp/confirm", body: `{"code":"000000"}`},
		{name: "disable", path: "/api/v1/account/mfa/disable",
			body: `{"current_password":"Current123!","code":"000000"}`, enabled: true},
		{name: "regenerate", path: "/api/v1/account/mfa/recovery-codes/regenerate",
			body: `{"current_password":"Current123!","code":"000000"}`, enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := base
			user.MFAEnabled = tc.enabled
			accountStore := &fakeAccountSecurityStore{user: user}
			mfaStore := &fakeAccountMFAStore{account: accountStore,
				verificationErr: errors.New("mfa-clock-secret-sentinel")}
			h := newTestAccountHandler(accountStore, discardLogger()).WithMFA(mfaStore, service)
			mux := http.NewServeMux()
			h.Register(mux)
			issuer := newTestIssuer(t)
			token, _, err := issuer.Issue(user.ID, user.OrgID, user.Role, user.AuthVersion)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			auth.Middleware(issuer)(auth.RequireRole("viewer")(mux)).ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError || mfaStore.verificationCalls != 1 ||
				mfaStore.confirmCalls != tc.wantConfirm || mfaStore.disableCalls != tc.wantDisable ||
				mfaStore.regenerateCalls != tc.wantRegen || strings.Contains(rec.Body.String(), "sentinel") {
				t.Fatalf("status=%d time=%d confirm=%d disable=%d regenerate=%d body=%q", rec.Code,
					mfaStore.verificationCalls, mfaStore.confirmCalls, mfaStore.disableCalls,
					mfaStore.regenerateCalls, rec.Body.String())
			}
		})
	}
}

func TestAccountMFASetupCancelAndConfirmationReturnsRecoveryCodesOnce(t *testing.T) {
	service := newTestMFAService(t)
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	accountStore := &fakeAccountSecurityStore{user: storage.UserRow{
		ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin", PasswordHash: hash,
		Role: "owner", IsActive: true, AuthVersion: 1,
	}}
	now := time.Unix(1_700_000_000, 0)
	mfaStore := &fakeAccountMFAStore{account: accountStore, verificationTime: now}
	h := newTestAccountHandler(accountStore, discardLogger()).WithMFA(mfaStore, service)
	mux := http.NewServeMux()
	h.Register(mux)
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("m"), 32), time.Hour, "mfa-api-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	handler := auth.Middleware(issuer)(auth.RequireRole("viewer")(mux))

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	setup := post("/api/v1/account/mfa/totp/setup", `{"current_password":"Current123!"}`)
	if setup.Code != http.StatusOK || mfaStore.beginCalls != 1 || setup.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("setup status=%d calls=%d body=%q", setup.Code, mfaStore.beginCalls, setup.Body.String())
	}
	var setupBody mfaSetupResponse
	if err := json.Unmarshal(setup.Body.Bytes(), &setupBody); err != nil || setupBody.Secret == "" {
		t.Fatalf("setup response=%#v err=%v", setupBody, err)
	}
	cancelReq := httptest.NewRequest(http.MethodDelete, "/api/v1/account/mfa/totp/setup", nil)
	cancelReq.Header.Set("Authorization", "Bearer "+token)
	cancelled := httptest.NewRecorder()
	handler.ServeHTTP(cancelled, cancelReq)
	if cancelled.Code != http.StatusNoContent || mfaStore.cancelCalls != 1 ||
		mfaStore.cancelInput.OrgID != accountTestOrgID || mfaStore.cancelInput.UserID != accountTestUserID ||
		mfaStore.cancelInput.ExpectedAuthVersion != 1 || len(accountStore.user.MFASecretCiphertext) != 0 ||
		cancelled.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cancel status=%d input=%#v body=%q", cancelled.Code, mfaStore.cancelInput, cancelled.Body.String())
	}
	idempotentReq := httptest.NewRequest(http.MethodDelete, "/api/v1/account/mfa/totp/setup", nil)
	idempotentReq.Header.Set("Authorization", "Bearer "+token)
	idempotent := httptest.NewRecorder()
	handler.ServeHTTP(idempotent, idempotentReq)
	if idempotent.Code != http.StatusNoContent || mfaStore.cancelCalls != 2 {
		t.Fatalf("idempotent cancel status=%d calls=%d body=%q", idempotent.Code, mfaStore.cancelCalls,
			idempotent.Body.String())
	}
	oldConfirmation := post("/api/v1/account/mfa/totp/confirm", `{"code":"000000"}`)
	if oldConfirmation.Code != http.StatusConflict || mfaStore.confirmCalls != 0 {
		t.Fatalf("old confirm status=%d calls=%d body=%q", oldConfirmation.Code, mfaStore.confirmCalls,
			oldConfirmation.Body.String())
	}
	setup = post("/api/v1/account/mfa/totp/setup", `{"current_password":"Current123!"}`)
	if err := json.Unmarshal(setup.Body.Bytes(), &setupBody); err != nil || setupBody.Secret == "" {
		t.Fatalf("second setup response=%#v err=%v", setupBody, err)
	}
	code := testTOTPCode(t, setupBody.Secret, now)
	confirmed := post("/api/v1/account/mfa/totp/confirm", `{"code":"`+code+`"}`)
	if confirmed.Code != http.StatusOK || mfaStore.confirmCalls != 1 || len(mfaStore.confirmInput.RecoveryHashes) != 8 ||
		mfaStore.confirmInput.TOTPCounter != now.Unix()/30 {
		t.Fatalf("confirm status=%d calls=%d counter=%d hashes=%d body=%q", confirmed.Code, mfaStore.confirmCalls,
			mfaStore.confirmInput.TOTPCounter, len(mfaStore.confirmInput.RecoveryHashes), confirmed.Body.String())
	}
	var confirmBody mfaConfirmResponse
	if err := json.Unmarshal(confirmed.Body.Bytes(), &confirmBody); err != nil ||
		len(confirmBody.RecoveryCodes) != auth.MFARecoveryCodeCount || confirmBody.AuthVersion != 2 {
		t.Fatalf("confirm response=%#v err=%v", confirmBody, err)
	}
	enabledReq := httptest.NewRequest(http.MethodDelete, "/api/v1/account/mfa/totp/setup", nil)
	enabledReq.Header.Set("Authorization", "Bearer "+token)
	enabledCancel := httptest.NewRecorder()
	handler.ServeHTTP(enabledCancel, enabledReq)
	if enabledCancel.Code != http.StatusConflict || mfaStore.cancelCalls != 3 || !accountStore.user.MFAEnabled {
		t.Fatalf("enabled cancel status=%d calls=%d enabled=%v body=%q", enabledCancel.Code, mfaStore.cancelCalls,
			accountStore.user.MFAEnabled, enabledCancel.Body.String())
	}
}

func TestCancelMFASetupRejectsBodiesAndSynthesizesStoreFailure(t *testing.T) {
	accountStore := &fakeAccountSecurityStore{user: makeUser(t, accountTestOrgID)}
	mfaStore := &fakeAccountMFAStore{account: accountStore}
	h := newTestAccountHandler(accountStore, discardLogger()).WithMFA(mfaStore, newTestMFAService(t))
	mux := http.NewServeMux()
	h.Register(mux)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	handler := auth.Middleware(issuer)(auth.RequireRole("viewer")(mux))

	request := func(body string, encoding string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/account/mfa/totp/setup", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if got := request(`{}`, ""); got.Code != http.StatusBadRequest || mfaStore.cancelCalls != 0 {
		t.Fatalf("body status=%d calls=%d", got.Code, mfaStore.cancelCalls)
	}
	if got := request("", "gzip"); got.Code != http.StatusUnsupportedMediaType || mfaStore.cancelCalls != 0 {
		t.Fatalf("encoding status=%d calls=%d", got.Code, mfaStore.cancelCalls)
	}
	mfaStore.cancelErr = errors.New("cancel-store-secret-sentinel")
	failed := request("", "")
	if failed.Code != http.StatusInternalServerError || mfaStore.cancelCalls != 1 ||
		strings.Contains(failed.Body.String(), "cancel-store-secret-sentinel") {
		t.Fatalf("failure status=%d calls=%d body=%q", failed.Code, mfaStore.cancelCalls, failed.Body.String())
	}
}

func TestRegenerateMFARecoveryCodesRequiresLiveTOTPAndReturnsCodesOnce(t *testing.T) {
	service := newTestMFAService(t)
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	user := storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin",
		PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 4, MFAEnabled: true}
	enrollment, err := service.GenerateEnrollment(user.OrgID, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	user.MFASecretCiphertext = enrollment.Ciphertext
	user.MFASecretNonce = enrollment.Nonce
	user.MFASecretKeyIdentity = enrollment.KeyIdentity
	accountStore := &fakeAccountSecurityStore{user: user}
	now := time.Unix(1_700_000_000, 0).UTC()
	mfaStore := &fakeAccountMFAStore{account: accountStore, verificationTime: now}
	h := newTestAccountHandler(accountStore, discardLogger()).WithMFA(mfaStore, service)
	mux := http.NewServeMux()
	h.Register(mux)
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("r"), 32), time.Hour, "mfa-recovery-regeneration-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 4)
	if err != nil {
		t.Fatal(err)
	}
	handler := auth.Middleware(issuer)(auth.RequireRole("viewer")(mux))
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/account/mfa/recovery-codes/regenerate",
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 恢复码即使形状合法也不能扩增为新的八枚凭据。
	recoveryCodes, _, err := service.GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	rejected := request(`{"current_password":"Current123!","code":"` + recoveryCodes[0] + `"}`)
	if rejected.Code != http.StatusBadRequest || mfaStore.regenerateCalls != 0 {
		t.Fatalf("recovery proof status=%d calls=%d body=%q", rejected.Code, mfaStore.regenerateCalls,
			rejected.Body.String())
	}

	code := testTOTPCode(t, enrollment.Secret, now)
	accepted := request(`{"current_password":"Current123!","code":"` + code + `"}`)
	if accepted.Code != http.StatusOK || accepted.Header().Get("Cache-Control") != "no-store" ||
		mfaStore.regenerateCalls != 1 || mfaStore.regenerateInput.UseRecovery ||
		mfaStore.regenerateInput.TOTPCounter != now.Unix()/30 ||
		len(mfaStore.regenerateInput.RecoveryHashes) != auth.MFARecoveryCodeCount {
		t.Fatalf("regenerate status=%d calls=%d input=%#v body=%q", accepted.Code, mfaStore.regenerateCalls,
			mfaStore.regenerateInput, accepted.Body.String())
	}
	var body mfaConfirmResponse
	if err := json.Unmarshal(accepted.Body.Bytes(), &body); err != nil ||
		body.AuthVersion != 5 || len(body.RecoveryCodes) != auth.MFARecoveryCodeCount {
		t.Fatalf("response=%#v err=%v", body, err)
	}
}

func testTOTPCode(t *testing.T, encoded string, now time.Time) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, secret) // #nosec G505 -- 测试 RFC 6238 兼容 TOTP。
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}
