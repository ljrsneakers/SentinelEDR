// 本文件是 api 包的认证入口(登录签发 JWT),是 storage(账户读取)与 auth
// (口令校验 + 令牌签发)两个包的中央缝合点。它复用 findings.go 中已有的
// writeJSON/writeErr helper,不重复定义。登录成功返回短期访问令牌,后续受保护
// 路由由 auth.Middleware/RequireRole 统一鉴权。
package api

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

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// LoginHandler 服务 POST /api/v1/auth/login。它只依赖窄接口 storage.AccountReader
// (按用户名读活跃用户)与 auth.Issuer(签发 JWT),便于替换与测试。
type LoginHandler struct {
	users     storage.AccountReader
	history   storage.AccountLoginHistoryStore
	sessions  storage.AccountSessionStore
	refresh   *RefreshHandler
	mfaStore  storage.AccountMFAStore
	mfa       *auth.MFAService
	issuer    *auth.Issuer
	log       *slog.Logger
	admission *loginAdmission
	rate      *loginRateLimiter
	passwords loginPasswordWork
}

func (h *LoginHandler) WithLoginHistory(store storage.AccountLoginHistoryStore) *LoginHandler {
	h.history = store
	return h
}

func (h *LoginHandler) WithSessions(store storage.AccountSessionStore) *LoginHandler {
	h.sessions = store
	return h
}

func (h *LoginHandler) WithRefresh(handler *RefreshHandler) *LoginHandler {
	h.refresh = handler
	return h
}

// WithMFA 为登录处理器接入第二因子。MFA 已启用但该依赖缺失时登录失败关闭，
// 绝不能静默退化为仅口令认证。
func (h *LoginHandler) WithMFA(store storage.AccountMFAStore, service *auth.MFAService) *LoginHandler {
	h.mfaStore = store
	h.mfa = service
	return h
}

const (
	maxConcurrentLoginWork = 2
	loginRateBurst         = 4
	loginRateRefillEvery   = time.Second
	loginRetryAfterSeconds = "1"
	maxLoginBodyBytes      = storage.MaxLoginRequestBytes
	maxLoginTextBytes      = 4 << 10
	maxLoginResponseBytes  = 8 << 10
)

var (
	processLoginAdmission = newLoginAdmission(maxConcurrentLoginWork)
	processLoginRate      = newLoginRateLimiter(loginRateBurst, loginRateRefillEvery, time.Now)
	errLoginPasswordWork  = errors.New("login password work failed")
	errLoginResponseLarge = errors.New("login response too large")
)

// loginAdmission 是公开登录昂贵工作的进程级非阻塞门。槽位在账户查询前获取，
// 因而未知用户、错误口令和成功登录共享同一预算，也不会建立身份枚举侧信道。
type loginAdmission struct {
	slots chan struct{}
}

func newLoginAdmission(maxInFlight int) *loginAdmission {
	return &loginAdmission{slots: make(chan struct{}, maxInFlight)}
}

func (a *loginAdmission) tryAcquire() (func(), bool) {
	select {
	case a.slots <- struct{}{}:
		return func() { <-a.slots }, true
	default:
		return nil, false
	}
}

// loginPasswordWork 只为固定生产实现提供可测试缝隙。两个函数仍在当前
// goroutine 执行；panic 由下方共享调用边界合成且 recovered value 永不外流。
type loginPasswordWork struct {
	hash   func(string) (string, error)
	verify func(string, string) (bool, error)
}

func callLoginHash(work loginPasswordWork, plain string) (encoded string, err error) {
	defer func() {
		if recover() != nil {
			encoded = ""
			err = errLoginPasswordWork
		}
	}()
	return work.hash(plain)
}

func callLoginVerify(work loginPasswordWork, encoded, plain string) (ok bool, err error) {
	defer func() {
		if recover() != nil {
			ok = false
			err = errLoginPasswordWork
		}
	}()
	return work.verify(encoded, plain)
}

// NewLoginHandler 装配登录处理器。nil logger 回退到 slog.Default(),保证随时可调。
func NewLoginHandler(users storage.AccountReader, issuer *auth.Issuer, log *slog.Logger) *LoginHandler {
	if log == nil {
		log = slog.Default()
	}
	h := &LoginHandler{
		users:     users,
		issuer:    issuer,
		log:       log,
		admission: processLoginAdmission,
		rate:      processLoginRate,
		passwords: loginPasswordWork{hash: auth.HashPassword, verify: auth.VerifyPassword},
	}
	if history, ok := users.(storage.AccountLoginHistoryStore); ok {
		h.history = history
	}
	if sessions, ok := users.(storage.AccountSessionStore); ok {
		h.sessions = sessions
	}
	return h
}

// Register 挂载登录路由。方法-路径路由(Go1.22+)把分发限制为 POST,其它方法由
// mux 回 405。此路由是公开的(鉴权前),因此在 main 中注册在受保护 mux 之外。
func (h *LoginHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/login", h.login)
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	MFACode  string `json:"mfa_code,omitempty"`
	// Org 可选:调用方所属组织 id。多租户下(username 仅在组织内唯一)前端据此选租户;
	// 缺省回落到默认 org,保持单租户既有行为。取值只用于按 (org,username) 精确定位账户,
	// 指定了不存在的组合与"用户不存在"走同一条 401 路径,不构成新的枚举预言机。
	Org string `json:"org"`
}

// loginResponse 是登录成功的响应体。ExpiresAt 为 RFC3339,客户端据此决定何时刷新。
type loginResponse struct {
	Token              string `json:"token"`
	ExpiresAt          string `json:"expires_at"`
	Role               string `json:"role"`
	MustChangePassword bool   `json:"must_change_password"`
	SessionID          string `json:"session_id"`
	CSRFToken          string `json:"csrf_token,omitempty"`
}

// login 处理 POST /api/v1/auth/login:校验凭据并签发 JWT。所有失败路径都返回统一
// 的 401 "invalid credentials",不区分"用户不存在"与"口令错误",避免用户枚举。
func (h *LoginHandler) login(w http.ResponseWriter, r *http.Request) {
	// 登录是无需 Authorization 的公开入口。只接受明确的 JSON 媒体类型，令浏览器
	// 跨源调用必须先走 CORS 预检；缺失、重复或 text/plain 均不得消耗准入、Store/KDF。
	if !validSingleJSONContentType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if !hasNoContentEncoding(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "content encoding is not supported")
		return
	}
	// 公开凭据入口只接受单一、完整、无重复/未知字段且原始 UTF-8 合法的对象。
	req, ok := decodeLoginRequest(w, r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !storage.ValidLoginUsername(req.Username) || len(req.Password) == 0 ||
		len(req.Password) > maxLoginTextBytes || !utf8.ValidString(req.Password) ||
		len(req.MFACode) > 64 || !utf8.ValidString(req.MFACode) {
		writeErr(w, http.StatusBadRequest, "username and password are required")
		return
	}

	// 组织 UUID 允许标准表示中的大写十六进制，但在 Store 与 JWT 前冻结为
	// 数据库 UUID::text 的小写形式；非标准 PostgreSQL 扩展载体固定 400。
	orgID := strings.TrimSpace(req.Org)
	if orgID == "" {
		orgID = storage.DefaultOrgID
	} else {
		var valid bool
		orgID, valid = storage.NormalizeLoginOrgID(orgID)
		if !valid {
			writeErr(w, http.StatusBadRequest, "invalid org")
			return
		}
	}

	// 不为公开入口排无界队列。门位于任何 Store/KDF 前，饱和请求不触达
	// 账户数据或 Argon2，也不把 username/org/来源地址写入诊断。
	release, admitted := h.admission.tryAcquire()
	if !admitted {
		w.Header().Set("Retry-After", loginRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "login temporarily unavailable")
		return
	}
	defer release()
	// 只有真正取得并发槽的请求才消费持续速率 token；槽位满载不能白白烧掉
	// 后续预算。一旦获准则不按成功/失败/取消退款，避免结果侧信道与免费重试。
	if !h.rate.allow() {
		w.Header().Set("Retry-After", loginRetryAfterSeconds)
		writeErr(w, http.StatusTooManyRequests, "login temporarily unavailable")
		return
	}

	// 组织作用域:缺省(单租户/未指定)落默认组织;前端传了 org 则按该租户查账户。
	// 账户按 (org,username) 精确定位,不存在的组合与"用户不存在"共用同一 401 路径。
	user, err := callAPIDependency(func() (storage.UserRow, error) {
		return h.users.UserByUsername(r.Context(), orgID, req.Username)
	})
	if err != nil {
		if isAPIError(err, storage.ErrNotFound) {
			// 用户不存在时,仍消耗一次与校验相当的 CPU(哈希一遍口令),把
			// "存在/不存在"的响应时延拉平,削弱基于计时的用户名枚举。
			_, _ = callLoginHash(h.passwords, req.Password)
			writeErr(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		logAPIFailure(h.log, apiFailureLookupUser)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := storage.ValidateLoginAccount(user, orgID); err != nil {
		logAPIFailure(h.log, apiFailureLookupUser)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}

	ok, verr := callLoginVerify(h.passwords, user.PasswordHash, req.Password)
	if verr != nil || !ok || !user.IsActive {
		// 口令不符、哈希损坏或账户停用一律 401(停用账户不透露"口令正确")。
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	loginMethod := storage.LoginMethodPassword
	if user.MFAEnabled {
		if h.mfaStore == nil || h.mfa == nil {
			logAPIFailure(h.log, apiFailureMFALogin)
			writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
		if strings.TrimSpace(req.MFACode) == "" {
			writeErr(w, http.StatusPreconditionRequired, "multi-factor authentication required")
			return
		}
		proof, valid, proofErr := buildMFAProof(r.Context(), h.mfaStore, h.mfa, user, req.MFACode)
		if proofErr != nil {
			logAPIFailure(h.log, apiFailureMFALogin)
			writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
		if !valid {
			writeErr(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		proofErr = callAPIDependencyError(func() error {
			return h.mfaStore.UseMFAProof(r.Context(), proof)
		})
		if proofErr != nil {
			if isAPIError(proofErr, storage.ErrMFAInvalidProof) || isAPIError(proofErr, storage.ErrMFAConflict) {
				writeErr(w, http.StatusUnauthorized, "invalid credentials")
				return
			}
			logAPIFailure(h.log, apiFailureMFALogin)
			writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
		if proof.UseRecovery {
			loginMethod = storage.LoginMethodPasswordRecovery
		} else {
			loginMethod = storage.LoginMethodPasswordTOTP
		}
	}

	sessionID, err := auth.NewSessionID()
	if err != nil {
		logAPIFailure(h.log, apiFailureIssueToken)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	accessTTL, ttlOK := h.issuer.SessionTTL()
	if user.MustChangePassword {
		accessTTL, ttlOK = h.issuer.PasswordChangeSessionTTL()
	}
	if !ttlOK {
		logAPIFailure(h.log, apiFailureIssueToken)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	var refreshIssue auth.RefreshIssue
	var refreshFamilyTTL time.Duration
	if !user.MustChangePassword && h.refresh != nil {
		refreshIssue, err = h.refresh.NewLoginFamily(sessionID)
		var familyOK bool
		refreshFamilyTTL, familyOK = h.refresh.FamilyTTL()
		if err != nil || !familyOK {
			logAPIFailure(h.log, apiFailureIssueToken)
			writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
	}
	if h.sessions == nil {
		logAPIFailure(h.log, apiFailureRecordLogin)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	sessionKind := storage.LoginSessionFull
	if user.MustChangePassword {
		sessionKind = storage.LoginSessionPasswordChange
	}
	var refreshStore *storage.RefreshSessionIssue
	if refreshIssue.Token != "" {
		refreshStore = &storage.RefreshSessionIssue{Generation: refreshIssue.Parsed.Generation,
			CurrentHash: refreshIssue.Digest, CSRFHash: refreshIssue.CSRFDigest,
			KeyIdentity: refreshIssue.KeyIdentity, FamilyTTL: refreshFamilyTTL}
	}
	result, err := callAPIDependency(func() (storage.LoginSessionResult, error) {
		return h.sessions.CreateLoginSession(r.Context(), storage.LoginSessionInput{
			LoginHistoryInput: storage.LoginHistoryInput{
				OrgID: user.OrgID, UserID: user.ID, ExpectedAuthVersion: user.AuthVersion,
				Method: loginMethod, SessionKind: sessionKind,
			}, SessionID: sessionID, AccessTTL: accessTTL, Refresh: refreshStore,
		})
	})
	refreshExpected := refreshIssue.Token != ""
	if err != nil || !storage.ValidLoginSessionResult(result) ||
		result.History.Method != loginMethod || result.History.SessionKind != sessionKind ||
		result.History.OrgID != user.OrgID || result.History.UserID != user.ID ||
		result.Session.ID != sessionID || result.Session.OrgID != user.OrgID ||
		result.Session.UserID != user.ID || result.Session.SessionKind != sessionKind ||
		result.Session.AuthMethod != loginMethod ||
		refreshExpected != !result.RefreshExpiresAt.IsZero() {
		logAPIFailure(h.log, apiFailureRecordLogin)
		writeErr(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	token, exp, err := callAPIDependency2(func() (string, time.Time, error) {
		if user.MustChangePassword {
			return h.issuer.IssuePasswordChangeSessionUntil(user.ID, user.OrgID, user.Role,
				user.AuthVersion, sessionID, result.Session.CreatedAt, result.Session.ExpiresAt)
		}
		return h.issuer.IssueSessionUntil(user.ID, user.OrgID, user.Role, user.AuthVersion,
			sessionID, result.Session.CreatedAt, result.Session.ExpiresAt)
	})
	response := loginResponse{Token: token, ExpiresAt: exp.UTC().Format(time.RFC3339),
		Role: user.Role, MustChangePassword: user.MustChangePassword, SessionID: sessionID}
	if refreshExpected {
		response.CSRFToken = refreshIssue.CSRFToken
	}
	if err != nil || !exp.Equal(result.Session.ExpiresAt) || !validLoginResponse(response) {
		logAPIFailure(h.log, apiFailureIssueToken)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Freeze the complete JSON before setting the refresh cookie. An encoding
	// failure must not leave a long-lived browser credential on a non-success response.
	body, encoded := encodeLoginResponseJSON(response, maxLoginResponseBytes)
	if !encoded {
		logAPIFailure(h.log, apiFailureIssueToken)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if refreshIssue.Token != "" {
		h.refresh.SetLoginCookie(w, refreshIssue.Token, result.RefreshExpiresAt)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeEncodedLoginResponse(w, body)
}

// decodeLoginRequest 逐个读取顶层字段，避免 encoding/json 对重复键默认采用
// last-key-wins。对象外形、字段类型、未知键、null、尾随文档与原始 UTF-8 任一
// 不满足都在 admission/Store/KDF 前固定失败。
func decodeLoginRequest(w http.ResponseWriter, r *http.Request) (loginRequest, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes))
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) {
		return loginRequest{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return loginRequest{}, false
	}
	var req loginRequest
	seen := make(map[string]struct{}, 4)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return loginRequest{}, false
		}
		key, ok := keyToken.(string)
		if !ok {
			return loginRequest{}, false
		}
		if _, duplicate := seen[key]; duplicate {
			return loginRequest{}, false
		}
		seen[key] = struct{}{}
		var value *string
		switch key {
		case "username":
			err = decoder.Decode(&value)
			if value != nil {
				req.Username = *value
			}
		case "password":
			err = decoder.Decode(&value)
			if value != nil {
				req.Password = *value
			}
		case "org":
			err = decoder.Decode(&value)
			if value != nil {
				req.Org = *value
			}
		case "mfa_code":
			err = decoder.Decode(&value)
			if value != nil {
				req.MFACode = *value
			}
		default:
			return loginRequest{}, false
		}
		if err != nil || value == nil {
			return loginRequest{}, false
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return loginRequest{}, false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return loginRequest{}, false
	}
	_, hasUsername := seen["username"]
	_, hasPassword := seen["password"]
	return req, hasUsername && hasPassword
}

func validLoginResponse(response loginResponse) bool {
	if response.Token == "" || len(response.Token) > auth.MaxJWTTokenBytes ||
		!utf8.ValidString(response.Token) || auth.RoleRank(response.Role) == 0 ||
		!storage.ValidLoginUUID(response.SessionID) {
		return false
	}
	if response.CSRFToken != "" && (len(response.CSRFToken) != 43 || !utf8.ValidString(response.CSRFToken)) {
		return false
	}
	_, err := time.Parse(time.RFC3339, response.ExpiresAt)
	return err == nil
}

type loginJSONBuffer struct {
	bytes.Buffer
	max int
}

func (b *loginJSONBuffer) Write(p []byte) (int, error) {
	if b.max < b.Len() || len(p) > b.max-b.Len() {
		return 0, errLoginResponseLarge
	}
	return b.Buffer.Write(p)
}

func writeLoginResponseJSON(w http.ResponseWriter, response loginResponse, maxBytes int) bool {
	body, ok := encodeLoginResponseJSON(response, maxBytes)
	if !ok {
		return false
	}
	writeEncodedLoginResponse(w, body)
	return true
}

func writeEncodedLoginResponse(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
