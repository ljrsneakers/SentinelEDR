package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// defaultTTL 是未显式指定或指定了非法(<=0)有效期时的默认签发 TTL。
	// 访问令牌刻意取短(15 分钟):被窃取后的暴露窗口小,长期会话应由单独的
	// 刷新令牌机制承载,而不是把访问令牌签得很长。
	defaultTTL = 15 * time.Minute
	// passwordChangeTTL caps the lifetime of a temporary-password session even
	// when an operator configures a much longer ordinary access-token TTL.
	passwordChangeTTL = 15 * time.Minute

	SessionPurpose        = "session"
	PasswordChangePurpose = "password_change"

	// minSecretLen 是 HS256 密钥的最小字节数。HS256 是 HMAC-SHA256,其安全
	// 强度不超过密钥熵;短于 256 位(32 字节)的密钥会削弱抗爆破能力,故直接
	// 拒绝,避免弱配置悄悄上线。
	minSecretLen = 32
	maxIssuerLen = 64

	// MaxJWTTokenBytes 与登录成功值边界共用：生产签发的 token 不得超过 4 KiB，
	// Verify 也必须在 JSON/base64 解析前拒绝更大的不可信 Bearer 输入。
	MaxJWTTokenBytes = 4 << 10
	jwtKeyIDDomain   = "sentineledr-jwt-signing-key-id-v1"
)

// ErrInvalidToken 是所有校验失败(输入超限、签名错误、过期、issuer/算法/claims
// 不符等)对外暴露的统一哨兵错误。底层 parser 原因和 claims 原值不得进入返回值或日志。
var ErrInvalidToken = errors.New("auth: token 无效")

var errInvalidClaims = errors.New("auth: claims 无效")

// Claims carries the signed principal plus the current database authorization
// version. Password-change sessions have an explicit, non-default purpose and
// can never be interpreted as ordinary RBAC sessions.
type Claims struct {
	UserID             string `json:"uid"`
	OrgID              string `json:"org"`
	Role               string `json:"role"`
	AuthVersion        int64  `json:"av"`
	Purpose            string `json:"purpose,omitempty"`
	MustChangePassword bool   `json:"mcp,omitempty"`
	SessionID          string `json:"sid"`
	jwt.RegisteredClaims
}

type jwtSigningKey struct {
	secret []byte
	id     string
}

// Issuer 按 active 与可选 previous 两把固定密钥、TTL 与 issuer 名签发并校验
// token。新 token 只由 active 签发；previous 仅用于滚动窗口验签。构造后不可变，
// 可安全并发使用。
type Issuer struct {
	keys   []jwtSigningKey
	ttl    time.Duration
	issuer string
}

// NewIssuer 构造签发器。active/previous 密钥过短(<32 字节)、重复或超过两把
// 均直接返回 error，避免弱配置或无界 keyring 上线；ttl<=0 回退为 defaultTTL。
// 所有密钥都会被复制一份保存，以防调用方后续改动底层数组而影响签名/校验。
func NewIssuer(secret []byte, ttl time.Duration, issuer string, previous ...[]byte) (*Issuer, error) {
	if len(previous) > 1 {
		return nil, errors.New("auth: JWT keyring 无效")
	}
	if len(secret) < minSecretLen {
		return nil, fmt.Errorf("auth: JWT 密钥至少需 %d 字节,当前仅 %d", minSecretLen, len(secret))
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if !validIssuer(issuer) {
		return nil, errors.New("auth: JWT issuer 无效")
	}
	keys := []jwtSigningKey{newJWTSigningKey(secret)}
	if len(previous) == 1 {
		if len(previous[0]) < minSecretLen || hmac.Equal(secret, previous[0]) {
			return nil, errors.New("auth: JWT previous 密钥无效")
		}
		keys = append(keys, newJWTSigningKey(previous[0]))
	}
	return &Issuer{keys: keys, ttl: ttl, issuer: issuer}, nil
}

func newJWTSigningKey(secret []byte) jwtSigningKey {
	frozen := append([]byte(nil), secret...)
	mac := hmac.New(sha256.New, frozen)
	_, _ = mac.Write([]byte(jwtKeyIDDomain))
	return jwtSigningKey{secret: frozen, id: base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}
}

func validIssuer(value string) bool {
	if value == "" || len(value) > maxIssuerLen || !utf8.ValidString(value) ||
		value != strings.TrimSpace(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Issue 先要求 user/org 为规范小写 UUID、role 为四态词表且授权版本为正数，再用 HS256 签发一枚
// token,返回其字符串形式与精确的过期时间(便于上层
// 设置 Cookie MaxAge 或返回给前端做续期调度)。Subject 取 userID,并显式设置
// IssuedAt/NotBefore/ExpiresAt/Issuer,使 token 自带完整的时间与来源约束。
func (i *Issuer) Issue(userID, orgID, role string, authVersion int64) (token string, expiresAt time.Time, err error) {
	sessionID, err := NewSessionID()
	if err != nil {
		return "", time.Time{}, errInvalidClaims
	}
	return i.IssueSession(userID, orgID, role, authVersion, sessionID)
}

func (i *Issuer) IssueSession(userID, orgID, role string, authVersion int64, sessionID string) (token string, expiresAt time.Time, err error) {
	// JWT NumericDate is second-precision. Freeze the returned expiry to the
	// same precision before it crosses the PostgreSQL session-ledger boundary;
	// otherwise a nanosecond-only representation difference can reject a
	// successfully committed login.
	return i.issueAt(userID, orgID, role, authVersion, sessionID, SessionPurpose, false,
		i.ttl, time.Now().UTC().Truncate(time.Second))
}

// IssueSessionAt lets the refresh transaction freeze one access expiry before
// rotating the family, then sign the JWT with the exact same timestamp after
// the database commit. It is deliberately limited to ordinary full sessions.
func (i *Issuer) IssueSessionAt(userID, orgID, role string, authVersion int64, sessionID string,
	issuedAt time.Time) (token string, expiresAt time.Time, err error) {
	return i.issueAt(userID, orgID, role, authVersion, sessionID, SessionPurpose, false, i.ttl, issuedAt)
}

// IssueSessionUntil signs a refresh-issued access token with the expiry already
// committed by the session transaction. The expiry may shorten, but never
// extend, the configured access TTL (for example near refresh-family expiry).
func (i *Issuer) IssueSessionUntil(userID, orgID, role string, authVersion int64, sessionID string,
	issuedAt, expiresAt time.Time) (string, time.Time, error) {
	if i == nil || issuedAt.IsZero() || !expiresAt.After(issuedAt) || expiresAt.After(issuedAt.Add(i.ttl)) {
		return "", time.Time{}, errInvalidClaims
	}
	return i.issueAt(userID, orgID, role, authVersion, sessionID, SessionPurpose, false,
		expiresAt.Sub(issuedAt), issuedAt)
}

func (i *Issuer) SessionExpiresAt(issuedAt time.Time) (time.Time, bool) {
	if i == nil || issuedAt.IsZero() {
		return time.Time{}, false
	}
	expiresAt := issuedAt.Add(i.ttl)
	return expiresAt, expiresAt.After(issuedAt)
}

// SessionTTL exposes only the already-validated access lifetime so the
// refresh Store can apply it to a PostgreSQL-authoritative issuance time.
func (i *Issuer) SessionTTL() (time.Duration, bool) {
	if i == nil || i.ttl <= 0 {
		return 0, false
	}
	return i.ttl, true
}

// PasswordChangeSessionTTL只暴露purpose隔离会话的相对寿命，不允许API时钟把它
// 转换成绝对授权事实。
func (i *Issuer) PasswordChangeSessionTTL() (time.Duration, bool) {
	if i == nil || i.ttl <= 0 {
		return 0, false
	}
	ttl := i.ttl
	if ttl > passwordChangeTTL {
		ttl = passwordChangeTTL
	}
	return ttl, ttl > 0
}

// IssuePasswordChange creates a short-lived purpose-isolated token. It carries
// the real role only so VerifySession can prove the same database identity; the
// normal resource guard rejects its purpose before RBAC handlers execute.
func (i *Issuer) IssuePasswordChange(userID, orgID, role string, authVersion int64) (token string, expiresAt time.Time, err error) {
	sessionID, err := NewSessionID()
	if err != nil {
		return "", time.Time{}, errInvalidClaims
	}
	return i.IssuePasswordChangeSession(userID, orgID, role, authVersion, sessionID)
}

func (i *Issuer) IssuePasswordChangeSession(userID, orgID, role string, authVersion int64, sessionID string) (token string, expiresAt time.Time, err error) {
	ttl, ok := i.PasswordChangeSessionTTL()
	if !ok {
		return "", time.Time{}, errInvalidClaims
	}
	return i.issueAt(userID, orgID, role, authVersion, sessionID, PasswordChangePurpose, true,
		ttl, time.Now().UTC().Truncate(time.Second))
}

// IssuePasswordChangeSessionUntil按PostgreSQL已提交的权威签发时刻与过期时刻，
// 签发purpose隔离的首次登录JWT。
func (i *Issuer) IssuePasswordChangeSessionUntil(userID, orgID, role string, authVersion int64,
	sessionID string, issuedAt, expiresAt time.Time) (string, time.Time, error) {
	ttl, ok := i.PasswordChangeSessionTTL()
	if !ok || issuedAt.IsZero() || !expiresAt.After(issuedAt) || expiresAt.After(issuedAt.Add(ttl)) {
		return "", time.Time{}, errInvalidClaims
	}
	return i.issueAt(userID, orgID, role, authVersion, sessionID, PasswordChangePurpose, true,
		expiresAt.Sub(issuedAt), issuedAt)
}

func (i *Issuer) issueAt(userID, orgID, role string, authVersion int64, sessionID, purpose string,
	mustChange bool, ttl time.Duration, now time.Time) (token string, expiresAt time.Time, err error) {
	if i == nil || len(i.keys) == 0 ||
		!validPrincipalClaims(userID, orgID, role, userID, sessionID, authVersion, purpose, mustChange) {
		return "", time.Time{}, errInvalidClaims
	}
	if now.IsZero() {
		return "", time.Time{}, errInvalidClaims
	}
	expiresAt = now.Add(ttl)
	claims := Claims{
		UserID:             userID,
		OrgID:              orgID,
		Role:               role,
		AuthVersion:        authVersion,
		Purpose:            purpose,
		MustChangePassword: mustChange,
		SessionID:          sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.issuer,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	unsigned := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	unsigned.Header["kid"] = i.keys[0].id
	signed, err := unsigned.SignedString(i.keys[0].secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("auth: 签名 token 失败: %w", err)
	}
	return signed, expiresAt, nil
}

// Verify 解析并校验 token,成功时返回其 Claims。
//
// 安全要点 —— 显式抵御算法混淆(alg confusion)攻击:JWT 头部的 alg 由不可信
// 的 token 携带,若校验方"照着 alg 选算法",攻击者可把 alg 篡改为 none(声称
// 无需签名),或从 RS256 换成 HS256、再用公开的 RSA 公钥当作 HMAC 密钥来伪造
// 签名。为此在 keyfunc 中断言签名方法必须是 *jwt.SigningMethodHMAC,并叠加
// WithValidMethods 白名单(仅 HS256)双重设防;二者任一不满足都判为无效。
//
// 同时要求 issuer 匹配(WithIssuer)、要求存在并校验过期时间
// (WithExpirationRequired)。解析前先限制 token 为 4 KiB；成功验签后再要求 uid/org
// 为规范小写 UUID、role 为四态词表且 sub==uid。所有失败都归一化为 ErrInvalidToken。
func (i *Issuer) Verify(tokenString string) (*Claims, error) {
	return i.parseToken(tokenString, false)
}

// verifyForSession只校验签名、固定算法/issuer、身份与时态形状，不读取API进程
// 时钟。它只能与SessionVerifier配对使用，由同一次数据库查询决定nbf/exp当前有效性。
func (i *Issuer) verifyForSession(tokenString string) (*Claims, error) {
	return i.parseToken(tokenString, true)
}

func (i *Issuer) parseToken(tokenString string, deferTimeValidation bool) (*Claims, error) {
	if i == nil || len(i.keys) == 0 || len(tokenString) == 0 || len(tokenString) > MaxJWTTokenBytes {
		return nil, ErrInvalidToken
	}
	var verified *Claims
	for keyIndex := range i.keys {
		candidate, ok := i.parseTokenWithKey(tokenString, deferTimeValidation, i.keys[keyIndex])
		if !ok {
			continue
		}
		if verified != nil {
			return nil, ErrInvalidToken
		}
		verified = candidate
	}
	if verified == nil {
		return nil, ErrInvalidToken
	}
	return verified, nil
}

func (i *Issuer) parseTokenWithKey(tokenString string, deferTimeValidation bool,
	key jwtSigningKey) (*Claims, bool) {
	claims := &Claims{}
	options := []jwt.ParserOption{jwt.WithValidMethods([]string{"HS256"})}
	if deferTimeValidation {
		options = append(options, jwt.WithoutClaimsValidation())
	} else {
		options = append(options, jwt.WithIssuer(i.issuer), jwt.WithExpirationRequired())
	}
	token, err := jwt.ParseWithClaims(tokenString, claims,
		func(t *jwt.Token) (interface{}, error) {
			if t.Method != jwt.SigningMethodHS256 {
				return nil, ErrInvalidToken
			}
			if rawID, exists := t.Header["kid"]; exists {
				keyID, ok := rawID.(string)
				if !ok || keyID == "" || keyID != key.id {
					return nil, ErrInvalidToken
				}
			}
			return key.secret, nil
		},
		options...,
	)
	if err != nil {
		// Parser 错误可能受不可信 token 字节影响；认证边界只返回固定类别，
		// 不把底层正文或 claims 值交给日志/调用方。
		return nil, false
	}
	if token == nil || !token.Valid || claims.Issuer != i.issuer ||
		!validPrincipalClaims(claims.UserID, claims.OrgID, claims.Role, claims.Subject, claims.SessionID,
			claims.AuthVersion, claims.Purpose, claims.MustChangePassword) {
		return nil, false
	}
	if deferTimeValidation {
		if claims.IssuedAt == nil || claims.NotBefore == nil || claims.ExpiresAt == nil {
			return nil, false
		}
		times := SessionIdentity{IssuedAt: claims.IssuedAt.UTC(),
			NotBefore: claims.NotBefore.UTC(), ExpiresAt: claims.ExpiresAt.UTC()}
		if !ValidSessionIdentityTimes(times) {
			return nil, false
		}
		claims.IssuedAt.Time, claims.NotBefore.Time, claims.ExpiresAt.Time =
			times.IssuedAt, times.NotBefore, times.ExpiresAt
		if !i.validSessionClaimLifetime(claims) {
			return nil, false
		}
	}
	return claims, true
}

// validSessionClaimLifetime补回WithoutClaimsValidation刻意跳过的签发器寿命上限。
// 刷新签发允许缩短令牌，但任何已签名输入都不能把普通或临时改密会话扩展到
// 当前Issuer允许的窗口之外。
func (i *Issuer) validSessionClaimLifetime(claims *Claims) bool {
	if i == nil || claims == nil || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return false
	}
	maxTTL := i.ttl
	if claims.MustChangePassword {
		if maxTTL > passwordChangeTTL {
			maxTTL = passwordChangeTTL
		}
	}
	if maxTTL <= 0 || !claims.ExpiresAt.After(claims.IssuedAt.Time) {
		return false
	}
	maxExpiresAt := claims.IssuedAt.Add(maxTTL)
	return maxExpiresAt.After(claims.IssuedAt.Time) && !claims.ExpiresAt.After(maxExpiresAt)
}

func validPrincipalClaims(userID, orgID, role, subject, sessionID string, authVersion int64, purpose string, mustChange bool) bool {
	purposeOK := (!mustChange && (purpose == "" || purpose == SessionPurpose)) ||
		(mustChange && purpose == PasswordChangePurpose)
	return validCanonicalClaimUUID(userID) && validCanonicalClaimUUID(orgID) && validCanonicalClaimUUID(sessionID) && purposeOK &&
		RoleRank(role) > 0 && subject == userID && authVersion > 0 && authVersion <= 9007199254740991
}

func NewSessionID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

func validCanonicalClaimUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index := 0; index < len(value); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if (value[index] < '0' || value[index] > '9') && (value[index] < 'a' || value[index] > 'f') {
			return false
		}
	}
	return true
}
