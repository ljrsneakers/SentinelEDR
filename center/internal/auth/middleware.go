package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// contextKey 是本包私有的 context key 类型。用未导出类型而非裸 string,可保证
// 不与其它包写入 context 的键发生碰撞 —— 外部无法构造同一个键。
type contextKey int

const claimsContextKey contextKey = iota

// ErrSessionInvalid is returned by a SessionVerifier when the signed principal
// no longer matches the current account authorization facts.
var ErrSessionInvalid = errors.New("auth: session invalid")

// SessionIdentity is the exact signed identity that must still match the
// database before a protected request can proceed.
type SessionIdentity struct {
	UserID             string
	OrgID              string
	Role               string
	AuthVersion        int64
	MustChangePassword bool
	SessionID          string
	IssuedAt           time.Time
	NotBefore          time.Time
	ExpiresAt          time.Time
}

// ValidSessionIdentityTimes验证已签名JWT进入数据库边界前的时态形状。
// 它只验证确定性关系，不读取进程时钟；当前是否有效必须由共享数据库时钟决定。
func ValidSessionIdentityTimes(identity SessionIdentity) bool {
	if identity.IssuedAt.IsZero() || identity.NotBefore.IsZero() || identity.ExpiresAt.IsZero() ||
		identity.IssuedAt.Unix() < 0 || identity.NotBefore.Unix() < 0 || identity.ExpiresAt.Unix() < 0 ||
		identity.IssuedAt.Location() != time.UTC || identity.NotBefore.Location() != time.UTC ||
		identity.ExpiresAt.Location() != time.UTC ||
		identity.IssuedAt.Nanosecond() != 0 || identity.NotBefore.Nanosecond() != 0 ||
		identity.ExpiresAt.Nanosecond() != 0 || !identity.IssuedAt.Equal(identity.NotBefore) ||
		!identity.ExpiresAt.After(identity.NotBefore) {
		return false
	}
	for _, value := range []time.Time{identity.IssuedAt, identity.NotBefore, identity.ExpiresAt} {
		if _, err := value.MarshalJSON(); err != nil {
			return false
		}
	}
	return true
}

// SessionVerifier is deliberately narrow so authentication can fail closed on
// current account state without importing the storage package.
type SessionVerifier interface {
	VerifySession(ctx context.Context, identity SessionIdentity) error
}

// ClaimsFrom 从请求 context 取出经 Middleware 注入的 *Claims。第二个返回值为
// false 表示当前请求未通过认证(或未经过 Middleware),调用方据此判断。
func ClaimsFrom(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsContextKey).(*Claims)
	return c, ok && c != nil
}

// Middleware 返回一个认证中间件:从 Authorization: Bearer <token> 提取并校验
// token,成功则把 *Claims 注入 context 后放行,失败一律以 401 终止。
//
// 只负责"证明你是谁"(authentication),不做角色判定;角色授权交给
// RequireRole,以便按路由灵活组合。
func Middleware(iss *Issuer) func(http.Handler) http.Handler {
	return middleware(iss, nil)
}

// SessionMiddleware verifies the signed token and then proves that its role and
// authorization version still match an active, undeleted database account.
// Dependency failures are 503; a missing/mismatched account is 401.
func SessionMiddleware(iss *Issuer, verifier SessionVerifier) func(http.Handler) http.Handler {
	return middleware(iss, verifier)
}

func middleware(iss *Issuer, verifier SessionVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Authorization 不是可合并的列表字段。要求恰好一个值，避免代理、
			// 审计层和应用在重复头上采用不同的 first/last-value 语义。即使
			// 两个值完全相同也失败关闭，且必须在 JWT 解析前完成。
			authorizations := r.Header.Values("Authorization")
			if len(authorizations) != 1 {
				writeAuthError(w, http.StatusUnauthorized, "缺少或格式错误的 Authorization 头")
				return
			}
			token, ok := bearerToken(authorizations[0])
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "缺少或格式错误的 Authorization 头")
				return
			}
			var claims *Claims
			var err error
			if verifier == nil {
				claims, err = iss.Verify(token)
			} else {
				claims, err = iss.verifyForSession(token)
			}
			if err != nil {
				// 不向客户端回显具体失败原因(过期/签名/issuer 等),避免给攻击者
				// 提供预言机;细节应记入服务端日志。
				writeAuthError(w, http.StatusUnauthorized, "token 无效或已过期")
				return
			}
			if verifier != nil {
				err = callSessionVerifier(r.Context(), verifier, SessionIdentity{
					UserID: claims.UserID, OrgID: claims.OrgID, Role: claims.Role,
					AuthVersion: claims.AuthVersion, MustChangePassword: claims.MustChangePassword,
					SessionID: claims.SessionID, IssuedAt: claims.IssuedAt.Time,
					NotBefore: claims.NotBefore.Time, ExpiresAt: claims.ExpiresAt.Time,
				})
				switch err {
				case nil:
				case ErrSessionInvalid:
					writeAuthError(w, http.StatusUnauthorized, "token 无效或已过期")
					return
				default:
					writeAuthError(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
					return
				}
			}
			ctx := context.WithValue(r.Context(), claimsContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireFullSession rejects purpose-isolated temporary-password sessions.
// It must run after SessionMiddleware and before any ordinary resource/RBAC
// handler. The password-change endpoint deliberately does not use this guard.
func RequireFullSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFrom(r.Context())
		if !ok {
			writeAuthError(w, http.StatusUnauthorized, "未认证")
			return
		}
		if claims.MustChangePassword || claims.Purpose == PasswordChangePurpose {
			writeAuthError(w, http.StatusForbidden, "password change required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func callSessionVerifier(ctx context.Context, verifier SessionVerifier, identity SessionIdentity) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("auth: session verification failed")
		}
	}()
	if verifier == nil {
		return errors.New("auth: session verifier unavailable")
	}
	return verifier.VerifySession(ctx, identity)
}

// RequireRole 返回一个授权中间件:要求请求者角色至少达到 min,否则 403。
//
// 设计为链在 Middleware 之后使用 —— 它只从 context 读取 Claims,自身不解析
// token。若 context 里没有 Claims(说明未接 Middleware 或认证未通过),返回
// 401 而非 403:先分清"未认证"再谈"权限不足"。
func RequireRole(min string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFrom(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "未认证")
				return
			}
			if !AtLeast(claims.Role, min) {
				writeAuthError(w, http.StatusForbidden, "权限不足")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// bearerToken 从 Authorization 头解析出 Bearer 令牌。scheme 名按 RFC 6750
// 大小写不敏感;令牌两端空白被裁剪,空令牌视为格式错误。
func bearerToken(header string) (string, bool) {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}

// writeAuthError 写出极简 JSON 错误体 {"error":"..."} 与对应状态码。此处不复用
// api 包的 helper —— auth 是底层包,反向依赖 api 会形成 import 环,故自带实现。
func writeAuthError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
