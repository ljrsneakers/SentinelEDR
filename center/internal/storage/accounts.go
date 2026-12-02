package storage

// 账户读取契约(登录校验所需的最小面)。与其它契约一致,保持仅标准库依赖,pgx 实现见
// accounts_postgres.go。这里只暴露"按用户名取用户"这一条读操作:密码校验、会话签发等
// 逻辑属于上层,存储层只负责取出登录判定所需的原始字段。

import (
	"context"
	"errors"
	"time"
)

// ErrAccountPasswordConflict 表示账户在读取与条件更新之间已经变化、停用或删除。
// API 只能把它映射为固定冲突结果，不得据此泄露更细账户状态。
var ErrAccountPasswordConflict = errors.New("storage: account password conflict")

var (
	ErrInvalidMFAState        = errors.New("storage: invalid MFA state")
	ErrMFAConflict            = errors.New("storage: MFA account conflict")
	ErrMFAInvalidProof        = errors.New("storage: invalid MFA proof")
	ErrInvalidLoginHistory    = errors.New("storage: invalid login history")
	ErrLoginHistoryConflict   = errors.New("storage: login history account conflict")
	ErrInvalidAccountSession  = errors.New("storage: invalid account session")
	ErrAccountSessionConflict = errors.New("storage: account session conflict")
	ErrInvalidRefreshSession  = errors.New("storage: invalid refresh session")
	ErrRefreshSessionReuse    = errors.New("storage: refresh session reuse")
)

const (
	LoginHistoryCapacity   = 100
	MaxLoginHistoryLimit   = 100
	MaxLoginGeneration     = int64(9007199254740991)
	AccountSessionCapacity = 16
	MaxAccountSessionLimit = 16
	// MaxAccountSessionDisplayNameBytes 只约束用户为当前会话设置的显示备注，
	// 该值不得用作设备身份、来源或风险判断依据。
	MaxAccountSessionDisplayNameBytes = 64

	LoginMethodPassword         = "password"
	LoginMethodPasswordTOTP     = "password_totp"
	LoginMethodPasswordRecovery = "password_recovery"
	// AccountSessionAuthMethodUnknown is reserved for access-session rows that
	// predate M4.287a. New sessions must always carry a proven login method.
	AccountSessionAuthMethodUnknown = "unknown"
	LoginSessionFull                = "full"
	LoginSessionPasswordChange      = "password_change"
)

// UserRow 是登录校验所需的用户投影。Username 在 PostgreSQL 物化前限 4 KiB；
// PasswordHash 是至多 512 字节的 argon2id 摘要，超长值折叠为空串后由认证层统一
// 拒绝。ID/OrgID/Role 等成功值仍须在 Argon2/JWT 前由共享边界二次验证。
type UserRow struct {
	ID                        string
	OrgID                     string
	Username                  string
	PasswordHash              string
	Role                      string
	IsActive                  bool
	AuthVersion               int64
	MustChangePassword        bool
	MFAEnabled                bool
	MFARecoveryCodesRemaining int
	MFASecretCiphertext       []byte
	MFASecretNonce            []byte
	MFASecretKeyIdentity      []byte
	MFARecoveryKeyIdentity    []byte
}

type MFAProofInput struct {
	OrgID               string
	UserID              string
	ExpectedAuthVersion int64
	TOTPCounter         int64
	RecoveryHash        []byte
	UseRecovery         bool
}

type MFAEnrollmentInput struct {
	OrgID                string
	UserID               string
	ExpectedPasswordHash string
	ExpectedAuthVersion  int64
	Ciphertext           []byte
	Nonce                []byte
	SecretKeyIdentity    []byte
}

type MFAConfirmationInput struct {
	OrgID               string
	UserID              string
	ExpectedAuthVersion int64
	TOTPCounter         int64
	Ciphertext          []byte
	Nonce               []byte
	SecretKeyIdentity   []byte
	RecoveryHashes      [][]byte
	RecoveryKeyIdentity []byte
}

type MFACancelInput struct {
	OrgID               string
	UserID              string
	ExpectedAuthVersion int64
}

type MFADisableInput struct {
	MFAProofInput
	ExpectedPasswordHash string
}

type MFARecoveryRegenerationInput struct {
	MFAProofInput
	ExpectedPasswordHash string
	RecoveryHashes       [][]byte
	RecoveryKeyIdentity  []byte
}

type AccountMFAStore interface {
	CurrentMFAVerificationTime(ctx context.Context) (time.Time, error)
	BeginMFAEnrollment(ctx context.Context, in MFAEnrollmentInput) error
	CancelMFAEnrollment(ctx context.Context, in MFACancelInput) error
	ConfirmMFAEnrollment(ctx context.Context, in MFAConfirmationInput) (int64, error)
	UseMFAProof(ctx context.Context, in MFAProofInput) error
	DisableMFA(ctx context.Context, in MFADisableInput) (int64, error)
	RegenerateMFARecoveryCodes(ctx context.Context, in MFARecoveryRegenerationInput) (int64, error)
}

// LoginHistoryInput 是一次已经完成口令/第二因子验证、即将建立访问凭据的
// 最小审计事实。来源地址和User-Agent不在此契约中：当前双层代理没有可信客户端
// 来源边界，不能把可伪造转发头持久化为安全事实。
type LoginHistoryInput struct {
	OrgID               string
	UserID              string
	ExpectedAuthVersion int64
	Method              string
	SessionKind         string
}

type LoginHistoryEntry struct {
	OrgID       string
	UserID      string
	Generation  int64
	Method      string
	SessionKind string
	OccurredAt  time.Time
}

type AccountLoginHistoryStore interface {
	RecordSuccessfulLogin(ctx context.Context, in LoginHistoryInput) (LoginHistoryEntry, error)
	ListOwnLoginHistory(ctx context.Context, orgID, userID string, beforeGeneration int64,
		limit int) ([]LoginHistoryEntry, error)
}

// LoginSessionInput 只冻结相对时长，绝对登录时刻必须由PostgreSQL拥有。
// 会话保持有界，且不保存IP、转发头、User-Agent、主机名或浏览器标签。
type LoginSessionInput struct {
	LoginHistoryInput
	SessionID string
	AccessTTL time.Duration
	Refresh   *RefreshSessionIssue
}

type RefreshSessionIssue struct {
	Generation  int64
	CurrentHash []byte
	CSRFHash    []byte
	KeyIdentity []byte
	FamilyTTL   time.Duration
}

// LoginSessionResult 是数据库提交后的完整签发事实。API只在事务提交后签JWT；
// 签名或HTTP失败可能留下无法使用的有界会话，但不能暴露未提交凭据。
type LoginSessionResult struct {
	Session          AccountSession
	History          LoginHistoryEntry
	RefreshExpiresAt time.Time
}

type RefreshRotationInput struct {
	SessionID           string
	PresentedGeneration int64
	PresentedHash       []byte
	SuccessorHash       []byte
	CSRFHash            []byte
	KeyIdentity         []byte
	AccessTTL           time.Duration
}

const (
	RefreshDispositionRotated  = "rotated"
	RefreshDispositionReplayed = "replayed"
)

type RefreshRotationResult struct {
	OrgID              string
	UserID             string
	Role               string
	AuthVersion        int64
	MustChangePassword bool
	SessionKind        string
	Generation         int64
	Disposition        string
	IssuedAt           time.Time
	AccessExpiresAt    time.Time
	RefreshExpiresAt   time.Time
}

type AccountSession struct {
	ID          string     `json:"id"`
	OrgID       string     `json:"-"`
	UserID      string     `json:"-"`
	Generation  int64      `json:"generation"`
	SessionKind string     `json:"session_kind"`
	AuthMethod  string     `json:"auth_method"`
	DisplayName string     `json:"display_name"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

type AccountSessionStore interface {
	CreateLoginSession(ctx context.Context, in LoginSessionInput) (LoginSessionResult, error)
	ListOwnSessions(ctx context.Context, orgID, userID string, limit int) ([]AccountSession, error)
	SetOwnSessionDisplayName(ctx context.Context, orgID, userID, sessionID, displayName string) error
	RevokeOwnSession(ctx context.Context, orgID, userID, sessionID string) error
	RevokeOtherOwnSessions(ctx context.Context, orgID, userID, currentSessionID string) error
}

// AccountRefreshSessionStore isolates the browser refresh-family mutation surface
// from the ordinary account-session list/revoke contract used by tests and
// alternate stores that do not issue long-lived browser credentials.
type AccountRefreshSessionStore interface {
	RotateRefreshSession(ctx context.Context, in RefreshRotationInput, replayGrace time.Duration) (RefreshRotationResult, error)
	RevokeRefreshSession(ctx context.Context, sessionID string, csrfHash []byte) error
}

// AccountReader 是登录流程的账户只读面。
type AccountReader interface {
	// UserByUsername 按 org+用户名(大小写不敏感)查未软删的用户,供登录校验。
	// 不存在返回 ErrNotFound。
	UserByUsername(ctx context.Context, orgID, username string) (UserRow, error)
}

// AccountSecurityStore 是登录用户自助维护凭据所需的最小写面。它刻意不暴露角色、
// 启停或跨用户写能力，避免把带外 adminctl 的高权限语义带入浏览器会话。
type AccountSecurityStore interface {
	// UserByID 只读取当前 JWT 指向的未删除账户；不存在返回 ErrNotFound。
	UserByID(ctx context.Context, orgID, userID string) (UserRow, error)
	// ChangeOwnPassword 以旧摘要作并发条件更新。账户停用、删除、摘要已变化均返回
	// ErrAccountPasswordConflict，绝不静默覆盖其它已完成的密码修改。
	ChangeOwnPassword(ctx context.Context, orgID, userID, expectedHash, newHash string) error
	// RevokeOwnSessions advances only the database-owned session generation.
	// The users trigger increments auth_version exactly once; password and
	// authorization facts remain unchanged.
	RevokeOwnSessions(ctx context.Context, orgID, userID, expectedHash string, expectedAuthVersion int64) (int64, error)
}
