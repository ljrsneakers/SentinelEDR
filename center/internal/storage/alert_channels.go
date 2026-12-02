package storage

import (
	"context"
	"errors"
	"time"
)

const (
	AlertChannelTelegram               = "telegram"
	AlertChannelWebhook                = "webhook"
	AlertChannelEmail                  = "email"
	MaxAlertPolicyVersion        int64 = 2147483647
	MaxAlertCredentialCiphertext       = 16 << 10
	MaxAlertCredentialNonceBytes       = 32
)

var (
	ErrAlertChannelPolicyVersionConflict       = errors.New("alert channel policy version conflict")
	ErrAlertChannelPolicyActorUnauthorized     = errors.New("alert channel policy actor unauthorized")
	ErrAlertChannelCredentialVersionConflict   = errors.New("alert channel credential version conflict")
	ErrAlertChannelCredentialActorUnauthorized = errors.New("alert channel credential actor unauthorized")
	ErrInvalidAlertChannelCredentialResult     = errors.New("invalid alert channel credential result")
)

// AlertChannelPolicy 是控制台可见的租户告警路由策略。它只描述启停与最低严重度，
// 不包含 token、chat_id 或其它敏感配置。
type AlertChannelPolicy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	MinSeverity string    `json:"min_severity"`
	Enabled     bool      `json:"enabled"`
	Version     int64     `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AlertChannelPolicyInput 是控制台策略的可写字段。Kind 来自受限路径参数，
// 调用方必须先完成白名单校验。
type AlertChannelPolicyInput struct {
	Name            string
	Kind            string
	MinSeverity     string
	Enabled         bool
	ExpectedVersion int64
}

// AlertPolicyDecision 是 Worker 热路径需要的最小投影。Configured=false 表示租户尚未
// 创建控制台策略，此时必须保留原有环境变量行为，兼容平滑升级。
type AlertPolicyDecision struct {
	Configured  bool
	Enabled     bool
	MinSeverity string
}

// AlertPolicyReader 是 Worker 的只读决策面，单独拆出以避免分析链依赖控制台写接口。
type AlertPolicyReader interface {
	GetAlertPolicyDecision(ctx context.Context, orgID, kind string) (AlertPolicyDecision, error)
}

// AlertChannelPolicyStore 是 API 的策略读写接口。控制台只读写
// managed_by_console=true 的无密钥策略行。
type AlertChannelPolicyStore interface {
	AlertPolicyReader
	ListAlertChannelPolicies(ctx context.Context, orgID string) ([]AlertChannelPolicy, error)
	UpsertAlertChannelPolicy(ctx context.Context, orgID, actorUserID string, in AlertChannelPolicyInput) (AlertChannelPolicy, error)
}

// AlertChannelCredential 是只在存储层与加解密服务间流动的密文投影。管理 API
// 必须使用独立的安全状态类型，不能序列化 Ciphertext/Nonce。
type AlertChannelCredential struct {
	OrgID      string
	Kind       string
	Managed    bool
	Ciphertext []byte
	Nonce      []byte
	Version    int64
	UpdatedAt  time.Time
}

type AlertChannelCredentialWrite struct {
	OrgID           string
	Kind            string
	Ciphertext      []byte
	Nonce           []byte
	ActorUserID     string
	ExpectedVersion int64
}

type AlertChannelCredentialStore interface {
	// version=0 返回当前版本；version>0 只返回精确版本，用于冻结连接测试语义。
	GetAlertChannelCredential(ctx context.Context, orgID, kind string, version int64) (AlertChannelCredential, error)
	UpdateAlertChannelCredential(ctx context.Context, in AlertChannelCredentialWrite) (AlertChannelCredential, error)
}
