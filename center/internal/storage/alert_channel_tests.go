package storage

import (
	"context"
	"errors"
	"time"
)

const (
	AlertChannelTestQueued         = "queued"
	AlertChannelTestRunning        = "running"
	AlertChannelTestSucceeded      = "succeeded"
	AlertChannelTestUnknown        = "unknown"
	AlertChannelTestUnavailable    = "unavailable"
	AlertChannelTestStale          = "stale"
	MaxAlertChannelTestExpiryBatch = 256
)

var (
	ErrAlertChannelTestConflict          = errors.New("alert channel test request conflict")
	ErrAlertChannelTestNotFound          = errors.New("alert channel test request not found")
	ErrAlertChannelTestActorUnauthorized = errors.New("alert channel test actor unauthorized")
	ErrInvalidAlertChannelTestResult     = errors.New("invalid alert channel test result")
)

// AlertChannelTest 是 API 与 Worker 共享的无密钥连接测试投影。它刻意不包含策略名称、
// URL、chat_id、消息正文、provider 响应或错误正文。
type AlertChannelTest struct {
	OrgID         string     `json:"-"`
	RequestID     string     `json:"request_id"`
	Kind          string     `json:"kind"`
	TestedVersion int64      `json:"tested_version"`
	Status        string     `json:"status"`
	RequestedAt   time.Time  `json:"requested_at"`
	ClaimedAt     *time.Time `json:"claimed_at"`
	CompletedAt   *time.Time `json:"completed_at"`
}

type AlertChannelTestInput struct {
	RequestID       string
	Kind            string
	ExpectedVersion int64
}

// AlertChannelTestAPIStore 只允许 API 创建和按“组织+路径通道+请求 ID”回读自身租户的最小结果。
// M4.506a 起 API 只经 AlertChannelTestKindReader 回读；仅按 request_id 的旧入口已于 M4.510a 删除。
type AlertChannelTestAPIStore interface {
	CreateAlertChannelTest(ctx context.Context, orgID, actorUserID string, in AlertChannelTestInput) (AlertChannelTest, error)
	AlertChannelTestKindReader
}

// AlertChannelTestKindReader 按路径通道精确回读测试请求（M4.507a）。kind 进入 SQL 谓词：
// 不存在、跨组织与同组织其它通道的 request_id 统一返回 ErrAlertChannelTestNotFound，
// 既不再因成功值 kind 复检失败而 500，也不形成跨组织或跨通道的存在性预言机。
type AlertChannelTestKindReader interface {
	GetAlertChannelTestForKind(ctx context.Context, orgID, actorUserID, kind, requestID string) (AlertChannelTest, error)
}

// AlertChannelTestWorkerStore 是 Worker 的一次性认领面。Claim 返回 claimed=false 时
// 表示当前没有可外发请求；过期 running 会在认领事务中收敛为 unknown，但从不重发。
type AlertChannelTestWorkerStore interface {
	ClaimAlertChannelTest(ctx context.Context) (test AlertChannelTest, claimed bool, err error)
	CompleteAlertChannelTest(ctx context.Context, requestID, status string) error
}
