package storage

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidHostResponse  = errors.New("storage: invalid host response")
	ErrHostResponseConflict = errors.New("storage: host response conflict")
)

const (
	HostResponseQuarantineFile   = "quarantine_file"
	HostResponseRestoreFile      = "restore_file"
	HostResponseTerminateProcess = "terminate_process"

	HostResponsePrepared         = "prepared"
	HostResponseApproved         = "approved"
	HostResponseDelivered        = "delivered"
	HostResponseExecuting        = "executing"
	HostResponseSucceeded        = "succeeded"
	HostResponseFailed           = "failed"
	HostResponseStale            = "stale"
	HostResponseExpired          = "expired"
	HostResponseExecutionUnknown = "execution_unknown"

	MaxHostResponseApprovalTTLSeconds = 600
)

// HostResponseIdentity is an immutable candidate snapshot. It contains no
// absolute path, command line, shell, signal number, environment or free text.
type HostResponseIdentity struct {
	TargetKind   string
	RootID       string
	RelativePath string
	FileDevice   string
	FileInode    string
	FileNlink    string
	FileSize     string
	FileSHA256   string
	BootID       string
	PID          string
	StartTicks   string
	ExeDevice    string
	ExeInode     string
	UID          string
}

// HostResponseJob is the exact request ledger shared by the management and
// heartbeat boundaries. Timestamps are evidence, never authorization inputs.
type HostResponseJob struct {
	ID                   string
	OrgID                string
	ServerID             string
	AgentID              string
	SourceEventID        int64
	SourceEventCreatedAt time.Time
	WireSourceID         string
	QuarantineRequestID  string
	Action               string
	Identity             HostResponseIdentity
	Escalate             bool
	Status               string
	PreparedBy           string
	ApprovedBy           string
	CreatedAt            time.Time
	ApprovalExpiresAt    time.Time
	ApprovedAt           *time.Time
	DeliveredAt          *time.Time
	ExecutingAt          *time.Time
	CompletedAt          *time.Time
}

type HostResponsePrepare struct {
	RequestID          string
	OrgID              string
	SourceEventID      int64
	ActorUserID        string
	Action             string
	Escalate           bool
	ApprovalTTLSeconds int
}

type HostResponseApproval struct {
	OrgID           string
	RequestID       string
	ActorUserID     string
	ConfirmHostname string
}

// HostRestorePrepare creates a new, independently approved request from one
// succeeded quarantine ledger entry. The management boundary never accepts a
// path, digest or local ledger metadata from the browser.
type HostRestorePrepare struct {
	RequestID           string
	OrgID               string
	QuarantineRequestID string
	ActorUserID         string
	ApprovalTTLSeconds  int
}

// HostResponseCandidate is the non-sensitive management projection for the
// first confirmation step. It deliberately excludes the frozen path, PID and
// identity fields consumed by the execution boundary.
type HostResponseCandidate struct {
	SourceEventID int64
	ServerID      string
	AgentID       string
	Hostname      string
	ObservedAt    time.Time
	TargetKind    string
	Action        string
}

// HostResponseView is the only management status projection. The immutable
// target identity remains inside host_response_jobs and never crosses the API.
type HostResponseView struct {
	ID                string
	SourceEventID     int64
	ServerID          string
	AgentID           string
	Hostname          string
	Action            string
	Escalate          bool
	Status            string
	CreatedAt         time.Time
	ApprovalExpiresAt time.Time
	ApprovedAt        *time.Time
	DeliveredAt       *time.Time
	ExecutingAt       *time.Time
	CompletedAt       *time.Time
	SourceRequestID   string
	RestoreRequestID  string
}

type HostResponseAck struct {
	RequestID string
	Status    string
}

// HostResponseManagementStore is the API's exact capability surface. It has no
// delivery or acknowledgement method, so HTTP wiring cannot accidentally
// borrow the Agent-side state transitions.
type HostResponseManagementStore interface {
	GetHostResponseCandidate(ctx context.Context, orgID string, sourceEventID int64) (HostResponseCandidate, error)
	PrepareHostResponse(ctx context.Context, request HostResponsePrepare) (HostResponseJob, error)
	PrepareHostRestore(ctx context.Context, request HostRestorePrepare) (HostResponseJob, error)
	ApproveHostResponse(ctx context.Context, approval HostResponseApproval) (HostResponseJob, error)
	GetHostResponse(ctx context.Context, orgID, requestID string) (HostResponseView, error)
}

// HostResponseSourceEventTimeReader 是状态页“返回原始事件”链接的可选只读富化能力：
// 只返回来源事件的分区时间（与事件详情 at 精确相等），不暴露事件正文或冻结目标身份。
// 它刻意不并入 HostResponseManagementStore，API 仅在具体 Store 同时实现时才启用，
// 失败只省略链接时间，不改变账本状态读取的完成语义（M4.514a / D-44⑦）。
type HostResponseSourceEventTimeReader interface {
	GetHostResponseSourceEventTime(ctx context.Context, orgID, serverID string, sourceEventID int64) (time.Time, error)
}

// HostResponseStore intentionally stays outside the broad Store union. Ingest
// receives only Claim/Ack through its own narrower local interface.
type HostResponseStore interface {
	HostResponseManagementStore
	ClaimHostResponse(ctx context.Context, agentID string) (*HostResponseJob, error)
	AckHostResponse(ctx context.Context, agentID string, ack HostResponseAck) error
}
