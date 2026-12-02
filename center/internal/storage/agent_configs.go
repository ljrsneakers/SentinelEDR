package storage

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidAgentConfig  = errors.New("storage: invalid agent config")
	ErrAgentConfigConflict = errors.New("storage: agent config conflict")
)

const (
	MaxAgentConfigBytes    = int64(256 << 10)
	MaxAgentConfigRevision = int64(9007199254740991)
)

type AgentConfigBundle struct {
	ID        string    `json:"config_id"`
	Revision  int64     `json:"revision"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Signature string    `json:"signature"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type AgentConfigRequest struct {
	OrgID       string
	AgentID     string
	ConfigID    string
	ActorUserID string
}

type AgentConfigJob struct {
	ID           string            `json:"id"`
	AgentID      string            `json:"agent_id"`
	Bundle       AgentConfigBundle `json:"config"`
	FromRevision int64             `json:"from_revision"`
	Status       string            `json:"status"`
	ClaimEpoch   int64             `json:"claim_epoch"`
	CreatedAt    time.Time         `json:"created_at"`
	DeliveredAt  *time.Time        `json:"delivered_at,omitempty"`
	StagedAt     *time.Time        `json:"staged_at,omitempty"`
	CompletedAt  *time.Time        `json:"completed_at,omitempty"`
}

type AgentConfigAck struct {
	JobID      string
	ClaimEpoch int64
	SHA256     string
	Status     string
}

type AgentConfigStore interface {
	RegisterAgentConfig(ctx context.Context, bundle AgentConfigBundle) error
	ListAgentConfigs(ctx context.Context) ([]AgentConfigBundle, error)
	EnqueueAgentConfig(ctx context.Context, request AgentConfigRequest) (AgentConfigJob, error)
	ListAgentConfigJobs(ctx context.Context, orgID string) ([]AgentConfigJob, error)
	PendingAgentConfig(ctx context.Context, agentID string) (*AgentConfigJob, error)
	AckAgentConfig(ctx context.Context, agentID string, ack AgentConfigAck) error
	AuthorizeAgentConfig(ctx context.Context, agentID, digest string) (bool, error)
}
