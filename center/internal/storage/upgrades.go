package storage

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidAgentRelease  = errors.New("storage: invalid agent release")
	ErrAgentUpgradeConflict = errors.New("storage: agent upgrade conflict")
)

const MaxAgentReleaseBytes = int64(128 << 20)

type AgentRelease struct {
	ID           string    `json:"release_id"`
	Version      string    `json:"target_version"`
	Architecture string    `json:"architecture"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	Signature    string    `json:"signature"`
	CreatedAt    time.Time `json:"created_at,omitempty"`
}

type AgentUpgradeRequest struct {
	OrgID       string
	AgentID     string
	ReleaseID   string
	ActorUserID string
}

type AgentUpgradeJob struct {
	ID                  string       `json:"id"`
	AgentID             string       `json:"agent_id"`
	Release             AgentRelease `json:"release"`
	FromVersion         string       `json:"from_version"`
	Status              string       `json:"status"`
	ClaimEpoch          int64        `json:"claim_epoch"`
	CreatedAt           time.Time    `json:"created_at"`
	DeliveredAt         *time.Time   `json:"delivered_at,omitempty"`
	StagedAt            *time.Time   `json:"staged_at,omitempty"`
	ReconcileRequiredAt *time.Time   `json:"reconcile_required_at,omitempty"`
	CompletedAt         *time.Time   `json:"completed_at,omitempty"`
}

type AgentUpgradeAck struct {
	JobID      string
	ClaimEpoch int64
	SHA256     string
	Status     string
}

type AgentUpgradeStore interface {
	RegisterAgentRelease(ctx context.Context, release AgentRelease) error
	ListAgentReleases(ctx context.Context) ([]AgentRelease, error)
	EnqueueAgentUpgrade(ctx context.Context, request AgentUpgradeRequest) (AgentUpgradeJob, error)
	ListAgentUpgrades(ctx context.Context, orgID string) ([]AgentUpgradeJob, error)
	PendingAgentUpgrade(ctx context.Context, agentID string) (*AgentUpgradeJob, error)
	AckAgentUpgrade(ctx context.Context, agentID, currentVersion string, ack AgentUpgradeAck) error
	AuthorizeAgentRelease(ctx context.Context, agentID, digest string) (bool, error)
}
