package storage

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidMaintenanceRelease  = errors.New("storage: invalid maintenance release")
	ErrMaintenanceUpgradeConflict = errors.New("storage: maintenance upgrade conflict")
)

const (
	MaintenanceToolQuarantineKeyctl = "quarantinekeyctl"
	MaxMaintenanceReleaseBytes      = int64(128 << 20)
)

type MaintenanceRelease struct {
	ID           string    `json:"release_id"`
	Version      string    `json:"target_version"`
	Tool         string    `json:"tool"`
	Architecture string    `json:"architecture"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	Signature    string    `json:"signature"`
	CreatedAt    time.Time `json:"created_at,omitempty"`
}

type MaintenanceUpgradeRequest struct {
	OrgID       string
	AgentID     string
	ReleaseID   string
	ActorUserID string
}

type MaintenanceUpgradeJob struct {
	ID          string             `json:"id"`
	AgentID     string             `json:"agent_id"`
	Release     MaintenanceRelease `json:"release"`
	FromVersion string             `json:"from_version"`
	Status      string             `json:"status"`
	CreatedAt   time.Time          `json:"created_at"`
	DeliveredAt *time.Time         `json:"delivered_at,omitempty"`
	StagedAt    *time.Time         `json:"staged_at,omitempty"`
	ActivatedAt *time.Time         `json:"activated_at,omitempty"`
	CompletedAt *time.Time         `json:"completed_at,omitempty"`
}

type MaintenanceUpgradeAck struct {
	JobID  string
	Status string
}

type MaintenanceUpgradeStore interface {
	RegisterMaintenanceRelease(context.Context, MaintenanceRelease) error
	ListMaintenanceReleases(context.Context) ([]MaintenanceRelease, error)
	EnqueueMaintenanceUpgrade(context.Context, MaintenanceUpgradeRequest) (MaintenanceUpgradeJob, error)
	ListMaintenanceUpgrades(context.Context, string) ([]MaintenanceUpgradeJob, error)
	PendingMaintenanceUpgrade(context.Context, string) (*MaintenanceUpgradeJob, error)
	AckMaintenanceUpgrade(context.Context, string, MaintenanceUpgradeAck) error
	AuthorizeMaintenanceRelease(context.Context, string, string) (bool, error)
}
