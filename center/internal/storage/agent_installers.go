package storage

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidAgentInstaller  = errors.New("storage: invalid agent installer")
	ErrAgentInstallerConflict = errors.New("storage: agent installer target conflict")
)

type AgentInstallerCreate struct {
	ID, OrgID, ActorUserID, Hostname, Architecture, TokenHash string
	ExpiresAt                                                 time.Time
}

type AgentInstallerProgress struct {
	ID            string     `json:"id"`
	ServerID      string     `json:"server_id"`
	AgentID       string     `json:"agent_id,omitempty"`
	Hostname      string     `json:"hostname"`
	Architecture  string     `json:"architecture"`
	Status        string     `json:"status"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	LastHeartbeat *time.Time `json:"last_heartbeat,omitempty"`
	EnrolledAt    *time.Time `json:"enrolled_at,omitempty"`
}

type AgentInstallerStore interface {
	CreateAgentInstaller(context.Context, AgentInstallerCreate) (AgentInstallerProgress, error)
	ListAgentInstallers(context.Context, string) ([]AgentInstallerProgress, error)
}

func ValidateAgentInstallerProgress(item AgentInstallerProgress) error {
	hostname, hostOK := NormalizeEnrollmentHostname(item.Hostname)
	if !ValidLoginUUID(item.ID) || !ValidLoginUUID(item.ServerID) ||
		(item.AgentID != "" && !ValidLoginUUID(item.AgentID)) ||
		!hostOK || hostname != item.Hostname ||
		(item.Architecture != "amd64" && item.Architecture != "arm64") ||
		item.IssuedAt.IsZero() || !item.ExpiresAt.After(item.IssuedAt) {
		return ErrInvalidAgentInstaller
	}
	switch item.Status {
	case "waiting_for_install", "expired":
		if item.AgentID != "" || item.EnrolledAt != nil {
			return ErrInvalidAgentInstaller
		}
	case "enrolled", "online", "revoked":
		if item.AgentID == "" || item.EnrolledAt == nil {
			return ErrInvalidAgentInstaller
		}
	default:
		return ErrInvalidAgentInstaller
	}
	return nil
}
