package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ AgentInstallerStore = (*Postgres)(nil)

func (p *Postgres) CreateAgentInstaller(ctx context.Context, create AgentInstallerCreate) (AgentInstallerProgress, error) {
	hostname, hostOK := NormalizeEnrollmentHostname(create.Hostname)
	now := time.Now().UTC()
	if !ValidLoginUUID(create.ID) || !ValidLoginUUID(create.OrgID) || !ValidLoginUUID(create.ActorUserID) ||
		!hostOK || hostname != create.Hostname || (create.Architecture != "amd64" && create.Architecture != "arm64") ||
		len(create.TokenHash) != 64 || create.TokenHash != strings.ToLower(create.TokenHash) ||
		!validSHA256Hex(create.TokenHash) || !create.ExpiresAt.After(now) || create.ExpiresAt.After(now.Add(7*24*time.Hour)) {
		return AgentInstallerProgress{}, ErrInvalidAgentInstaller
	}
	var item AgentInstallerProgress
	err := p.pool.QueryRow(ctx, `SELECT installer_id::text,server_id::text,hostname,architecture,
		issued_at,expires_at,status FROM public.sentineledr_issue_agent_installer(
		$1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7)`, create.ID, create.OrgID,
		create.ActorUserID, hostname, create.Architecture, create.TokenHash, create.ExpiresAt.UTC()).Scan(
		&item.ID, &item.ServerID, &item.Hostname, &item.Architecture, &item.IssuedAt, &item.ExpiresAt, &item.Status)
	switch {
	case isUniqueViolation(err):
		return AgentInstallerProgress{}, ErrAgentInstallerConflict
	case errors.Is(err, pgx.ErrNoRows):
		return AgentInstallerProgress{}, ErrNotFound
	case err != nil:
		return AgentInstallerProgress{}, fmt.Errorf("storage: create agent installer: %w", err)
	case ValidateAgentInstallerProgress(item) != nil:
		return AgentInstallerProgress{}, ErrInvalidAgentInstaller
	default:
		return item, nil
	}
}

func (p *Postgres) ListAgentInstallers(ctx context.Context, orgID string) ([]AgentInstallerProgress, error) {
	if !ValidLoginUUID(orgID) {
		return nil, ErrInvalidAgentInstaller
	}
	rows, err := p.pool.Query(ctx, `SELECT id::text,target_server_id::text,
		COALESCE(agent_id::text,''),expected_hostname,architecture,status,issued_at,expires_at,
		last_heartbeat,enrolled_at FROM public.agent_installer_progress_v
		WHERE org_id=$1::uuid ORDER BY issued_at DESC,id DESC LIMIT 101`, orgID)
	if err != nil {
		return nil, fmt.Errorf("storage: list agent installers: %w", err)
	}
	defer rows.Close()
	items := make([]AgentInstallerProgress, 0, 32)
	for rows.Next() {
		var item AgentInstallerProgress
		if err := rows.Scan(&item.ID, &item.ServerID, &item.AgentID, &item.Hostname,
			&item.Architecture, &item.Status, &item.IssuedAt, &item.ExpiresAt,
			&item.LastHeartbeat, &item.EnrolledAt); err != nil {
			return nil, fmt.Errorf("storage: list agent installers: scan: %w", err)
		}
		if len(items) == 100 || ValidateAgentInstallerProgress(item) != nil {
			return nil, ErrInvalidAgentInstaller
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agent installers: rows: %w", err)
	}
	return items, nil
}
