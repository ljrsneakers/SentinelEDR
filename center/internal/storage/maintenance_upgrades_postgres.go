package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

var _ MaintenanceUpgradeStore = (*Postgres)(nil)

func (p *Postgres) RegisterMaintenanceRelease(ctx context.Context, release MaintenanceRelease) error {
	if ValidateMaintenanceRelease(release) != nil {
		return ErrInvalidMaintenanceRelease
	}
	var id string
	err := p.pool.QueryRow(ctx, `WITH inserted AS (
		 INSERT INTO agent_maintenance_releases(id,version,tool,architecture,sha256,size_bytes,signature)
		 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING RETURNING id
		), exact_replay AS (
		 SELECT id FROM agent_maintenance_releases
		 WHERE id=$1 AND version=$2 AND tool=$3 AND architecture=$4 AND sha256=$5
		   AND size_bytes=$6 AND signature=$7
		) SELECT id FROM inserted UNION ALL SELECT id FROM exact_replay LIMIT 1`,
		release.ID, release.Version, release.Tool, release.Architecture,
		release.SHA256, release.Size, release.Signature).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || isUniqueViolation(err) {
		return ErrMaintenanceUpgradeConflict
	}
	if err != nil {
		return fmt.Errorf("storage: register maintenance release: %w", err)
	}
	return nil
}

func (p *Postgres) ListMaintenanceReleases(ctx context.Context) ([]MaintenanceRelease, error) {
	rows, err := p.pool.Query(ctx, `SELECT id,version,tool,architecture,sha256,size_bytes,signature,created_at
		FROM agent_maintenance_releases ORDER BY created_at DESC,id DESC LIMIT 257`)
	if err != nil {
		return nil, fmt.Errorf("storage: list maintenance releases: %w", err)
	}
	defer rows.Close()
	items := make([]MaintenanceRelease, 0, 64)
	for rows.Next() {
		var release MaintenanceRelease
		if err := rows.Scan(&release.ID, &release.Version, &release.Tool, &release.Architecture,
			&release.SHA256, &release.Size, &release.Signature, &release.CreatedAt); err != nil {
			return nil, fmt.Errorf("storage: list maintenance releases: scan: %w", err)
		}
		if ValidateMaintenanceRelease(release) != nil || release.CreatedAt.IsZero() || len(items) == 256 {
			return nil, ErrInvalidMaintenanceRelease
		}
		items = append(items, release)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list maintenance releases: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) EnqueueMaintenanceUpgrade(ctx context.Context, request MaintenanceUpgradeRequest) (MaintenanceUpgradeJob, error) {
	if !ValidLoginUUID(request.OrgID) || !ValidLoginUUID(request.AgentID) ||
		!ValidLoginUUID(request.ActorUserID) || request.ReleaseID == "" ||
		len(request.ReleaseID) > 64 || !safeUpgradeText(request.ReleaseID) {
		return MaintenanceUpgradeJob{}, ErrInvalidMaintenanceRelease
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return MaintenanceUpgradeJob{}, fmt.Errorf("storage: enqueue maintenance upgrade: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,329))`, request.AgentID); err != nil {
		return MaintenanceUpgradeJob{}, fmt.Errorf("storage: enqueue maintenance upgrade: lock: %w", err)
	}
	var job MaintenanceUpgradeJob
	err = tx.QueryRow(ctx, `WITH target AS (
		 SELECT a.id,a.org_id,COALESCE((
		   SELECT r.version FROM agent_maintenance_upgrade_jobs j
		   JOIN agent_maintenance_releases r ON r.id=j.release_id
		   WHERE j.agent_id=a.id AND j.status='succeeded'
		   ORDER BY j.completed_at DESC,j.id DESC LIMIT 1),'unknown') AS from_version
		 FROM agents a JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		 JOIN users u ON u.id=$4::uuid AND u.org_id=a.org_id
		   AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
		 WHERE a.id=$2::uuid AND a.org_id=$1::uuid AND a.status<>'revoked'
		   AND s.status<>'revoked' AND s.deleted_at IS NULL
	), inserted AS (
		 INSERT INTO agent_maintenance_upgrade_jobs(org_id,agent_id,release_id,from_version,target_version,requested_by)
		 SELECT t.org_id,t.id,r.id,t.from_version,r.version,$4::uuid
		 FROM target t JOIN agent_maintenance_releases r ON r.id=$3
		 WHERE t.from_version<>r.version RETURNING *
	), audited AS (
		 INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail)
		 SELECT org_id,$4::uuid,'agent_maintenance_upgrade.requested','agent_maintenance_upgrade',id,
		 jsonb_build_object('version',1,'agent_id',agent_id::text,'release_id',release_id,
		   'from_version',from_version,'target_version',target_version) FROM inserted RETURNING 1
	)
	SELECT i.id::text,i.agent_id::text,r.id,r.version,r.tool,r.architecture,r.sha256,
	 r.size_bytes,r.signature,r.created_at,i.from_version,i.status::text,i.created_at,
	 i.delivered_at,i.staged_at,i.activated_at,i.completed_at
	FROM inserted i JOIN agent_maintenance_releases r ON r.id=i.release_id LEFT JOIN audited ON true`,
		request.OrgID, request.AgentID, request.ReleaseID, request.ActorUserID).Scan(
		&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version, &job.Release.Tool,
		&job.Release.Architecture, &job.Release.SHA256, &job.Release.Size, &job.Release.Signature,
		&job.Release.CreatedAt, &job.FromVersion, &job.Status, &job.CreatedAt, &job.DeliveredAt,
		&job.StagedAt, &job.ActivatedAt, &job.CompletedAt)
	if isUniqueViolation(err) {
		return MaintenanceUpgradeJob{}, ErrMaintenanceUpgradeConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return MaintenanceUpgradeJob{}, ErrNotFound
	}
	if err != nil {
		return MaintenanceUpgradeJob{}, fmt.Errorf("storage: enqueue maintenance upgrade: %w", err)
	}
	if ValidateMaintenanceUpgradeJob(job) != nil {
		return MaintenanceUpgradeJob{}, ErrInvalidMaintenanceRelease
	}
	if err := tx.Commit(ctx); err != nil {
		return MaintenanceUpgradeJob{}, fmt.Errorf("storage: enqueue maintenance upgrade: commit: %w", err)
	}
	return job, nil
}

func (p *Postgres) ListMaintenanceUpgrades(ctx context.Context, orgID string) ([]MaintenanceUpgradeJob, error) {
	if !ValidLoginUUID(orgID) {
		return nil, ErrInvalidMaintenanceRelease
	}
	rows, err := p.pool.Query(ctx, `SELECT j.id::text,j.agent_id::text,r.id,r.version,r.tool,r.architecture,
		r.sha256,r.size_bytes,r.signature,r.created_at,j.from_version,j.status::text,j.created_at,
		j.delivered_at,j.staged_at,j.activated_at,j.completed_at
		FROM agent_maintenance_upgrade_jobs j JOIN agent_maintenance_releases r ON r.id=j.release_id
		WHERE j.org_id=$1::uuid ORDER BY j.created_at DESC,j.id DESC LIMIT 257`, orgID)
	if err != nil {
		return nil, fmt.Errorf("storage: list maintenance upgrades: %w", err)
	}
	defer rows.Close()
	items := make([]MaintenanceUpgradeJob, 0, 64)
	for rows.Next() {
		var job MaintenanceUpgradeJob
		if err := rows.Scan(&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version,
			&job.Release.Tool, &job.Release.Architecture, &job.Release.SHA256, &job.Release.Size,
			&job.Release.Signature, &job.Release.CreatedAt, &job.FromVersion, &job.Status,
			&job.CreatedAt, &job.DeliveredAt, &job.StagedAt, &job.ActivatedAt, &job.CompletedAt); err != nil {
			return nil, fmt.Errorf("storage: list maintenance upgrades: scan: %w", err)
		}
		if ValidateMaintenanceUpgradeJob(job) != nil || len(items) == 256 {
			return nil, ErrInvalidMaintenanceRelease
		}
		items = append(items, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list maintenance upgrades: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) PendingMaintenanceUpgrade(ctx context.Context, agentID string) (*MaintenanceUpgradeJob, error) {
	if !ValidLoginUUID(agentID) {
		return nil, ErrInvalidMaintenanceRelease
	}
	var job MaintenanceUpgradeJob
	err := p.pool.QueryRow(ctx, `SELECT job_id::text,agent_id::text,release_id,target_version,tool,
		architecture,sha256,size_bytes,signature,release_created_at,from_version,status,
		job_created_at,delivered_at,staged_at,activated_at,completed_at
		FROM public.sentineledr_claim_agent_maintenance_upgrade($1::uuid)`, agentID).Scan(
		&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version, &job.Release.Tool,
		&job.Release.Architecture, &job.Release.SHA256, &job.Release.Size, &job.Release.Signature,
		&job.Release.CreatedAt, &job.FromVersion, &job.Status, &job.CreatedAt, &job.DeliveredAt,
		&job.StagedAt, &job.ActivatedAt, &job.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: pending maintenance upgrade: %w", err)
	}
	if ValidateMaintenanceUpgradeJob(job) != nil {
		return nil, ErrInvalidMaintenanceRelease
	}
	return &job, nil
}

func (p *Postgres) AckMaintenanceUpgrade(ctx context.Context, agentID string, ack MaintenanceUpgradeAck) error {
	if !ValidLoginUUID(agentID) || !ValidLoginUUID(ack.JobID) || !validMaintenanceAckStatus(ack.Status) {
		return ErrInvalidMaintenanceRelease
	}
	var accepted bool
	err := p.pool.QueryRow(ctx, `SELECT public.sentineledr_ack_agent_maintenance_upgrade(
		$1::uuid,$2::uuid,$3::text)`, agentID, ack.JobID, ack.Status).Scan(&accepted)
	if err != nil {
		return fmt.Errorf("storage: ack maintenance upgrade: %w", err)
	}
	if !accepted {
		return ErrInvalidMaintenanceRelease
	}
	return nil
}

func (p *Postgres) AuthorizeMaintenanceRelease(ctx context.Context, agentID, digest string) (bool, error) {
	if !ValidLoginUUID(agentID) || len(digest) != 64 || digest != strings.ToLower(digest) {
		return false, ErrInvalidMaintenanceRelease
	}
	var authorized bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_maintenance_upgrade_jobs j
		JOIN agent_maintenance_releases r ON r.id=j.release_id
		JOIN agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
		JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id AND s.status<>'revoked' AND s.deleted_at IS NULL
		WHERE j.agent_id=$1::uuid AND r.sha256=$2
		AND j.status IN ('pending','delivered','staged','activated'))`, agentID, digest).Scan(&authorized)
	if err != nil {
		return false, fmt.Errorf("storage: authorize maintenance release: %w", err)
	}
	return authorized, nil
}
