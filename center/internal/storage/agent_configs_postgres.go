package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

var _ AgentConfigStore = (*Postgres)(nil)

func (p *Postgres) RegisterAgentConfig(ctx context.Context, bundle AgentConfigBundle) error {
	if ValidateAgentConfig(bundle) != nil {
		return ErrInvalidAgentConfig
	}
	var id string
	err := p.pool.QueryRow(ctx, `WITH inserted AS (
		 INSERT INTO agent_config_bundles(id,revision,sha256,size_bytes,signature)
		 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id
		), exact_replay AS (
		 SELECT id FROM agent_config_bundles WHERE id=$1 AND revision=$2 AND sha256=$3 AND size_bytes=$4 AND signature=$5
		) SELECT id FROM inserted UNION ALL SELECT id FROM exact_replay LIMIT 1`,
		bundle.ID, bundle.Revision, bundle.SHA256, bundle.Size, bundle.Signature).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || isUniqueViolation(err) {
		return ErrAgentConfigConflict
	}
	if err != nil {
		return fmt.Errorf("storage: register agent config: %w", err)
	}
	return nil
}

func (p *Postgres) ListAgentConfigs(ctx context.Context) ([]AgentConfigBundle, error) {
	rows, err := p.pool.Query(ctx, `SELECT id,revision,sha256,size_bytes,signature,created_at
		FROM agent_config_bundles ORDER BY revision DESC,id DESC LIMIT 257`)
	if err != nil {
		return nil, fmt.Errorf("storage: list agent configs: %w", err)
	}
	defer rows.Close()
	items := make([]AgentConfigBundle, 0, 64)
	for rows.Next() {
		var bundle AgentConfigBundle
		if err := rows.Scan(&bundle.ID, &bundle.Revision, &bundle.SHA256, &bundle.Size,
			&bundle.Signature, &bundle.CreatedAt); err != nil {
			return nil, fmt.Errorf("storage: list agent configs: scan: %w", err)
		}
		if ValidateAgentConfig(bundle) != nil || bundle.CreatedAt.IsZero() || len(items) == 256 {
			return nil, ErrInvalidAgentConfig
		}
		items = append(items, bundle)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agent configs: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) EnqueueAgentConfig(ctx context.Context, request AgentConfigRequest) (AgentConfigJob, error) {
	if !ValidLoginUUID(request.OrgID) || !ValidLoginUUID(request.AgentID) ||
		!ValidLoginUUID(request.ActorUserID) || request.ConfigID == "" ||
		len(request.ConfigID) > 64 || !safeUpgradeText(request.ConfigID) {
		return AgentConfigJob{}, ErrInvalidAgentConfig
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentConfigJob{}, fmt.Errorf("storage: enqueue agent config: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,329))`, request.AgentID); err != nil {
		return AgentConfigJob{}, fmt.Errorf("storage: enqueue agent config: lock: %w", err)
	}
	var job AgentConfigJob
	// target 只证明租户、操作者、谱系、吊销/软删除与全局单调修订（observed_revision 覆盖含活动
	// 与回滚在内的全部历史）；活动任务互斥交给数据库：同轨由 ux_agent_config_active，daemon/
	// 维护轨由 0101/0103 插入触发器抛 23505。M4.510a 删除了此处冗余的两条 NOT EXISTS(活动
	// daemon/配置任务) 预过滤：它们把冲突变成零行而误报 ErrNotFound（API 404），且 daemon 状态
	// 集合还漏掉 reconcile_required/execution_unknown，只是触发器/索引的子集，删除后不放宽任何互斥。
	err = tx.QueryRow(ctx, `WITH target AS (
		 SELECT a.id,a.org_id,
		   COALESCE((SELECT max(c.revision) FROM agent_config_jobs j JOIN agent_config_bundles c ON c.id=j.config_id
		     WHERE j.agent_id=a.id AND j.status='succeeded'),0) AS from_revision,
		   COALESCE((SELECT max(c.revision) FROM agent_config_jobs j JOIN agent_config_bundles c ON c.id=j.config_id
		     WHERE j.agent_id=a.id),0) AS observed_revision
		 FROM agents a JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		 JOIN users u ON u.id=$4::uuid AND u.org_id=a.org_id
		   AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
		 WHERE a.id=$2::uuid AND a.org_id=$1::uuid AND a.status<>'revoked'
		   AND s.status<>'revoked' AND s.deleted_at IS NULL
		), inserted AS (
		 INSERT INTO agent_config_jobs(org_id,agent_id,config_id,from_revision,target_revision,requested_by)
		 SELECT t.org_id,t.id,c.id,t.from_revision,c.revision,$4::uuid
		 FROM target t JOIN agent_config_bundles c ON c.id=$3 WHERE c.revision>t.observed_revision
		 RETURNING *
		), audited AS (
		 INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail)
		 SELECT org_id,$4::uuid,'agent_config.requested','agent_config',id,
		 jsonb_build_object('version',1,'agent_id',agent_id::text,'config_id',config_id,
		   'from_revision',from_revision,'target_revision',target_revision) FROM inserted RETURNING 1
		)
		SELECT i.id::text,i.agent_id::text,c.id,c.revision,c.sha256,c.size_bytes,c.signature,c.created_at,
		 i.from_revision,i.status::text,i.claim_epoch,i.created_at,i.delivered_at,i.staged_at,i.completed_at
		FROM inserted i JOIN agent_config_bundles c ON c.id=i.config_id LEFT JOIN audited ON true`,
		request.OrgID, request.AgentID, request.ConfigID, request.ActorUserID).Scan(
		&job.ID, &job.AgentID, &job.Bundle.ID, &job.Bundle.Revision, &job.Bundle.SHA256,
		&job.Bundle.Size, &job.Bundle.Signature, &job.Bundle.CreatedAt, &job.FromRevision,
		&job.Status, &job.ClaimEpoch, &job.CreatedAt, &job.DeliveredAt, &job.StagedAt, &job.CompletedAt)
	if isAgentControlJobConflict(err, agentConfigActiveIndex) {
		return AgentConfigJob{}, ErrAgentConfigConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentConfigJob{}, ErrNotFound
	}
	if err != nil {
		return AgentConfigJob{}, fmt.Errorf("storage: enqueue agent config: %w", err)
	}
	if !validAgentConfigJob(job) {
		return AgentConfigJob{}, ErrInvalidAgentConfig
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentConfigJob{}, fmt.Errorf("storage: enqueue agent config: commit: %w", err)
	}
	return job, nil
}

func (p *Postgres) ListAgentConfigJobs(ctx context.Context, orgID string) ([]AgentConfigJob, error) {
	if !ValidLoginUUID(orgID) {
		return nil, ErrInvalidAgentConfig
	}
	rows, err := p.pool.Query(ctx, `SELECT j.id::text,j.agent_id::text,c.id,c.revision,c.sha256,c.size_bytes,c.signature,
		c.created_at,j.from_revision,j.status::text,j.claim_epoch,j.created_at,j.delivered_at,j.staged_at,j.completed_at
		FROM agent_config_jobs j JOIN agent_config_bundles c ON c.id=j.config_id
		WHERE j.org_id=$1::uuid ORDER BY j.created_at DESC,j.id DESC LIMIT 257`, orgID)
	if err != nil {
		return nil, fmt.Errorf("storage: list agent config jobs: %w", err)
	}
	defer rows.Close()
	items := make([]AgentConfigJob, 0, 64)
	for rows.Next() {
		var job AgentConfigJob
		if err := rows.Scan(&job.ID, &job.AgentID, &job.Bundle.ID, &job.Bundle.Revision,
			&job.Bundle.SHA256, &job.Bundle.Size, &job.Bundle.Signature, &job.Bundle.CreatedAt,
			&job.FromRevision, &job.Status, &job.ClaimEpoch, &job.CreatedAt, &job.DeliveredAt, &job.StagedAt,
			&job.CompletedAt); err != nil {
			return nil, fmt.Errorf("storage: list agent config jobs: scan: %w", err)
		}
		if !validAgentConfigJob(job) || len(items) == 256 {
			return nil, ErrInvalidAgentConfig
		}
		items = append(items, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agent config jobs: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) PendingAgentConfig(ctx context.Context, agentID string) (*AgentConfigJob, error) {
	if !ValidLoginUUID(agentID) {
		return nil, ErrInvalidAgentConfig
	}
	var job AgentConfigJob
	err := p.pool.QueryRow(ctx, `SELECT job_id::text,agent_id::text,config_id,target_revision,
		sha256,size_bytes,signature,config_created_at,from_revision,status,claim_epoch,job_created_at,
		delivered_at,staged_at,completed_at
		FROM public.sentineledr_claim_agent_config($1::uuid)`, agentID).Scan(
		&job.ID, &job.AgentID, &job.Bundle.ID, &job.Bundle.Revision, &job.Bundle.SHA256,
		&job.Bundle.Size, &job.Bundle.Signature, &job.Bundle.CreatedAt, &job.FromRevision,
		&job.Status, &job.ClaimEpoch, &job.CreatedAt, &job.DeliveredAt, &job.StagedAt, &job.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: pending agent config: %w", err)
	}
	if !validAgentConfigJob(job) {
		return nil, ErrInvalidAgentConfig
	}
	return &job, nil
}

func (p *Postgres) AckAgentConfig(ctx context.Context, agentID string, ack AgentConfigAck) error {
	if !ValidLoginUUID(agentID) || !ValidLoginUUID(ack.JobID) || ack.ClaimEpoch <= 0 ||
		!validLowerHexDigest(ack.SHA256) ||
		(ack.Status != "staged" && ack.Status != "succeeded" && ack.Status != "failed" && ack.Status != "rolled_back") {
		return ErrInvalidAgentConfig
	}
	var accepted bool
	err := p.pool.QueryRow(ctx, `SELECT public.sentineledr_ack_agent_config(
		$1::uuid,$2::uuid,$3::bigint,$4::text,$5::text)`, agentID, ack.JobID,
		ack.ClaimEpoch, ack.SHA256, ack.Status).Scan(&accepted)
	if err != nil {
		return fmt.Errorf("storage: ack agent config: %w", err)
	}
	if !accepted {
		return ErrInvalidAgentConfig
	}
	return nil
}

func (p *Postgres) AuthorizeAgentConfig(ctx context.Context, agentID, digest string) (bool, error) {
	if !ValidLoginUUID(agentID) || len(digest) != 64 || digest != strings.ToLower(digest) {
		return false, ErrInvalidAgentConfig
	}
	var authorized bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_config_jobs j
		JOIN agent_config_bundles c ON c.id=j.config_id
		JOIN agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
		JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id AND s.status<>'revoked' AND s.deleted_at IS NULL
		WHERE j.agent_id=$1::uuid AND c.sha256=$2 AND j.status IN ('pending','delivered','staged'))`,
		agentID, digest).Scan(&authorized)
	if err != nil {
		return false, fmt.Errorf("storage: authorize agent config: %w", err)
	}
	return authorized, nil
}
