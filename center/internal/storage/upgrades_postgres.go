package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var _ AgentUpgradeStore = (*Postgres)(nil)

const (
	// agentControlJobConflictMessage 是 0101/0103 插入触发器
	// sentineledr_guard_agent_control_job_insert 跨轨互斥时以 ERRCODE 23505 抛出的固定正文；
	// RAISE 不带 CONSTRAINT 子句，因此 PgError.ConstraintName 恒为空。
	agentControlJobConflictMessage = "agent control job conflict"
	// 同轨活动任务由各自的部分唯一索引给出 23505，PgError.ConstraintName 即索引名。
	agentUpgradeActiveIndex = "ux_agent_upgrade_active"
	agentConfigActiveIndex  = "ux_agent_config_active"
)

// isAgentControlJobConflict 只把三轨活动任务互斥识别为入队冲突（M4.510a）：触发器抛出的
// 无约束名固定正文 23505，或本轨活动部分唯一索引 activeIndex 的 23505。入队语句同时写入的
// 任务表主键（gen_random_uuid）与 audit_logs 主键（identity）理论上也会报 23505，但它们
// 不表达“该 Agent 已有活动任务”，绝不能冒充 409，按普通依赖失败处理。
func isAgentControlJobConflict(err error, activeIndex string) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		return false
	}
	if pgErr.ConstraintName == "" {
		return pgErr.Message == agentControlJobConflictMessage
	}
	return pgErr.ConstraintName == activeIndex
}

func (p *Postgres) RegisterAgentRelease(ctx context.Context, release AgentRelease) error {
	if ValidateAgentRelease(release) != nil {
		return ErrInvalidAgentRelease
	}
	var id string
	err := p.pool.QueryRow(ctx,
		`WITH inserted AS (
		 INSERT INTO agent_releases(id,version,architecture,sha256,size_bytes,signature)
		 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING id
		), exact_replay AS (
		 SELECT id FROM agent_releases
		 WHERE id=$1 AND version=$2 AND architecture=$3 AND sha256=$4
		   AND size_bytes=$5 AND signature=$6
		)
		SELECT id FROM inserted UNION ALL SELECT id FROM exact_replay LIMIT 1`,
		release.ID, release.Version, release.Architecture,
		release.SHA256, release.Size, release.Signature).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || isUniqueViolation(err) {
		return ErrAgentUpgradeConflict
	}
	if err != nil {
		return fmt.Errorf("storage: register agent release: %w", err)
	}
	return nil
}

func (p *Postgres) ListAgentReleases(ctx context.Context) ([]AgentRelease, error) {
	rows, err := p.pool.Query(ctx, `SELECT id,version,architecture,sha256,size_bytes,signature,created_at
		FROM agent_releases ORDER BY created_at DESC,id DESC LIMIT 257`)
	if err != nil {
		return nil, fmt.Errorf("storage: list agent releases: %w", err)
	}
	defer rows.Close()
	items := make([]AgentRelease, 0, 64)
	for rows.Next() {
		var release AgentRelease
		if err := rows.Scan(&release.ID, &release.Version, &release.Architecture, &release.SHA256,
			&release.Size, &release.Signature, &release.CreatedAt); err != nil {
			return nil, fmt.Errorf("storage: list agent releases: scan: %w", err)
		}
		if ValidateAgentRelease(release) != nil || release.CreatedAt.IsZero() || len(items) == 256 {
			return nil, ErrInvalidAgentRelease
		}
		items = append(items, release)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agent releases: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) EnqueueAgentUpgrade(ctx context.Context, request AgentUpgradeRequest) (AgentUpgradeJob, error) {
	if !ValidLoginUUID(request.OrgID) || !ValidLoginUUID(request.AgentID) ||
		!ValidLoginUUID(request.ActorUserID) || request.ReleaseID == "" ||
		len(request.ReleaseID) > 64 || !safeUpgradeText(request.ReleaseID) {
		return AgentUpgradeJob{}, ErrInvalidAgentRelease
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentUpgradeJob{}, fmt.Errorf("storage: enqueue agent upgrade: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,329))`, request.AgentID); err != nil {
		return AgentUpgradeJob{}, fmt.Errorf("storage: enqueue agent upgrade: lock: %w", err)
	}
	var job AgentUpgradeJob
	// target 只证明租户、操作者、Agent/父 Server 谱系与吊销/软删除状态；三轨活动任务互斥
	// 完全交给数据库：同轨由 ux_agent_upgrade_active，配置/维护轨由 0101/0103 插入触发器
	// 抛 23505。M4.510a 删除了此处冗余的 NOT EXISTS(活动配置任务) 预过滤——它把冲突变成
	// 零行而误报 ErrNotFound（API 404），且状态集合只是触发器的子集，删除后不放宽任何互斥。
	err = tx.QueryRow(ctx,
		`WITH target AS (
		   SELECT a.id,a.org_id,COALESCE(a.version,'unknown') AS from_version
		     FROM agents a
		     JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		     JOIN users u ON u.id=$4::uuid AND u.org_id=a.org_id
		      AND u.role='owner' AND u.is_active=true AND u.deleted_at IS NULL
		    WHERE a.id=$2::uuid AND a.org_id=$1::uuid AND a.status<>'revoked'
		      AND s.status<>'revoked' AND s.deleted_at IS NULL
		 ), inserted AS (
		   INSERT INTO agent_upgrade_jobs(org_id,agent_id,release_id,from_version,target_version,requested_by)
		   SELECT t.org_id,t.id,r.id,t.from_version,r.version,$4::uuid
		     FROM target t JOIN agent_releases r ON r.id=$3
		    WHERE t.from_version<>r.version
		   RETURNING id,org_id,agent_id,release_id,from_version,target_version,status,claim_epoch,created_at,
		     delivered_at,staged_at,completed_at
		 ), audited AS (
		   INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail)
		   SELECT org_id,$4::uuid,'agent_upgrade.requested','agent_upgrade',id,
		          jsonb_build_object('version',1,'agent_id',agent_id::text,'release_id',release_id,
		            'from_version',from_version,'target_version',target_version)
		     FROM inserted RETURNING 1
		 )
		 SELECT i.id::text,i.agent_id::text,i.release_id,r.version,r.architecture,r.sha256,
		        r.size_bytes,r.signature,r.created_at,i.from_version,i.status::text,i.claim_epoch,i.created_at,
		        i.delivered_at,i.staged_at,i.completed_at
		   FROM inserted i JOIN agent_releases r ON r.id=i.release_id LEFT JOIN audited ON true`,
		request.OrgID, request.AgentID, request.ReleaseID, request.ActorUserID,
	).Scan(&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version,
		&job.Release.Architecture, &job.Release.SHA256, &job.Release.Size,
		&job.Release.Signature, &job.Release.CreatedAt, &job.FromVersion, &job.Status, &job.ClaimEpoch,
		&job.CreatedAt, &job.DeliveredAt, &job.StagedAt, &job.CompletedAt)
	if isAgentControlJobConflict(err, agentUpgradeActiveIndex) {
		return AgentUpgradeJob{}, ErrAgentUpgradeConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentUpgradeJob{}, ErrNotFound
	}
	if err != nil {
		return AgentUpgradeJob{}, fmt.Errorf("storage: enqueue agent upgrade: %w", err)
	}
	if !validAgentUpgradeJob(job) {
		return AgentUpgradeJob{}, ErrInvalidAgentRelease
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentUpgradeJob{}, fmt.Errorf("storage: enqueue agent upgrade: commit: %w", err)
	}
	return job, nil
}

func (p *Postgres) ListAgentUpgrades(ctx context.Context, orgID string) ([]AgentUpgradeJob, error) {
	if !ValidLoginUUID(orgID) {
		return nil, ErrInvalidAgentRelease
	}
	rows, err := p.pool.Query(ctx, `SELECT j.id::text,j.agent_id::text,r.id,r.version,r.architecture,
		r.sha256,r.size_bytes,r.signature,r.created_at,j.from_version,j.status::text,j.claim_epoch,j.created_at,
		j.delivered_at,j.staged_at,j.reconcile_required_at,j.completed_at
		FROM agent_upgrade_jobs j JOIN agent_releases r ON r.id=j.release_id
		WHERE j.org_id=$1::uuid ORDER BY j.created_at DESC,j.id DESC LIMIT 257`, orgID)
	if err != nil {
		return nil, fmt.Errorf("storage: list agent upgrades: %w", err)
	}
	defer rows.Close()
	items := make([]AgentUpgradeJob, 0, 64)
	for rows.Next() {
		var job AgentUpgradeJob
		if err := rows.Scan(&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version,
			&job.Release.Architecture, &job.Release.SHA256, &job.Release.Size, &job.Release.Signature,
			&job.Release.CreatedAt, &job.FromVersion, &job.Status, &job.ClaimEpoch, &job.CreatedAt, &job.DeliveredAt,
			&job.StagedAt, &job.ReconcileRequiredAt, &job.CompletedAt); err != nil {
			return nil, fmt.Errorf("storage: list agent upgrades: scan: %w", err)
		}
		if !validAgentUpgradeJob(job) || len(items) == 256 {
			return nil, ErrInvalidAgentRelease
		}
		items = append(items, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list agent upgrades: rows: %w", err)
	}
	return items, nil
}

func (p *Postgres) PendingAgentUpgrade(ctx context.Context, agentID string) (*AgentUpgradeJob, error) {
	if !ValidLoginUUID(agentID) {
		return nil, ErrInvalidAgentRelease
	}
	var job AgentUpgradeJob
	err := p.pool.QueryRow(ctx,
		`SELECT job_id::text,agent_id::text,release_id,target_version,architecture,sha256,
		        size_bytes,signature,release_created_at,from_version,status,claim_epoch,job_created_at,
		        delivered_at,staged_at,completed_at
		 FROM public.sentineledr_claim_agent_upgrade($1::uuid)`, agentID,
	).Scan(&job.ID, &job.AgentID, &job.Release.ID, &job.Release.Version,
		&job.Release.Architecture, &job.Release.SHA256, &job.Release.Size,
		&job.Release.Signature, &job.Release.CreatedAt, &job.FromVersion, &job.Status, &job.ClaimEpoch,
		&job.CreatedAt, &job.DeliveredAt, &job.StagedAt, &job.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: pending agent upgrade: %w", err)
	}
	if !validAgentUpgradeJob(job) {
		return nil, ErrInvalidAgentRelease
	}
	return &job, nil
}

func (p *Postgres) AckAgentUpgrade(ctx context.Context, agentID, currentVersion string, ack AgentUpgradeAck) error {
	if !ValidLoginUUID(agentID) || !ValidLoginUUID(ack.JobID) || ack.ClaimEpoch <= 0 ||
		!validLowerHexDigest(ack.SHA256) || currentVersion == "" ||
		len(currentVersion) > 128 || !safeUpgradeText(currentVersion) ||
		(ack.Status != "staged" && ack.Status != "succeeded" && ack.Status != "failed" && ack.Status != "rolled_back") {
		return ErrInvalidAgentRelease
	}
	var accepted bool
	err := p.pool.QueryRow(ctx, `SELECT public.sentineledr_ack_agent_upgrade(
		$1::uuid,$2::uuid,$3::bigint,$4::text,$5::text,$6::text)`, agentID, ack.JobID,
		ack.ClaimEpoch, ack.SHA256, currentVersion, ack.Status).Scan(&accepted)
	if err != nil {
		return fmt.Errorf("storage: ack agent upgrade: %w", err)
	}
	if !accepted {
		return ErrInvalidAgentRelease
	}
	return nil
}

func (p *Postgres) AuthorizeAgentRelease(ctx context.Context, agentID, digest string) (bool, error) {
	if !ValidLoginUUID(agentID) || len(digest) != 64 || digest != strings.ToLower(digest) {
		return false, ErrInvalidAgentRelease
	}
	var authorized bool
	err := p.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM agent_upgrade_jobs j
		 JOIN agent_releases r ON r.id=j.release_id
		 JOIN agents a ON a.id=j.agent_id AND a.org_id=j.org_id AND a.status<>'revoked'
		 JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id AND s.status<>'revoked' AND s.deleted_at IS NULL
		 WHERE j.agent_id=$1::uuid AND r.sha256=$2 AND j.status IN ('pending','delivered','staged'))`,
		agentID, digest).Scan(&authorized)
	if err != nil {
		return false, fmt.Errorf("storage: authorize agent release: %w", err)
	}
	return authorized, nil
}

func validAgentUpgradeJob(job AgentUpgradeJob) bool {
	if !ValidLoginUUID(job.ID) || !ValidLoginUUID(job.AgentID) || ValidateAgentRelease(job.Release) != nil ||
		job.FromVersion == "" || len(job.FromVersion) > 128 || !safeUpgradeText(job.FromVersion) || job.CreatedAt.IsZero() ||
		job.ClaimEpoch < 0 || job.Status == "pending" && job.ClaimEpoch != 0 ||
		job.Status != "pending" && job.ClaimEpoch <= 0 {
		return false
	}
	switch job.Status {
	case "pending", "delivered", "staged", "reconcile_required", "execution_unknown",
		"cancelled_before_switch", "succeeded", "failed", "rolled_back":
		return true
	default:
		return false
	}
}
