package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RevokeAgent 永久关闭单个 Agent 的后续接入能力，但保留 UUID、父 Server、证书指纹与
// 历史证据。Owner 复核、Agent 行锁、版本 CAS、revoked tombstone 和固定审计事实必须
// 在同一事务提交；父 Server、证书体系与 Redis cursor 均不在此写面内。
func (p *Postgres) RevokeAgent(ctx context.Context, in RevokeAgentInput) (AgentRevocation, error) {
	if ValidateRevokeAgentInput(in) != nil {
		return AgentRevocation{}, ErrInvalidAssetResult
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// 与账号管理共用组织锁，保证 actor 在本事务提交前不能被另一个 Owner 并发降权/停用。
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, in.OrgID); err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: lock organization: %w", err)
	}
	var actorOK bool
	if err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1::uuid AND org_id=$2::uuid
	      AND role='owner'::user_role_t AND is_active AND deleted_at IS NULL`,
		in.ActorUserID, in.OrgID).Scan(&actorOK); errors.Is(err, pgx.ErrNoRows) {
		return AgentRevocation{}, ErrAgentLifecycleActorUnauthorized
	} else if err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: authorize actor: %w", err)
	}
	if !actorOK {
		return AgentRevocation{}, ErrAgentLifecycleActorUnauthorized
	}

	var current AgentRevocation
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT a.id::text,a.server_id::text,a.status::text,a.lifecycle_version,a.revoked_at
	       FROM agents a JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
	      WHERE a.id=$2::uuid AND a.org_id=$1::uuid FOR UPDATE OF a`,
		in.OrgID, in.AgentID,
	).Scan(&current.ID, &current.ServerID, &current.Status, &current.LifecycleVersion, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRevocation{}, ErrNotFound
	}
	if err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: read target: %w", err)
	}
	if current.LifecycleVersion < 1 || current.LifecycleVersion > 9007199254740991 ||
		!ValidLoginUUID(current.ID) || !ValidLoginUUID(current.ServerID) ||
		(current.Status == "revoked") != (revokedAt != nil) {
		return AgentRevocation{}, ErrInvalidAssetResult
	}

	// 响应丢失后以相同 actor+expected 版本重试，只在精确审计事实存在时回放成功。
	if current.Status == "revoked" {
		if current.LifecycleVersion != in.ExpectedLifecycleVersion+1 || revokedAt == nil {
			return AgentRevocation{}, ErrAgentLifecycleVersionConflict
		}
		var auditOK bool
		if err := tx.QueryRow(ctx, `SELECT true FROM api_audit_activity
		      WHERE org_id=$1::uuid AND actor_user_id=$2 AND action='agent.revoked'
		        AND target_type='agent' AND target_id=$3
		        AND lifecycle_version=$4::bigint AND fields_ok LIMIT 1`,
			in.OrgID, in.ActorUserID, current.ID, current.LifecycleVersion,
		).Scan(&auditOK); errors.Is(err, pgx.ErrNoRows) {
			return AgentRevocation{}, ErrAgentLifecycleVersionConflict
		} else if err != nil {
			return AgentRevocation{}, fmt.Errorf("storage: revoke agent: verify replay: %w", err)
		}
		if !auditOK || !validFindingTime(*revokedAt) {
			return AgentRevocation{}, ErrAgentLifecycleVersionConflict
		}
		current.RevokedAt = *revokedAt
		if ValidateAgentRevocation(current) != nil {
			return AgentRevocation{}, ErrInvalidAssetResult
		}
		if err := tx.Commit(ctx); err != nil {
			return AgentRevocation{}, fmt.Errorf("storage: revoke agent: commit replay: %w", err)
		}
		return current, nil
	}
	if revokedAt != nil || current.LifecycleVersion != in.ExpectedLifecycleVersion {
		return AgentRevocation{}, ErrAgentLifecycleVersionConflict
	}

	var result AgentRevocation
	err = tx.QueryRow(ctx, `UPDATE agents
	         SET status='revoked',lifecycle_version=lifecycle_version+1,revoked_at=now()
	       WHERE id=$1::uuid AND org_id=$2::uuid AND lifecycle_version=$3 AND status<>'revoked'
	       RETURNING id::text,server_id::text,status::text,lifecycle_version,revoked_at`,
		in.AgentID, in.OrgID, in.ExpectedLifecycleVersion,
	).Scan(&result.ID, &result.ServerID, &result.Status, &result.LifecycleVersion, &result.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRevocation{}, ErrAgentLifecycleVersionConflict
	}
	if err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: update: %w", err)
	}
	if ValidateAgentRevocation(result) != nil || result.ID != current.ID || result.ServerID != current.ServerID ||
		result.LifecycleVersion != current.LifecycleVersion+1 {
		return AgentRevocation{}, ErrInvalidAssetResult
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
	       (org_id,user_id,action,target_type,target_id,detail)
	     VALUES ($1::uuid,$2::uuid,'agent.revoked','agent',$3,
	       jsonb_build_object('server_id',$4::text,'lifecycle_version',$5::bigint,'method','owner_api'))`,
		in.OrgID, in.ActorUserID, result.ID, result.ServerID, result.LifecycleVersion); err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentRevocation{}, fmt.Errorf("storage: revoke agent: commit: %w", err)
	}
	return result, nil
}
