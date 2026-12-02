package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ListAlertChannelPolicies 返回指定租户由控制台管理的无密钥策略。
func (p *Postgres) ListAlertChannelPolicies(ctx context.Context, orgID string) ([]AlertChannelPolicy, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id::text,
		        CASE WHEN octet_length(name) BETWEEN 1 AND $2 THEN name ELSE '' END,
		        CASE WHEN octet_length(kind) BETWEEN 1 AND $3 THEN kind ELSE '' END,
		        min_severity::text, enabled, version, created_at, updated_at,
		        octet_length(name) BETWEEN 1 AND $2
		          AND octet_length(kind) BETWEEN 1 AND $3
		          AND kind IN ('telegram','webhook','email') AS fields_ok
		 FROM alert_channels
		 WHERE org_id=$1 AND managed_by_console
		 ORDER BY kind, name, id
		 LIMIT $4`,
		orgID, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes, MaxAlertChannelPolicies+1,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: list alert channel policies: %w", err)
	}
	defer rows.Close()

	out := make([]AlertChannelPolicy, 0)
	for rows.Next() {
		var policy AlertChannelPolicy
		var fieldsOK bool
		if err := rows.Scan(
			&policy.ID,
			&policy.Name,
			&policy.Kind,
			&policy.MinSeverity,
			&policy.Enabled,
			&policy.Version,
			&policy.CreatedAt,
			&policy.UpdatedAt,
			&fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: list alert channel policies: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidAlertChannelPolicyResult
		}
		out = append(out, policy)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list alert channel policies: rows: %w", err)
	}
	if err := ValidateAlertChannelPolicyList(out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpsertAlertChannelPolicy 原子写入每租户、每通道唯一的控制台策略。config 固定为空对象，
// 确保 API 永远不会把告警凭据带入数据库。
func (p *Postgres) UpsertAlertChannelPolicy(ctx context.Context, orgID, actorUserID string, in AlertChannelPolicyInput) (AlertChannelPolicy, error) {
	if err := ValidateAlertChannelPolicyInput(in); err != nil || !ValidLoginUUID(orgID) {
		return AlertChannelPolicy{}, ErrInvalidAlertChannelPolicyResult
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertChannelPolicy{}, fmt.Errorf("storage: upsert alert channel policy: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeAlertPolicyActor(ctx, tx, orgID, actorUserID); err != nil {
		return AlertChannelPolicy{}, err
	}

	var previousSeverity string
	var previousEnabled bool
	if in.ExpectedVersion > 0 {
		err := tx.QueryRow(ctx, `SELECT min_severity::text,enabled FROM alert_channels
      WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console AND version=$3
      FOR UPDATE`, orgID, in.Kind, in.ExpectedVersion).Scan(&previousSeverity, &previousEnabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return AlertChannelPolicy{}, ErrAlertChannelPolicyVersionConflict
		}
		if err != nil {
			return AlertChannelPolicy{}, fmt.Errorf("storage: upsert alert channel policy: inspect current: %w", err)
		}
		if _, ok := validSeverities[previousSeverity]; !ok {
			return AlertChannelPolicy{}, ErrInvalidAlertChannelPolicyResult
		}
	}

	var policy AlertChannelPolicy
	var fieldsOK bool
	var row pgx.Row
	if in.ExpectedVersion == 0 {
		row = tx.QueryRow(ctx, `INSERT INTO alert_channels
        (org_id,name,kind,config,min_severity,enabled,managed_by_console,version)
      VALUES ($1::uuid,$2,$3,'{}'::jsonb,$4,$5,TRUE,1)
      RETURNING id::text,
        CASE WHEN octet_length(name) BETWEEN 1 AND $6 THEN name ELSE '' END,
        CASE WHEN octet_length(kind) BETWEEN 1 AND $7 THEN kind ELSE '' END,
        min_severity::text,enabled,version,created_at,updated_at,
        octet_length(name) BETWEEN 1 AND $6 AND octet_length(kind) BETWEEN 1 AND $7
		  AND kind IN ('telegram','webhook','email') AS fields_ok`, orgID, in.Name, in.Kind,
			in.MinSeverity, in.Enabled, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes)
	} else {
		row = tx.QueryRow(ctx, `UPDATE alert_channels SET name=$4,min_severity=$5,enabled=$6,
        version=version+1,updated_at=now()
      WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console AND version=$3
      RETURNING id::text,
        CASE WHEN octet_length(name) BETWEEN 1 AND $7 THEN name ELSE '' END,
        CASE WHEN octet_length(kind) BETWEEN 1 AND $8 THEN kind ELSE '' END,
        min_severity::text,enabled,version,created_at,updated_at,
        octet_length(name) BETWEEN 1 AND $7 AND octet_length(kind) BETWEEN 1 AND $8
		  AND kind IN ('telegram','webhook','email') AS fields_ok`, orgID, in.Kind, in.ExpectedVersion,
			in.Name, in.MinSeverity, in.Enabled, MaxAlertChannelNameBytes, MaxAlertChannelKindBytes)
	}
	err = row.Scan(&policy.ID, &policy.Name, &policy.Kind, &policy.MinSeverity, &policy.Enabled,
		&policy.Version, &policy.CreatedAt, &policy.UpdatedAt, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) || isUniqueViolation(err) {
		return AlertChannelPolicy{}, ErrAlertChannelPolicyVersionConflict
	}
	if err != nil {
		return AlertChannelPolicy{}, fmt.Errorf("storage: upsert alert channel policy: write: %w", err)
	}
	if !fieldsOK || ValidateAlertChannelPolicyForInput(policy, in) != nil {
		return AlertChannelPolicy{}, ErrInvalidAlertChannelPolicyResult
	}
	if in.ExpectedVersion == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs
        (org_id,user_id,action,target_type,target_id,detail)
      VALUES ($1::uuid,$2::uuid,'alert_policy.created','alert_channel',$3,
        jsonb_build_object('version',1,'kind',$4::text,'result_version',$5::bigint,
          'result_enabled',$6::boolean,'result_min_severity',$7::text))`,
			orgID, actorUserID, policy.ID, policy.Kind, policy.Version, policy.Enabled, policy.MinSeverity)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs
        (org_id,user_id,action,target_type,target_id,detail)
      VALUES ($1::uuid,$2::uuid,'alert_policy.updated','alert_channel',$3,
        jsonb_build_object('version',1,'kind',$4::text,'from_version',$5::bigint,
          'result_version',$6::bigint,'from_enabled',$7::boolean,'result_enabled',$8::boolean,
          'from_min_severity',$9::text,'result_min_severity',$10::text))`,
			orgID, actorUserID, policy.ID, policy.Kind, in.ExpectedVersion, policy.Version,
			previousEnabled, policy.Enabled, previousSeverity, policy.MinSeverity)
	}
	if err != nil {
		return AlertChannelPolicy{}, fmt.Errorf("storage: upsert alert channel policy: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertChannelPolicy{}, fmt.Errorf("storage: upsert alert channel policy: commit: %w", err)
	}
	return policy, nil
}

func authorizeAlertPolicyActor(ctx context.Context, tx storeTx, orgID, actorUserID string) error {
	if !ValidLoginUUID(actorUserID) {
		return ErrAlertChannelPolicyActorUnauthorized
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,263))`, orgID); err != nil {
		return fmt.Errorf("storage: alert channel policy actor: lock organization: %w", err)
	}
	// 与凭据写入、人工重试同构：路由层 RequireRole(admin) 之外，在同一事务锁内复检
	// 当前角色，收窄中间件校验后、存储事务前被降级的 TOCTOU 窗口。
	var actorOK bool
	err := tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`,
		actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrAlertChannelPolicyActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: alert channel policy actor: authorize: %w", err)
	}
	return nil
}

// GetAlertPolicyDecision 返回 Worker 的最小策略投影。无控制台策略不是错误，而是显式
// 返回 Configured=false，以便升级后继续沿用原有环境变量全局策略。
func (p *Postgres) GetAlertPolicyDecision(ctx context.Context, orgID, kind string) (AlertPolicyDecision, error) {
	var decision AlertPolicyDecision
	err := p.pool.QueryRow(ctx,
		`SELECT enabled, min_severity::text
		 FROM alert_channels
		 WHERE org_id=$1 AND kind=$2 AND managed_by_console`,
		orgID, kind,
	).Scan(&decision.Enabled, &decision.MinSeverity)
	switch {
	case err == nil:
		decision.Configured = true
		return decision, nil
	case errors.Is(err, pgx.ErrNoRows):
		return AlertPolicyDecision{}, nil
	default:
		return AlertPolicyDecision{}, fmt.Errorf("storage: get alert policy decision: %w", err)
	}
}

var _ AlertChannelPolicyStore = (*Postgres)(nil)
