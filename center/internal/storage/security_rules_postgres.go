package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sentineledr/center/internal/rules"
)

const boundedSecurityRuleColumns = `id::text,
       CASE WHEN octet_length(name) BETWEEN 1 AND $3 THEN name ELSE '' END,
       CASE WHEN octet_length(category) BETWEEN 1 AND $4 THEN category ELSE '' END,
       CASE WHEN jsonb_typeof(conditions)='object' AND octet_length(conditions::text)<=$5
            THEN conditions ELSE '{}'::jsonb END,
       score, severity::text, enabled, version, created_at, updated_at,
       octet_length(name) BETWEEN 1 AND $3
       AND octet_length(category) BETWEEN 1 AND $4
       AND jsonb_typeof(conditions)='object' AND octet_length(conditions::text)<=$5`

// ListSecurityRules 分页返回当前租户由 event-v1 控制台管理的规则历史。
func (p *Postgres) ListSecurityRules(ctx context.Context, q SecurityRuleQuery) ([]rules.Rule, error) {
	limit := ClampSecurityRuleLimit(q.Limit)
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	query := `SELECT ` + boundedSecurityRuleColumns + `
          FROM security_rules
         WHERE org_id=$1 AND conditions->>'schema'=$2
         ORDER BY enabled DESC, severity DESC, score DESC, name COLLATE "C" ASC, id ASC
         LIMIT $6 OFFSET $7`
	return p.readSecurityRules(ctx, query, limit, false,
		q.OrgID, rules.SchemaEventV1, MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes,
		MaxSecurityRuleConditionsBytes, limit, offset)
}

// ListEnabledSecurityRules 返回 Worker 可执行的启用规则。
func (p *Postgres) ListEnabledSecurityRules(ctx context.Context, orgID string) ([]rules.Rule, error) {
	query := `SELECT ` + boundedSecurityRuleColumns + `
          FROM security_rules
         WHERE org_id=$1 AND conditions->>'schema'=$2 AND enabled
         ORDER BY severity DESC, score DESC, id ASC
         LIMIT $6`
	return p.readSecurityRules(ctx, query, MaxEnabledSecurityRules+1, true,
		orgID, rules.SchemaEventV1, MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes,
		MaxSecurityRuleConditionsBytes, MaxEnabledSecurityRules+1)
}

func (p *Postgres) readSecurityRules(ctx context.Context, query string, limit int, enabledOnly bool, args ...any) ([]rules.Rule, error) {
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list security rules: %w", err)
	}
	defer rows.Close()

	out := make([]rules.Rule, 0, limit)
	for rows.Next() {
		if len(out) >= limit {
			return nil, ErrInvalidSecurityRuleResult
		}
		rule, fieldsOK, err := scanBoundedSecurityRule(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list security rules: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidSecurityRuleResult
		}
		out = append(out, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list security rules: rows: %w", err)
	}
	if enabledOnly {
		if err := ValidateEnabledSecurityRules(out); err != nil {
			return nil, err
		}
	} else if err := ValidateSecurityRuleList(out, limit); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateSecurityRule 新建租户增量规则。条件已由 API 归一化，数据库唯一索引负责
// 关闭并发同名创建窗口；启用规则还在按组织 advisory transaction lock 下原子占用容量。
// 当前有效 actor、规则与 security_rule.created 固定事实在同一事务提交。
func (p *Postgres) CreateSecurityRule(ctx context.Context, orgID, actorUserID string, in rules.Input) (rules.Rule, error) {
	conditions, err := json.Marshal(in.Conditions)
	if err != nil {
		return rules.Rule{}, fmt.Errorf("storage: create security rule: marshal conditions: %w", err)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return rules.Rule{}, fmt.Errorf("storage: create security rule: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := authorizeSecurityRuleActor(ctx, tx, orgID, actorUserID); err != nil {
		return rules.Rule{}, err
	}

	if in.Enabled {
		if err := reserveEnabledSecurityRuleCapacity(ctx, tx, orgID); err != nil {
			return rules.Rule{}, err
		}
	}
	row := tx.QueryRow(ctx, `INSERT INTO security_rules
          (org_id, name, category, conditions, score, severity, enabled)
        VALUES ($1,$2,$3,$4::jsonb,$5,$6::severity_t,$7)
        RETURNING `+boundedSecurityRuleColumnsFor(8, 9, 10),
		orgID, in.Name, in.Category, string(conditions), in.Score, in.Severity, in.Enabled,
		MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes)
	rule, fieldsOK, err := scanBoundedSecurityRule(row)
	if err != nil {
		if isUniqueViolation(err) {
			return rules.Rule{}, ErrSecurityRuleNameConflict
		}
		return rules.Rule{}, fmt.Errorf("storage: create security rule: %w", err)
	}
	if !fieldsOK || ValidateSecurityRule(rule) != nil || rule.Version != 1 {
		return rules.Rule{}, ErrInvalidSecurityRuleResult
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
       (org_id,user_id,action,target_type,target_id,detail)
     VALUES ($1::uuid,$2::uuid,'security_rule.created','security_rule',$3,
       jsonb_build_object('version',1,'result_version',$4::bigint,
         'enabled',$5::boolean,'severity',$6::text,'score',$7::integer))`,
		orgID, actorUserID, rule.ID, rule.Version, rule.Enabled, rule.Severity, rule.Score); err != nil {
		return rules.Rule{}, fmt.Errorf("storage: create security rule: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return rules.Rule{}, fmt.Errorf("storage: create security rule: commit: %w", err)
	}
	return rule, nil
}

// UpdateSecurityRule 用版本号做 compare-and-swap。org_id 同时进入 WHERE，跨租户 id
// 永远表现为冲突/不存在，绝不泄露其它租户的规则；成功结果与
// security_rule.updated 固定事实在同一事务提交。
func (p *Postgres) UpdateSecurityRule(ctx context.Context, orgID, actorUserID, id string, expectedVersion int, in rules.Input) (rules.Rule, error) {
	conditions, err := json.Marshal(in.Conditions)
	if err != nil {
		return rules.Rule{}, fmt.Errorf("storage: update security rule: marshal conditions: %w", err)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return rules.Rule{}, fmt.Errorf("storage: update security rule: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := authorizeSecurityRuleActor(ctx, tx, orgID, actorUserID); err != nil {
		return rules.Rule{}, err
	}

	if in.Enabled {
		if err := lockSecurityRuleCapacity(ctx, tx, orgID); err != nil {
			return rules.Rule{}, err
		}
		var wasEnabled bool
		err := tx.QueryRow(ctx, `SELECT enabled FROM security_rules
         WHERE org_id=$1 AND id=$2::uuid AND version=$3
           AND conditions->>'schema'=$4
         FOR UPDATE`,
			orgID, id, expectedVersion, rules.SchemaEventV1,
		).Scan(&wasEnabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return rules.Rule{}, ErrSecurityRuleVersionConflict
		}
		if err != nil {
			return rules.Rule{}, fmt.Errorf("storage: update security rule: inspect current state: %w", err)
		}
		if !wasEnabled {
			if err := checkEnabledSecurityRuleCapacity(ctx, tx, orgID); err != nil {
				return rules.Rule{}, err
			}
		}
	}

	row := tx.QueryRow(ctx, `UPDATE security_rules
       SET name=$4, category=$5, conditions=$6::jsonb, score=$7,
           severity=$8::severity_t, enabled=$9, version=version+1, updated_at=now()
     WHERE org_id=$1 AND id=$2::uuid AND version=$3
       AND conditions->>'schema'=$10
     RETURNING `+boundedSecurityRuleColumnsFor(11, 12, 13),
		orgID, id, expectedVersion, in.Name, in.Category, string(conditions), in.Score,
		in.Severity, in.Enabled, rules.SchemaEventV1,
		MaxSecurityRuleNameBytes, MaxSecurityRuleTokenBytes, MaxSecurityRuleConditionsBytes)
	rule, fieldsOK, err := scanBoundedSecurityRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return rules.Rule{}, ErrSecurityRuleVersionConflict
	}
	if err != nil {
		if isUniqueViolation(err) {
			return rules.Rule{}, ErrSecurityRuleNameConflict
		}
		return rules.Rule{}, fmt.Errorf("storage: update security rule: %w", err)
	}
	if !fieldsOK || ValidateSecurityRule(rule) != nil || rule.Version != expectedVersion+1 {
		return rules.Rule{}, ErrInvalidSecurityRuleResult
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
       (org_id,user_id,action,target_type,target_id,detail)
     VALUES ($1::uuid,$2::uuid,'security_rule.updated','security_rule',$3,
       jsonb_build_object('version',1,'from_version',$4::bigint,'result_version',$5::bigint,
         'enabled',$6::boolean,'severity',$7::text,'score',$8::integer))`,
		orgID, actorUserID, rule.ID, expectedVersion, rule.Version,
		rule.Enabled, rule.Severity, rule.Score); err != nil {
		return rules.Rule{}, fmt.Errorf("storage: update security rule: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return rules.Rule{}, fmt.Errorf("storage: update security rule: commit: %w", err)
	}
	return rule, nil
}

func authorizeSecurityRuleActor(ctx context.Context, tx storeTx, orgID, actorUserID string) error {
	if !ValidLoginUUID(actorUserID) {
		return ErrSecurityRuleActorUnauthorized
	}
	// 与账号管理共用组织锁，防止规则提交期间 actor 被并发停用、删除或降级。
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 263))`, orgID); err != nil {
		return fmt.Errorf("storage: security rule actor: lock organization: %w", err)
	}
	// M4.507a：与告警策略（M4.487a）、凭据写入和人工重试同构，路由层 RequireRole(admin)
	// 之外在同一事务锁内复检当前角色，收窄中间件校验后、存储事务前被降级的 TOCTOU 窗口。
	var actorOK bool
	err := tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`,
		actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrSecurityRuleActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: security rule actor: authorize: %w", err)
	}
	return nil
}

const securityRuleCapacityLockSeed int64 = 0x53454452554c4553

func reserveEnabledSecurityRuleCapacity(ctx context.Context, tx storeTx, orgID string) error {
	if err := lockSecurityRuleCapacity(ctx, tx, orgID); err != nil {
		return err
	}
	return checkEnabledSecurityRuleCapacity(ctx, tx, orgID)
}

func lockSecurityRuleCapacity(ctx context.Context, tx storeTx, orgID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, $2))`,
		orgID, securityRuleCapacityLockSeed); err != nil {
		return fmt.Errorf("storage: security rule capacity: lock: %w", err)
	}
	return nil
}

func checkEnabledSecurityRuleCapacity(ctx context.Context, tx storeTx, orgID string) error {
	var full bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
         SELECT 1 FROM security_rules
          WHERE org_id=$1 AND enabled AND conditions->>'schema'='event-v1'
          OFFSET $2 LIMIT 1
       )`,
		orgID, MaxEnabledSecurityRules-1,
	).Scan(&full); err != nil {
		return fmt.Errorf("storage: security rule capacity: probe: %w", err)
	}
	if full {
		return ErrSecurityRuleEnabledCapacity
	}
	return nil
}

func boundedSecurityRuleColumnsFor(nameParam, tokenParam, conditionsParam int) string {
	return fmt.Sprintf(`id::text,
       CASE WHEN octet_length(name) BETWEEN 1 AND $%d THEN name ELSE '' END,
       CASE WHEN octet_length(category) BETWEEN 1 AND $%d THEN category ELSE '' END,
       CASE WHEN jsonb_typeof(conditions)='object' AND octet_length(conditions::text)<=$%d
            THEN conditions ELSE '{}'::jsonb END,
       score, severity::text, enabled, version, created_at, updated_at,
       octet_length(name) BETWEEN 1 AND $%d
       AND octet_length(category) BETWEEN 1 AND $%d
       AND jsonb_typeof(conditions)='object' AND octet_length(conditions::text)<=$%d`,
		nameParam, tokenParam, conditionsParam, nameParam, tokenParam, conditionsParam)
}

type securityRuleScanner interface {
	Scan(dest ...any) error
}

func scanBoundedSecurityRule(row securityRuleScanner) (rules.Rule, bool, error) {
	var (
		rule       rules.Rule
		conditions []byte
		fieldsOK   bool
	)
	if err := row.Scan(
		&rule.ID, &rule.Name, &rule.Category, &conditions, &rule.Score, &rule.Severity,
		&rule.Enabled, &rule.Version, &rule.CreatedAt, &rule.UpdatedAt, &fieldsOK,
	); err != nil {
		return rules.Rule{}, false, err
	}
	if !fieldsOK || len(conditions) == 0 || len(conditions) > MaxSecurityRuleConditionsBytes || conditions[0] != '{' {
		return rules.Rule{}, false, ErrInvalidSecurityRuleResult
	}
	dec := json.NewDecoder(bytes.NewReader(conditions))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rule.Conditions); err != nil {
		return rules.Rule{}, false, ErrInvalidSecurityRuleResult
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return rules.Rule{}, false, ErrInvalidSecurityRuleResult
	}
	return rule, true, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

var _ SecurityRuleStore = (*Postgres)(nil)
