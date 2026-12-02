package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const alertChannelTestProjection = `org_id::text,request_id::text,kind,tested_version,status,
       requested_at,claimed_at,completed_at`

func scanAlertChannelTest(row pgx.Row) (AlertChannelTest, error) {
	var test AlertChannelTest
	var claimedAt, completedAt pgtype.Timestamptz
	if err := row.Scan(&test.OrgID, &test.RequestID, &test.Kind, &test.TestedVersion, &test.Status,
		&test.RequestedAt, &claimedAt, &completedAt); err != nil {
		return AlertChannelTest{}, err
	}
	if claimedAt.Valid {
		value := claimedAt.Time
		test.ClaimedAt = &value
	}
	if completedAt.Valid {
		value := completedAt.Time
		test.CompletedAt = &value
	}
	if err := ValidateAlertChannelTest(test); err != nil {
		return AlertChannelTest{}, err
	}
	return test, nil
}

func (p *Postgres) CreateAlertChannelTest(ctx context.Context, orgID, actorUserID string, in AlertChannelTestInput) (AlertChannelTest, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(actorUserID) || ValidateAlertChannelTestInput(in) != nil {
		return AlertChannelTest{}, ErrInvalidAlertChannelTestResult
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeAlertChannelTestActor(ctx, tx, orgID, actorUserID); err != nil {
		return AlertChannelTest{}, err
	}

	// 全局 request_id 先查再写。同 actor/kind/version 是精确重放；其它语义固定冲突。
	existing, err := scanAlertChannelTest(tx.QueryRow(ctx,
		`SELECT `+alertChannelTestProjection+` FROM alert_channel_tests WHERE request_id=$1::uuid`, in.RequestID))
	if err == nil {
		var existingOrgID, existingActorID string
		err = tx.QueryRow(ctx, `SELECT org_id::text,actor_user_id::text FROM alert_channel_tests WHERE request_id=$1::uuid`, in.RequestID).
			Scan(&existingOrgID, &existingActorID)
		if err != nil {
			return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: inspect replay: %w", err)
		}
		if existingOrgID != orgID || existingActorID != actorUserID ||
			existing.Kind != in.Kind || existing.TestedVersion != in.ExpectedVersion {
			return AlertChannelTest{}, ErrAlertChannelTestConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: replay commit: %w", err)
		}
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: inspect request: %w", err)
	}

	var policyVersion int64
	err = tx.QueryRow(ctx, `SELECT version FROM alert_channels
      WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console FOR UPDATE`, orgID, in.Kind).
		Scan(&policyVersion)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && policyVersion != in.ExpectedVersion {
		return AlertChannelTest{}, ErrAlertChannelTestConflict
	}
	if err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: inspect policy: %w", err)
	}

	test, err := scanAlertChannelTest(tx.QueryRow(ctx, `INSERT INTO alert_channel_tests
      (request_id,org_id,actor_user_id,kind,tested_version,status)
      VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,'queued')
      RETURNING `+alertChannelTestProjection, in.RequestID, orgID, actorUserID, in.Kind, in.ExpectedVersion))
	if isUniqueViolation(err) {
		return AlertChannelTest{}, ErrAlertChannelTestConflict
	}
	if err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: insert: %w", err)
	}
	if ValidateAlertChannelTestForInput(test, in) != nil {
		return AlertChannelTest{}, ErrInvalidAlertChannelTestResult
	}
	if _, err = tx.Exec(ctx, `INSERT INTO audit_logs
      (org_id,user_id,action,target_type,target_id,detail)
      VALUES ($1::uuid,$2::uuid,'alert_channel.test_requested','alert_channel_test',$3,
        jsonb_build_object('version',1,'kind',$4::text,'tested_version',$5::bigint))`,
		orgID, actorUserID, in.RequestID, in.Kind, in.ExpectedVersion); err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: create alert channel test: commit: %w", err)
	}
	return test, nil
}

// alertChannelTestByKindQuery 是 M4.507a 的按通道精确回读语句，也是唯一的回读入口：仅按
// request_id 回读的旧方法 GetAlertChannelTest 已于 M4.510a 删除。org_id 与 kind 同为谓词，
// request_id 虽为全局主键，但他组织或同组织其它通道的请求都只能得到零行。
const alertChannelTestByKindQuery = `SELECT ` + alertChannelTestProjection + ` FROM alert_channel_tests
      WHERE request_id=$1::uuid AND org_id=$2::uuid AND kind=$3`

// GetAlertChannelTestForKind 先复检 owner/admin，再按 org+kind+request_id 读取。零行统一映射为
// ErrAlertChannelTestNotFound；成功值的 request_id/kind 若与输入不符则失败关闭。
func (p *Postgres) GetAlertChannelTestForKind(ctx context.Context, orgID, actorUserID, kind, requestID string) (AlertChannelTest, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(actorUserID) || !validAlertChannelKind(kind) ||
		!ValidLoginUUID(requestID) {
		return AlertChannelTest{}, ErrInvalidAlertChannelTestResult
	}
	if err := p.authorizeAlertChannelTestReader(ctx, orgID, actorUserID); err != nil {
		return AlertChannelTest{}, err
	}
	test, err := scanAlertChannelTest(p.pool.QueryRow(ctx, alertChannelTestByKindQuery, requestID, orgID, kind))
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertChannelTest{}, ErrAlertChannelTestNotFound
	}
	if err != nil {
		return AlertChannelTest{}, fmt.Errorf("storage: get alert channel test: %w", err)
	}
	if test.RequestID != requestID || test.Kind != kind {
		return AlertChannelTest{}, ErrInvalidAlertChannelTestResult
	}
	return test, nil
}

// authorizeAlertChannelTestReader 在回读前复检当前 actor 仍为同组织有效 owner/admin。
func (p *Postgres) authorizeAlertChannelTestReader(ctx context.Context, orgID, actorUserID string) error {
	var actorOK bool
	err := p.pool.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`, actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrAlertChannelTestActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: get alert channel test: authorize: %w", err)
	}
	return nil
}

func authorizeAlertChannelTestActor(ctx context.Context, tx storeTx, orgID, actorUserID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,263))`, orgID); err != nil {
		return fmt.Errorf("storage: alert channel test actor: lock organization: %w", err)
	}
	var actorOK bool
	err := tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`, actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrAlertChannelTestActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: alert channel test actor: authorize: %w", err)
	}
	return nil
}

func (p *Postgres) ClaimAlertChannelTest(ctx context.Context) (AlertChannelTest, bool, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE alert_channel_tests
      SET status='unknown',completed_at=now()
      WHERE request_id IN (
        SELECT request_id FROM alert_channel_tests
        WHERE status='running' AND claimed_at < now()-interval '30 seconds'
        ORDER BY claimed_at,request_id FOR UPDATE SKIP LOCKED LIMIT $1
      )`, MaxAlertChannelTestExpiryBatch); err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: expire: %w", err)
	}

	test, err := scanAlertChannelTest(tx.QueryRow(ctx, `SELECT `+alertChannelTestProjection+`
      FROM alert_channel_tests WHERE status='queued'
      ORDER BY requested_at,request_id FOR UPDATE SKIP LOCKED LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: empty commit: %w", err)
		}
		return AlertChannelTest{}, false, nil
	}
	if err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: select: %w", err)
	}
	if ValidateAlertChannelTest(test) != nil {
		return AlertChannelTest{}, false, ErrInvalidAlertChannelTestResult
	}

	var currentVersion int64
	err = tx.QueryRow(ctx, `SELECT version FROM alert_channels ac
      JOIN alert_channel_tests t ON t.org_id=ac.org_id AND t.kind=ac.kind
      WHERE t.request_id=$1::uuid AND ac.managed_by_console`, test.RequestID).Scan(&currentVersion)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && currentVersion != test.TestedVersion {
		if _, updateErr := tx.Exec(ctx, `UPDATE alert_channel_tests
          SET status='stale',completed_at=now() WHERE request_id=$1::uuid AND status='queued'`, test.RequestID); updateErr != nil {
			return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: mark stale: %w", updateErr)
		}
		if err := tx.Commit(ctx); err != nil {
			return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: stale commit: %w", err)
		}
		return AlertChannelTest{}, false, nil
	}
	if err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: inspect policy: %w", err)
	}

	test, err = scanAlertChannelTest(tx.QueryRow(ctx, `UPDATE alert_channel_tests
      SET status='running',claimed_at=now()
      WHERE request_id=$1::uuid AND status='queued' RETURNING `+alertChannelTestProjection, test.RequestID))
	if err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: update: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertChannelTest{}, false, fmt.Errorf("storage: claim alert channel test: commit: %w", err)
	}
	return test, true, nil
}

func (p *Postgres) CompleteAlertChannelTest(ctx context.Context, requestID, status string) error {
	if !ValidLoginUUID(requestID) || !validAlertChannelTestTerminal(status) {
		return ErrInvalidAlertChannelTestResult
	}
	result, err := p.pool.Exec(ctx, `UPDATE alert_channel_tests SET status=$2,completed_at=now()
      WHERE request_id=$1::uuid AND status='running'`, requestID, status)
	if err != nil {
		return fmt.Errorf("storage: complete alert channel test: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrAlertChannelTestConflict
	}
	return nil
}

var _ AlertChannelTestAPIStore = (*Postgres)(nil)
var _ AlertChannelTestKindReader = (*Postgres)(nil)
var _ AlertChannelTestWorkerStore = (*Postgres)(nil)
