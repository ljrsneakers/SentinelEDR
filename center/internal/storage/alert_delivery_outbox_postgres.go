package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const alertDeliveryRetryProjection = `id::text,source_attempt_id::text,id::text,kind,status,
       requested_at,claimed_at,completed_at`

// alertDeliveryRetryBlockingChild 是“原尝试已占用人工新尝试名额”的唯一谓词（M4.507a），
// 创建复检与投递历史 retry_available 投影共用，避免两侧漂移。queued/materializing/running
// 仍在途；accepted 已被上游接受，再从原尝试发送只是重复；unknown 新尝试保留了自身载荷，
// 应沿该新尝试继续人工重试，形成单链而非从原尝试扇出。只有 unavailable 不占名额：
// Worker 在任何外部投递前即判定载荷或通道不可用并已清空载荷，通道恢复后需允许再次确认。
const alertDeliveryRetryBlockingChild = `child.status<>'unavailable'`

// alertDeliveryRetrySiblingQuery 在来源锁内证明同组织同来源尚无占用名额的人工新尝试。
const alertDeliveryRetrySiblingQuery = `SELECT EXISTS (SELECT 1 FROM alert_delivery_outbox child
      WHERE child.org_id=$1::uuid AND child.source_attempt_id=$2::uuid
        AND ` + alertDeliveryRetryBlockingChild + `)`

// PrepareAlertDeliveryPayload 在 sender 前保存短期密文。相同身份重放保留首次密文，
// 避免随机 nonce 变化把完成未知误判为冲突。
func (p *Postgres) PrepareAlertDeliveryPayload(ctx context.Context, payload AlertDeliveryPayload) error {
	if ValidateAlertDeliveryPayload(payload) != nil {
		return ErrInvalidAlertDeliveryOutbox
	}
	var id string
	err := p.pool.QueryRow(ctx, `INSERT INTO alert_delivery_outbox
	  (id,org_id,finding_id,kind,status,ciphertext,nonce,key_identity,expires_at)
	SELECT $1::uuid,$2::uuid,f.id,$4,'prepared',$5::bytea,$6::bytea,$7::bytea,$8
	  FROM findings f
	  JOIN alert_outbox_key_state keys ON keys.singleton
	 WHERE f.id=$3::uuid AND f.org_id=$2::uuid
	   AND keys.active_key_identity=$7::bytea
    ON CONFLICT (id) DO UPDATE SET status=alert_delivery_outbox.status
      WHERE alert_delivery_outbox.org_id=EXCLUDED.org_id
        AND alert_delivery_outbox.finding_id=EXCLUDED.finding_id
        AND alert_delivery_outbox.kind=EXCLUDED.kind
        AND alert_delivery_outbox.source_attempt_id IS NULL
    RETURNING id::text`, payload.ID, payload.OrgID, payload.FindingID, payload.Kind,
		payload.Ciphertext, payload.Nonce, payload.KeyIdentity, payload.ExpiresAt).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && id != payload.ID {
		return ErrInvalidAlertDeliveryOutbox
	}
	if err != nil {
		return fmt.Errorf("storage: prepare alert delivery payload: %w", err)
	}
	return nil
}

func (p *Postgres) CompleteAlertDeliveryPayload(ctx context.Context, attemptID, status string) error {
	if !ValidLoginUUID(attemptID) || (status != AlertOutboxAccepted && status != AlertOutboxUnknown) {
		return ErrInvalidAlertDeliveryOutbox
	}
	result, err := p.pool.Exec(ctx, `UPDATE alert_delivery_outbox SET
      status=CASE WHEN status='prepared' THEN $2 ELSE status END,
	  completed_at=CASE WHEN status='prepared' THEN statement_timestamp() ELSE completed_at END,
	  ciphertext=CASE WHEN status='prepared' AND $2='accepted' THEN ''::bytea ELSE ciphertext END,
	  nonce=CASE WHEN status='prepared' AND $2='accepted' THEN ''::bytea ELSE nonce END,
	  key_identity=CASE WHEN status='prepared' AND $2='accepted' THEN ''::bytea ELSE key_identity END
    WHERE id=$1::uuid AND source_attempt_id IS NULL
      AND (status='prepared' OR status=$2)`, attemptID, status)
	if err != nil {
		return fmt.Errorf("storage: complete alert delivery payload: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}

// CreateAlertDeliveryRetry 只在来源投递当前可诚实投影为 unknown、密文尚未过期时，
// 原子创建一个 body-free queued 请求并追加固定审计。request_id 精确重放不重复审计；
// 同一原尝试已有占用名额的人工新尝试时，其它 request_id 固定冲突且零写入。
func (p *Postgres) CreateAlertDeliveryRetry(ctx context.Context, in AlertDeliveryRetryInput) (AlertDeliveryRetry, error) {
	if ValidateAlertDeliveryRetryInput(in) != nil {
		return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// API 无表级 UPDATE 权限，不能借 SELECT FOR UPDATE 扩大能力。两个固定顺序的
	// 事务 advisory lock 只串行化同一请求/来源的管理面创建，不赋予数据修改权。
	if _, err := tx.Exec(ctx, `SELECT
      pg_advisory_xact_lock(hashtextextended($1::text,372)),
      pg_advisory_xact_lock(hashtextextended($2::text,373))`, in.RequestID, in.SourceAttemptID); err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: lock: %w", err)
	}

	var actorOK bool
	err = tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`, in.ActorUserID, in.OrgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryActor
	}
	if err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: authorize: %w", err)
	}
	// 响应丢失后的精确 request_id 重放先于来源状态/过期重算；同一身份只返回
	// 已冻结请求，不重复审计，也不因时钟推进变成 409/410。
	var replay AlertDeliveryRetry
	err = scanAlertDeliveryRetry(tx.QueryRow(ctx, `SELECT `+alertDeliveryRetryProjection+`
      FROM alert_delivery_outbox
      WHERE id=$1::uuid AND org_id=$2::uuid AND actor_user_id=$3::uuid
		AND source_attempt_id=$4::uuid`, in.RequestID, in.OrgID, in.ActorUserID, in.SourceAttemptID), &replay)
	if err == nil {
		if ValidateAlertDeliveryRetry(replay) != nil {
			return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
		}
		if err := tx.Commit(ctx); err != nil {
			return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: replay commit: %w", err)
		}
		return replay, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: replay: %w", err)
	}

	var findingID, kind, outboxStatus string
	var expiresAt time.Time
	var effectiveUnknown, unexpired bool
	err = tx.QueryRow(ctx, `SELECT a.finding_id::text,a.kind,o.status,o.expires_at,
	        (a.status='unknown' OR (a.status='running'
	          AND a.attempted_at < statement_timestamp()-interval '2 minutes')),
	        o.expires_at > statement_timestamp()
	      FROM alert_delivery_attempts a
      JOIN alert_delivery_outbox o ON o.id=a.id AND o.org_id=a.org_id
		WHERE a.id=$1::uuid AND a.org_id=$2::uuid`, in.SourceAttemptID, in.OrgID).
		Scan(&findingID, &kind, &outboxStatus, &expiresAt, &effectiveUnknown, &unexpired)
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryNotFound
	}
	if err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: inspect source: %w", err)
	}
	// API 只能依据无正文元数据判定候选资格；密文与 nonce 的完整性由 Worker 在
	// 一次性领取后验证。这样管理面无需也不能读取任何告警正文密文字节。
	if !effectiveUnknown ||
		(outboxStatus != AlertOutboxPrepared && outboxStatus != AlertOutboxRunning && outboxStatus != AlertOutboxUnknown) {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryConflict
	}
	if !unexpired {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryExpired
	}
	// M4.507a：一个有效 unknown 原尝试至多派生一个人工新尝试（#330），不同 request_id
	// 不得从同一原尝试扇出重复发送。来源 advisory lock 已串行化同来源的全部管理面创建，
	// 故本语句（锁后新快照）可见全部已提交的兄弟请求。
	var siblingExists bool
	if err := tx.QueryRow(ctx, alertDeliveryRetrySiblingQuery, in.OrgID, in.SourceAttemptID).
		Scan(&siblingExists); err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: inspect siblings: %w", err)
	}
	if siblingExists {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryConflict
	}

	var retry AlertDeliveryRetry
	err = scanAlertDeliveryRetry(tx.QueryRow(ctx, `INSERT INTO alert_delivery_outbox
      (id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,expires_at)
    VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5::uuid,$6::uuid,'queued',$7)
    ON CONFLICT (id) DO NOTHING
    RETURNING `+alertDeliveryRetryProjection, in.RequestID, in.OrgID, findingID, kind,
		in.SourceAttemptID, in.ActorUserID, expiresAt), &retry)
	if errors.Is(err, pgx.ErrNoRows) {
		err = scanAlertDeliveryRetry(tx.QueryRow(ctx, `SELECT `+alertDeliveryRetryProjection+`
        FROM alert_delivery_outbox
        WHERE id=$1::uuid AND org_id=$2::uuid AND actor_user_id=$3::uuid
          AND source_attempt_id=$4::uuid`, in.RequestID, in.OrgID, in.ActorUserID,
			in.SourceAttemptID), &retry)
		if errors.Is(err, pgx.ErrNoRows) {
			return AlertDeliveryRetry{}, ErrAlertDeliveryRetryConflict
		}
		if err != nil {
			return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: concurrent replay: %w", err)
		}
		if ValidateAlertDeliveryRetry(retry) != nil {
			return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
		}
		if err := tx.Commit(ctx); err != nil {
			return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: replay commit: %w", err)
		}
		return retry, nil
	}
	if err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: insert: %w", err)
	}
	if ValidateAlertDeliveryRetry(retry) != nil {
		return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
      (org_id,user_id,action,target_type,target_id,detail)
    VALUES ($1::uuid,$2::uuid,'alert_delivery.retry_requested','alert_delivery',$3,
      jsonb_build_object('version',1,'request_id',$4::text,'attempt_id',$4::text,'kind',$5::text))`,
		in.OrgID, in.ActorUserID, in.SourceAttemptID, in.RequestID, kind); err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: create alert delivery retry: commit: %w", err)
	}
	return retry, nil
}

func (p *Postgres) GetAlertDeliveryRetry(ctx context.Context, orgID, requestID string) (AlertDeliveryRetry, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(requestID) {
		return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
	}
	var retry AlertDeliveryRetry
	err := scanAlertDeliveryRetry(p.pool.QueryRow(ctx, `SELECT `+alertDeliveryRetryProjection+`
      FROM alert_delivery_outbox
      WHERE id=$1::uuid AND org_id=$2::uuid AND source_attempt_id IS NOT NULL`, requestID, orgID), &retry)
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertDeliveryRetry{}, ErrAlertDeliveryRetryNotFound
	}
	if err != nil {
		return AlertDeliveryRetry{}, fmt.Errorf("storage: get alert delivery retry: %w", err)
	}
	if ValidateAlertDeliveryRetry(retry) != nil {
		return AlertDeliveryRetry{}, ErrInvalidAlertDeliveryOutbox
	}
	return retry, nil
}

// ClaimAlertDeliveryRetry 只认领 queued。过期/陈旧 materializing 先收敛为 unavailable，
// 永不重新领取；随后返回来源密文供 Worker 在包内 AEAD 边界解密。
func (p *Postgres) ClaimAlertDeliveryRetry(ctx context.Context) (AlertDeliveryRetryClaim, bool, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertDeliveryRetryClaim{}, false, fmt.Errorf("storage: claim alert delivery retry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `WITH stale AS (
      SELECT id,status FROM alert_delivery_outbox
      WHERE source_attempt_id IS NOT NULL AND status IN ('materializing','running')
        AND claimed_at < statement_timestamp()-interval '2 minutes'
      ORDER BY claimed_at,id LIMIT 100 FOR UPDATE SKIP LOCKED
    )
		UPDATE alert_delivery_outbox o SET
		status=CASE WHEN stale.status='materializing' THEN 'unavailable' ELSE 'unknown' END,
      completed_at=statement_timestamp()
      FROM stale WHERE o.id=stale.id`); err != nil {
		return AlertDeliveryRetryClaim{}, false, fmt.Errorf("storage: claim alert delivery retry: expire: %w", err)
	}

	var claim AlertDeliveryRetryClaim
	row := tx.QueryRow(ctx, `WITH candidate AS (
      SELECT id FROM alert_delivery_outbox
      WHERE source_attempt_id IS NOT NULL AND status='queued'
        AND expires_at > statement_timestamp()
      ORDER BY requested_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
    ), claimed AS (
      UPDATE alert_delivery_outbox o SET status='materializing',claimed_at=statement_timestamp()
      FROM candidate c WHERE o.id=c.id
      RETURNING o.id,o.org_id,o.finding_id,o.kind,o.source_attempt_id,o.status,
                o.requested_at,o.claimed_at,o.completed_at,o.expires_at
    )
    SELECT c.id::text,c.source_attempt_id::text,c.id::text,c.kind,c.status,
           c.requested_at,c.claimed_at,c.completed_at,c.org_id::text,c.finding_id::text,
	       s.ciphertext,s.nonce,s.key_identity,s.expires_at
      FROM claimed c
      JOIN alert_delivery_outbox s ON s.id=c.source_attempt_id`)
	err = row.Scan(&claim.RequestID, &claim.SourceAttemptID, &claim.AttemptID, &claim.Kind,
		&claim.Status, &claim.RequestedAt, &claim.ClaimedAt, &claim.CompletedAt,
		&claim.OrgID, &claim.FindingID, &claim.Ciphertext, &claim.Nonce, &claim.KeyIdentity, &claim.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return AlertDeliveryRetryClaim{}, false, fmt.Errorf("storage: claim alert delivery retry: empty commit: %w", err)
		}
		return AlertDeliveryRetryClaim{}, false, nil
	}
	if err != nil {
		return AlertDeliveryRetryClaim{}, false, fmt.Errorf("storage: claim alert delivery retry: query: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertDeliveryRetryClaim{}, false, fmt.Errorf("storage: claim alert delivery retry: commit: %w", err)
	}
	// 即使来源密文异常也先冻结 materializing：Worker 会把该请求一次性收敛为
	// unavailable。这里回滚会让 queued 被下一拍再次领取，构成隐式自动重试。
	return claim, true, nil
}

func (p *Postgres) MarkAlertDeliveryRetryUnavailable(ctx context.Context, attemptID string) error {
	if !ValidLoginUUID(attemptID) {
		return ErrInvalidAlertDeliveryOutbox
	}
	result, err := p.pool.Exec(ctx, `UPDATE alert_delivery_outbox
      SET status='unavailable',completed_at=statement_timestamp()
      WHERE id=$1::uuid AND source_attempt_id IS NOT NULL AND status='materializing'`, attemptID)
	if err != nil {
		return fmt.Errorf("storage: mark alert delivery retry unavailable: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidAlertDeliveryOutbox
	}
	return nil
}

// StartAlertDeliveryRetry 在任何 sender 调用前同时持久化新密文与新的 running 历史。
func (p *Postgres) StartAlertDeliveryRetry(ctx context.Context, payload AlertDeliveryPayload, sourceAttemptID string) error {
	if ValidateAlertDeliveryPayload(payload) != nil || !ValidLoginUUID(sourceAttemptID) {
		return ErrInvalidAlertDeliveryOutbox
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: start alert delivery retry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := tx.Exec(ctx, `UPDATE alert_delivery_outbox SET status='running',
	  ciphertext=$4::bytea,nonce=$5::bytea,key_identity=$6::bytea,expires_at=$7
	  WHERE id=$1::uuid AND org_id=$2::uuid AND finding_id=$3::uuid
	    AND source_attempt_id=$8::uuid AND kind=$9 AND status='materializing'
	    AND EXISTS (SELECT 1 FROM alert_outbox_key_state keys
	                WHERE keys.singleton AND keys.active_key_identity=$6::bytea)`,
		payload.ID, payload.OrgID, payload.FindingID, payload.Ciphertext, payload.Nonce,
		payload.KeyIdentity, payload.ExpiresAt, sourceAttemptID, payload.Kind)
	if err != nil {
		return fmt.Errorf("storage: start alert delivery retry: materialize: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidAlertDeliveryOutbox
	}
	if _, err := tx.Exec(ctx, `INSERT INTO alert_delivery_attempts
      (id,org_id,finding_id,kind,status)
    VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'running')`,
		payload.ID, payload.OrgID, payload.FindingID, payload.Kind); err != nil {
		return fmt.Errorf("storage: start alert delivery retry: history: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: start alert delivery retry: commit: %w", err)
	}
	return nil
}

func (p *Postgres) CompleteAlertDeliveryRetry(ctx context.Context, attemptID, status string) error {
	if !ValidLoginUUID(attemptID) || (status != AlertDeliveryAccepted &&
		status != AlertDeliveryUnknown && status != AlertOutboxUnavailable) {
		return ErrInvalidAlertDeliveryOutbox
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: complete alert delivery retry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	historyStatus := status
	if status == AlertOutboxUnavailable {
		historyStatus = AlertDeliveryUnknown
	}
	result, err := tx.Exec(ctx, `UPDATE alert_delivery_attempts SET status=$2,
      completed_at=statement_timestamp()
		WHERE id=$1::uuid AND status='running'`, attemptID, historyStatus)
	if err != nil {
		return fmt.Errorf("storage: complete alert delivery retry: history: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidAlertDeliveryOutbox
	}
	outboxStatus := AlertOutboxUnknown
	switch status {
	case AlertDeliveryAccepted:
		outboxStatus = AlertOutboxAccepted
	case AlertOutboxUnavailable:
		outboxStatus = AlertOutboxUnavailable
	}
	result, err = tx.Exec(ctx, `UPDATE alert_delivery_outbox SET status=$2,
      completed_at=statement_timestamp(),
		ciphertext=CASE WHEN $2 IN ('accepted','unavailable') THEN ''::bytea ELSE ciphertext END,
		nonce=CASE WHEN $2 IN ('accepted','unavailable') THEN ''::bytea ELSE nonce END,
		key_identity=CASE WHEN $2 IN ('accepted','unavailable') THEN ''::bytea ELSE key_identity END
      WHERE id=$1::uuid AND source_attempt_id IS NOT NULL AND status='running'`, attemptID, outboxStatus)
	if err != nil {
		return fmt.Errorf("storage: complete alert delivery retry: outbox: %w", err)
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidAlertDeliveryOutbox
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: complete alert delivery retry: commit: %w", err)
	}
	return nil
}

func (p *Postgres) SweepAlertDeliveryOutbox(ctx context.Context) (int64, error) {
	var deleted int64
	if err := p.pool.QueryRow(ctx, `SELECT public.sentineledr_sweep_alert_delivery_outbox()`).Scan(&deleted); err != nil {
		return 0, fmt.Errorf("storage: sweep alert delivery outbox: %w", err)
	}
	if deleted < 0 || deleted > 1000 {
		return 0, ErrInvalidAlertDeliveryOutbox
	}
	return deleted, nil
}

// ReconcileAlertOutboxKeys 以数据库单例状态冻结轮换阶段。只有
// active -> prepared -> activated -> active 的相邻转换可提交；activate 的交换
// 同时使旧 Worker 的后续密文写入因 active identity 不匹配而失败关闭。
func (p *Postgres) ReconcileAlertOutboxKeys(ctx context.Context, active, previous []byte) (AlertOutboxKeyStatus, error) {
	if !validAlertOutboxKeyPair(active, previous) {
		return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
	}
	previous = nonNilAlertOutboxIdentity(previous)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(37390)`); err != nil {
		return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: lock: %w", err)
	}
	var phase string
	var databaseActive, databasePrevious []byte
	err = tx.QueryRow(ctx, `SELECT phase,active_key_identity,previous_key_identity
	  FROM alert_outbox_key_state WHERE singleton FOR UPDATE`).Scan(&phase, &databaseActive, &databasePrevious)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := tx.Exec(ctx, `INSERT INTO alert_outbox_key_state
		  (singleton,phase,active_key_identity,previous_key_identity)
		VALUES (true,$1,$2::bytea,$3::bytea)`, initialAlertOutboxKeyPhase(previous), active, previous); err != nil {
			return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: initialize: %w", err)
		}
		zeroIdentity := make([]byte, AlertOutboxKeyIdentityBytes)
		if _, err := tx.Exec(ctx, `UPDATE alert_delivery_outbox SET key_identity=$1::bytea
		  WHERE key_identity=$2::bytea AND octet_length(ciphertext)>0`, active, zeroIdentity); err != nil {
			return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: bind legacy: %w", err)
		}
		phase = initialAlertOutboxKeyPhase(previous)
		databaseActive = append([]byte(nil), active...)
		databasePrevious = append([]byte(nil), previous...)
	} else if err != nil {
		return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: read: %w", err)
	} else {
		nextPhase, transitionOK := nextAlertOutboxKeyPhase(phase, databaseActive, databasePrevious, active, previous)
		if !transitionOK {
			return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
		}
		if nextPhase == "active" && len(databasePrevious) != 0 && len(previous) == 0 {
			count, countErr := countUnexpiredAlertOutboxPayloads(ctx, tx, databasePrevious)
			if countErr != nil {
				return AlertOutboxKeyStatus{}, countErr
			}
			if count != 0 {
				return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyRetirement
			}
		}
		if phase != nextPhase || !bytes.Equal(databaseActive, active) || !bytes.Equal(databasePrevious, previous) {
			result, updateErr := tx.Exec(ctx, `UPDATE alert_outbox_key_state SET
			  phase=$1,active_key_identity=$2::bytea,previous_key_identity=$3::bytea,
			  generation=generation+1,updated_at=statement_timestamp()
			WHERE singleton AND phase=$4 AND active_key_identity=$5::bytea
			  AND previous_key_identity=$6::bytea`, nextPhase, active, previous,
				phase, databaseActive, databasePrevious)
			if updateErr != nil {
				return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: transition: %w", updateErr)
			}
			if result.RowsAffected() != 1 {
				return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
			}
			phase = nextPhase
			databaseActive = append([]byte(nil), active...)
			databasePrevious = append([]byte(nil), previous...)
		}
	}
	status, err := alertOutboxKeyStatus(ctx, tx, phase, databaseActive, databasePrevious, active, previous)
	if err != nil {
		return AlertOutboxKeyStatus{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertOutboxKeyStatus{}, fmt.Errorf("storage: reconcile alert outbox keys: commit: %w", err)
	}
	return status, nil
}

func (p *Postgres) GetAlertOutboxKeyStatus(ctx context.Context, active, previous []byte) (AlertOutboxKeyStatus, error) {
	if !validAlertOutboxKeyPair(active, previous) {
		return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
	}
	previous = nonNilAlertOutboxIdentity(previous)
	var phase string
	var databaseActive, databasePrevious []byte
	err := p.pool.QueryRow(ctx, `SELECT phase,active_key_identity,previous_key_identity
	  FROM alert_outbox_key_state WHERE singleton`).Scan(&phase, &databaseActive, &databasePrevious)
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
	}
	if err != nil {
		return AlertOutboxKeyStatus{}, fmt.Errorf("storage: read alert outbox key status: %w", err)
	}
	return alertOutboxKeyStatus(ctx, p.pool, phase, databaseActive, databasePrevious, active, previous)
}

type alertOutboxKeyQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func alertOutboxKeyStatus(ctx context.Context, query alertOutboxKeyQuerier, phase string,
	databaseActive, databasePrevious, active, previous []byte,
) (AlertOutboxKeyStatus, error) {
	if !validAlertOutboxKeyState(phase, databaseActive, databasePrevious) || !bytes.Equal(databaseActive, active) ||
		!bytes.Equal(databasePrevious, previous) {
		return AlertOutboxKeyStatus{}, ErrAlertOutboxKeyState
	}
	count := int64(0)
	if len(previous) != 0 {
		var err error
		count, err = countUnexpiredAlertOutboxPayloads(ctx, query, previous)
		if err != nil {
			return AlertOutboxKeyStatus{}, err
		}
	}
	return AlertOutboxKeyStatus{Phase: phase, UnexpiredPreviousPayloads: count,
		RetirementReady: phase == "activated" && len(previous) != 0 && count == 0}, nil
}

func countUnexpiredAlertOutboxPayloads(ctx context.Context, query alertOutboxKeyQuerier, identity []byte) (int64, error) {
	var count int64
	err := query.QueryRow(ctx, `SELECT count(*)::bigint FROM alert_delivery_outbox
	  WHERE key_identity=$1::bytea AND octet_length(ciphertext)>0
	    AND expires_at>statement_timestamp()`, identity).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("storage: count alert outbox previous payloads: %w", err)
	}
	if count < 0 {
		return 0, ErrAlertOutboxKeyState
	}
	return count, nil
}

func validAlertOutboxKeyPair(active, previous []byte) bool {
	zero := make([]byte, AlertOutboxKeyIdentityBytes)
	return len(active) == AlertOutboxKeyIdentityBytes && !bytes.Equal(active, zero) &&
		(len(previous) == 0 || len(previous) == AlertOutboxKeyIdentityBytes &&
			!bytes.Equal(previous, zero) && !bytes.Equal(active, previous))
}

func nonNilAlertOutboxIdentity(identity []byte) []byte {
	if len(identity) == 0 {
		return []byte{}
	}
	return identity
}

func initialAlertOutboxKeyPhase(previous []byte) string {
	if len(previous) == 0 {
		return "active"
	}
	return "prepared"
}

func validAlertOutboxKeyPhase(phase string) bool {
	return phase == "active" || phase == "prepared" || phase == "activated"
}

func validAlertOutboxKeyState(phase string, active, previous []byte) bool {
	return validAlertOutboxKeyPhase(phase) && validAlertOutboxKeyPair(active, previous) &&
		(phase == "active") == (len(previous) == 0)
}

func nextAlertOutboxKeyPhase(phase string, databaseActive, databasePrevious, active, previous []byte) (string, bool) {
	if !validAlertOutboxKeyState(phase, databaseActive, databasePrevious) {
		return "", false
	}
	if bytes.Equal(databaseActive, active) && bytes.Equal(databasePrevious, previous) {
		return phase, true
	}
	switch phase {
	case "active":
		if bytes.Equal(databaseActive, active) && len(databasePrevious) == 0 && len(previous) != 0 {
			return "prepared", true
		}
	case "prepared":
		if bytes.Equal(databaseActive, previous) && bytes.Equal(databasePrevious, active) {
			return "activated", true
		}
	case "activated":
		if bytes.Equal(databaseActive, active) && len(previous) == 0 {
			return "active", true
		}
		if bytes.Equal(databaseActive, previous) && bytes.Equal(databasePrevious, active) {
			return "prepared", true
		}
	}
	return "", false
}

func scanAlertDeliveryRetry(row pgx.Row, retry *AlertDeliveryRetry) error {
	return row.Scan(&retry.RequestID, &retry.SourceAttemptID, &retry.AttemptID, &retry.Kind,
		&retry.Status, &retry.RequestedAt, &retry.ClaimedAt, &retry.CompletedAt)
}

var _ AlertDeliveryOutboxWriter = (*Postgres)(nil)
var _ AlertDeliveryRetryAPIStore = (*Postgres)(nil)
var _ AlertDeliveryRetryWorkerStore = (*Postgres)(nil)
var _ AlertDeliveryOutboxRetentionStore = (*Postgres)(nil)
var _ AlertOutboxKeyStore = (*Postgres)(nil)
