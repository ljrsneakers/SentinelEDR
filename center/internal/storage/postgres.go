package storage

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sentineledr/center/internal/model"
)

var errInvalidEventSequence = errors.New("storage: invalid event sequence")

// PgxPool is the subset of *pgxpool.Pool that the store depends on. Narrowing to
// this interface lets tests inject a mock (e.g. pgxmock's PgxPoolIface) while the
// production path uses a real connection pool; both satisfy it.
type PgxPool interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
	Ping(ctx context.Context) error
	Close()
}

// storePool 是 Postgres 实现内部唯一可见的运行期 SQL 能力。它刻意把事务返回值
// 收窄为 storeTx，禁止未来代码通过 pgx.Tx.Conn/CopyFrom/SendBatch 等旁路总期限。
type storePool interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (storeTx, error)
	Ping(ctx context.Context) error
	Close()
}

type storeTx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// Postgres is the pgx-backed implementation of Store. It is safe for concurrent
// use: the underlying pool serializes connection checkout, and every method uses
// its own connection/transaction.
type Postgres struct {
	pool storePool
	log  *slog.Logger
}

const certificateFingerprintHexBytes = 64

// New 在共享 URL/TLS/资源边界后建立 PostgreSQL 连接池并验证连通性。
// 底层解析、建连与 Ping 错误均不会越过本边界；nil log 回落 slog.Default。
func New(ctx context.Context, dbURL string, log *slog.Logger, cfg PostgresDialConfig) (*Postgres, error) {
	if log == nil {
		log = slog.Default()
	}
	pool, err := openPostgresPool(ctx, dbURL, cfg, defaultPostgresPoolFactory)
	if err != nil {
		return nil, err
	}
	log.Debug("storage: connected")
	return &Postgres{pool: newPostgresDeadlinePool(pool), log: log}, nil
}

// NewWithPool wraps an existing pool (or a mock) in a store. Intended for tests
// and dependency injection where the caller owns pool construction/teardown.
func NewWithPool(pool PgxPool, log *slog.Logger) *Postgres {
	if log == nil {
		log = slog.Default()
	}
	return &Postgres{pool: newPostgresDeadlinePool(pool), log: log}
}

// Postgres implements the full persistence contract.
var _ Store = (*Postgres)(nil)

// ProvisionAgent attaches a claimed enrollment identity to its frozen tenant
// and pre-created Server. Empty OrgID/ServerID preserve the legacy default-org
// bring-up path. Empty version/fingerprint are stored as NULL.
func (p *Postgres) ProvisionAgent(ctx context.Context, in ProvisionInput) (AgentRef, error) {
	orgID := in.OrgID
	if orgID == "" {
		orgID = DefaultOrgID
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentRef{}, fmt.Errorf("storage: provision agent: begin: %w", err)
	}
	// Rollback is a no-op after a successful commit; the error is intentionally
	// discarded so a clean commit path does not surface a spurious failure.
	defer func() { _ = tx.Rollback(ctx) }()

	// 同一 Agent 的 enroll 与 heartbeat 自愈可能并发建档。事务 advisory lock 让同一
	// 身份严格串行，避免产生无法挂接的孤立 server；不同 Agent 仍不互相阻塞。
	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		in.AgentID,
	); err != nil {
		return AgentRef{}, fmt.Errorf("storage: provision agent: lock: %w", err)
	}

	if in.OrgID == "" {
		if _, err := tx.Exec(ctx,
			`INSERT INTO organizations (id, name) VALUES ($1, 'default') ON CONFLICT (id) DO NOTHING`,
			orgID,
		); err != nil {
			return AgentRef{}, fmt.Errorf("storage: provision agent: upsert org: %w", err)
		}
	}

	// Reuse the agent's existing server if it is already provisioned — a concurrent
	// caller that committed first is now visible (READ COMMITTED) because we blocked
	// on the advisory lock until it released. Only insert a fresh server on the true
	// first provision, so a re-provision or a raced self-heal never creates a stray
	// server row. The agent upsert below still refreshes cert/version/status, so
	// non-revoked enroll re-issue semantics are preserved; revoked tombstones are
	// immutable through provisioning and require a new Agent identity.
	var serverID, existingStatus, existingOrgID, serverOrgID string
	switch err := tx.QueryRow(ctx,
		`SELECT a.server_id::text, a.status::text, a.org_id::text,
		        COALESCE(s.org_id::text,'')
		   FROM agents a
		   LEFT JOIN servers s ON s.id=a.server_id
		  WHERE a.id=$1`,
		in.AgentID,
	).Scan(&serverID, &existingStatus, &existingOrgID, &serverOrgID); {
	case err == nil && (existingStatus == "revoked" || serverOrgID == "" || existingOrgID != serverOrgID ||
		existingOrgID != orgID || (in.ServerID != "" && serverID != in.ServerID)):
		return AgentRef{}, ErrAgentUnauthorized
	case err == nil:
		// already have a server; fall through to the idempotent agent upsert
	case errors.Is(err, pgx.ErrNoRows) && in.ServerID != "":
		var targetStatus, targetOrgID, targetHostname string
		var deleted bool
		if err := tx.QueryRow(ctx,
			`SELECT status::text,org_id::text,hostname,deleted_at IS NOT NULL
			   FROM servers WHERE id=$1 FOR UPDATE`, in.ServerID,
		).Scan(&targetStatus, &targetOrgID, &targetHostname, &deleted); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return AgentRef{}, ErrAgentUnauthorized
			}
			return AgentRef{}, fmt.Errorf("storage: provision agent: target server: %w", err)
		}
		if deleted || targetOrgID != orgID || targetHostname != in.Hostname ||
			(targetStatus != "enrolling" && targetStatus != "online") {
			return AgentRef{}, ErrAgentUnauthorized
		}
		serverID = in.ServerID
	case errors.Is(err, pgx.ErrNoRows):
		hostname := in.Hostname
		if hostname == "" {
			hostname = "unknown"
		}
		if err := tx.QueryRow(ctx,
			`INSERT INTO servers (org_id, hostname, status, last_seen_at)
			 VALUES ($1,$2,'online',now())
			 RETURNING id::text`,
			orgID, hostname,
		).Scan(&serverID); err != nil {
			return AgentRef{}, fmt.Errorf("storage: provision agent: insert server: %w", err)
		}
	default:
		return AgentRef{}, fmt.Errorf("storage: provision agent: lookup server: %w", err)
	}

	var ref AgentRef
	if err := tx.QueryRow(ctx,
		`INSERT INTO agents (id, server_id, org_id, version, cert_fpr, status, enrolled_at)
		 VALUES ($1,$2,$3,$4,$5,'online',now())
		 ON CONFLICT (id) DO UPDATE SET
		   cert_fpr=EXCLUDED.cert_fpr,
		   version=EXCLUDED.version,
		   status='online',
		   enrolled_at=now()
		 WHERE agents.status <> 'revoked'
		 RETURNING server_id::text, org_id::text`,
		in.AgentID, serverID, orgID, nullStr(in.Version), nullStr(in.Fingerprint),
	).Scan(&ref.ServerID, &ref.OrgID); errors.Is(err, pgx.ErrNoRows) {
		return AgentRef{}, ErrAgentUnauthorized
	} else if err != nil {
		return AgentRef{}, fmt.Errorf("storage: provision agent: upsert agent: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE servers SET status='online',last_seen_at=now()
		  WHERE id=$1 AND org_id=$2 AND deleted_at IS NULL`, serverID, orgID,
	); err != nil {
		return AgentRef{}, fmt.Errorf("storage: provision agent: update server: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return AgentRef{}, fmt.Errorf("storage: provision agent: commit: %w", err)
	}
	return ref, nil
}

// AuthorizeAgent 把 CA 签发事实与当前资产状态绑定。吊销和指纹不匹配使用同一固定
// sentinel，避免 ingest 对外泄露具体拒绝原因；数据库故障仍保持可重试错误。
func (p *Postgres) AuthorizeAgent(ctx context.Context, agentID, certificateFingerprint string) error {
	if !ValidCertificateFingerprint(certificateFingerprint) {
		return ErrAgentUnauthorized
	}
	var agentStatus, serverStatus, storedFingerprint string
	var serverDeleted, sameOrg bool
	err := p.pool.QueryRow(ctx,
		`SELECT a.status::text, COALESCE(s.status::text,''), COALESCE(a.cert_fpr,''),
		        s.deleted_at IS NOT NULL, COALESCE(s.org_id=a.org_id,false)
		   FROM agents a
		   LEFT JOIN servers s ON s.id=a.server_id
		  WHERE a.id=$1`,
		agentID,
	).Scan(&agentStatus, &serverStatus, &storedFingerprint, &serverDeleted, &sameOrg)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("storage: authorize agent: %w", err)
	case !sameOrg || agentStatus == "revoked" || serverStatus == "revoked" || serverDeleted ||
		!ValidCertificateFingerprint(storedFingerprint) ||
		subtle.ConstantTimeCompare([]byte(storedFingerprint), []byte(certificateFingerprint)) != 1:
		return ErrAgentUnauthorized
	default:
		return nil
	}
}

// VerifyRetiredAgent 只把 Agent 自身 revoked tombstone 视为永久退役证明。父 Server
// 的 revoked/deleted 可能被运维恢复，不能据此删除不可逆的 ingest high watermark。
func (p *Postgres) VerifyRetiredAgent(ctx context.Context, agentID, certificateFingerprint string) error {
	if !ValidCertificateFingerprint(certificateFingerprint) {
		return ErrAgentUnauthorized
	}
	var status, storedFingerprint string
	err := p.pool.QueryRow(ctx,
		`SELECT status::text, COALESCE(cert_fpr,'') FROM agents WHERE id=$1`,
		agentID,
	).Scan(&status, &storedFingerprint)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("storage: verify retired agent: %w", err)
	case status != "revoked" || !ValidCertificateFingerprint(storedFingerprint) ||
		subtle.ConstantTimeCompare([]byte(storedFingerprint), []byte(certificateFingerprint)) != 1:
		return ErrAgentUnauthorized
	default:
		return nil
	}
}

// ValidCertificateFingerprint 只接受 SHA-256 DER 指纹的规范小写十六进制形式。
// 带外回放工具在触库前复用它，避免维护第二套证书授权输入规则。
func ValidCertificateFingerprint(value string) bool {
	if len(value) != certificateFingerprintHexBytes {
		return false
	}
	for i := range len(value) {
		digit := '0' <= value[i] && value[i] <= '9'
		lowerHex := 'a' <= value[i] && value[i] <= 'f'
		if !digit && !lowerHex {
			return false
		}
	}
	return true
}

// ResolveAgent 只读取已经由 mTLS enroll/heartbeat 路径建立的 Agent 映射。Redis Stream
// 是辅助队列，不得凭其 agent_id 成功值创建新的租户资产；短暂建档失败由 heartbeat 自愈，
// 期间 Worker 保留事件 pending。
func (p *Postgres) ResolveAgent(ctx context.Context, agentID string) (AgentRef, error) {
	var ref AgentRef
	var sameOrg bool
	err := p.pool.QueryRow(ctx,
		`SELECT a.org_id::text,
		        a.server_id::text,
		        COALESCE(s.org_id = a.org_id, false) AS same_org
		   FROM agents a
		   LEFT JOIN servers s ON s.id = a.server_id
		  WHERE a.id=$1`,
		agentID,
	).Scan(&ref.OrgID, &ref.ServerID, &sameOrg)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return AgentRef{}, ErrNotFound
	case err != nil:
		return AgentRef{}, fmt.Errorf("storage: resolve agent: %w", err)
	case !sameOrg:
		return AgentRef{}, ErrInvalidAgentLineage
	default:
		return ref, nil
	}
}

// InsertEvent 持久化一条原始事件。正常 agent 事件同时携带 AgentID+AgentSeq:方法在单事务
// 内先认领 event_ingest_keys 主键,再插 events 并把 event_id 回写到幂等键。重放返回首次
// 插入的 id/site_id 与 inserted=false,让 Worker 可继续补偿未完成的 finding,又不重复
// 原始事件或让当前 resolver 覆盖首次接受的站点事实。
// 无 agent/seq 的中心合成事件保留直接插入路径。Data 的 nil 归一为 {},零时间回落 now()。
func (p *Postgres) InsertEvent(ctx context.Context, row EventRow) (EventWriteResult, error) {
	if row.AgentSeq > model.MaxEventSequence {
		return EventWriteResult{}, errInvalidEventSequence
	}
	if (row.AgentID == "") != (row.AgentSeq == 0) {
		return EventWriteResult{}, ErrInvalidEventLineage
	}
	data, err := marshalJSONObject(row.Data)
	if err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: marshal data: %w", err)
	}

	if row.AgentID == "" {
		return insertEventRow(ctx, p.pool, row, data)
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Worker 角色已具备离线状态维护所需的 agents/servers UPDATE 权限；在同一事务
	// 以固定 Agent→Server 顺序锁住两行，防止 owner/direct SQL 在校验与事实写入之间
	// 换绑组织或父资产。吊销/删除状态不参与此处已接受 backlog 的租户映射语义。
	var lineageOK bool
	err = tx.QueryRow(ctx,
		`SELECT true
		   FROM agents a
		   JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id
		  WHERE a.id=$1::uuid AND a.org_id=$2::uuid AND a.server_id=$3::uuid
		  FOR UPDATE OF a,s`,
		row.AgentID, row.OrgID, row.ServerID,
	).Scan(&lineageOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !lineageOK {
		return EventWriteResult{}, ErrInvalidEventLineage
	}
	if err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: lock lineage: %w", err)
	}

	var claimedSeq int64
	err = tx.QueryRow(ctx,
		`INSERT INTO event_ingest_keys (agent_id, agent_seq)
		 VALUES ($1::uuid,$2)
		 ON CONFLICT (agent_id, agent_seq) DO NOTHING
		 RETURNING agent_seq`,
		row.AgentID, int64(row.AgentSeq),
	).Scan(&claimedSeq)
	switch {
	case err == nil:
		// 首次认领,继续在同一事务证明可选 Site 并插入事件。
	case errors.Is(err, pgx.ErrNoRows):
		var replay EventWriteResult
		var lineageOK bool
		if err := tx.QueryRow(ctx,
			`SELECT count(*)=1
			        AND COALESCE(bool_and(e.org_id=$3::uuid AND e.server_id=$4::uuid),false) AS lineage_ok,
			        COALESCE(min(k.event_id),0) AS event_id,
			        CASE WHEN count(*)=1 THEN COALESCE(min(e.site_id::text),'') ELSE '' END AS site_id
			   FROM event_ingest_keys k
			   JOIN events e ON e.id=k.event_id
			  WHERE k.agent_id=$1::uuid AND k.agent_seq=$2
			`,
			row.AgentID, int64(row.AgentSeq), row.OrgID, row.ServerID,
		).Scan(&lineageOK, &replay.ID, &replay.SiteID); err != nil {
			return EventWriteResult{}, fmt.Errorf("storage: insert event: load claimed fact: %w", err)
		}
		if !lineageOK {
			return EventWriteResult{}, ErrInvalidEventLineage
		}
		if err := ValidateEventWriteResult(replay); err != nil {
			return EventWriteResult{}, err
		}
		return replay, nil
	default:
		return EventWriteResult{}, fmt.Errorf("storage: insert event: claim key: %w", err)
	}
	// Site 是可选富化，但非空值一旦写入就会成为 Event/Finding/告警的冻结事实。
	// 只在首次认领后检查当前活跃归属：幂等重放必须绕过本检查并返回历史 Site，
	// 否则 Site 后续软删除或重映射会破坏 M4.191 的 Finding 补偿语义。
	if err := lockEventSiteLineage(ctx, tx, row); err != nil {
		return EventWriteResult{}, err
	}

	result, err := insertEventRow(ctx, tx, row, data)
	if err != nil {
		return EventWriteResult{}, err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE event_ingest_keys SET event_id=$3
		 WHERE agent_id=$1::uuid AND agent_seq=$2`,
		row.AgentID, int64(row.AgentSeq), result.ID,
	); err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: bind key: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: commit: %w", err)
	}
	return result, nil
}

func lockEventSiteLineage(ctx context.Context, tx storeTx, row EventRow) error {
	if row.SiteID == "" {
		if row.SiteMatchKind != EventSiteMatchNone || row.SiteMatchValue != "" {
			return ErrInvalidEventSiteLineage
		}
		return nil
	}
	// 保留标准 UUID 大写输入的既有兼容；PostgreSQL RETURNING 会冻结小写 canonical 值。
	if !validFindingUUID(strings.ToLower(row.SiteID)) {
		return ErrInvalidEventSiteLineage
	}
	switch row.SiteMatchKind {
	case EventSiteMatchID:
		if row.SiteMatchValue != "" {
			return ErrInvalidEventSiteLineage
		}
		return lockEventSiteIdentity(ctx, tx, row.OrgID, row.ServerID, row.SiteID)
	case EventSiteMatchPath:
		if !validSiteDocRoot(row.SiteMatchValue) {
			return ErrInvalidEventSiteLineage
		}
		return lockEventSitePath(ctx, tx, row.OrgID, row.ServerID, row.SiteID, row.SiteMatchValue)
	case EventSiteMatchDomain:
		if !validSiteText(row.SiteMatchValue, MaxSiteDomainBytes, false) ||
			row.SiteMatchValue != strings.ToLower(row.SiteMatchValue) {
			return ErrInvalidEventSiteLineage
		}
		return lockEventSiteDomain(ctx, tx, row.OrgID, row.ServerID, row.SiteID, row.SiteMatchValue)
	default:
		return ErrInvalidEventSiteLineage
	}
}

func lockEventSiteIdentity(ctx context.Context, tx storeTx, orgID, serverID, siteID string) error {
	var ok bool
	err := tx.QueryRow(ctx,
		`SELECT true
		   FROM sites
		  WHERE id=$1::uuid AND org_id=$2::uuid AND server_id=$3::uuid
		    AND deleted_at IS NULL
		  FOR UPDATE`,
		siteID, orgID, serverID,
	).Scan(&ok)
	return eventSiteLockResult(err, ok)
}

func lockEventSitePath(ctx context.Context, tx storeTx, orgID, serverID, siteID, docRoot string) error {
	var ok bool
	err := tx.QueryRow(ctx,
		`SELECT true
		   FROM sites
		  WHERE id=$1::uuid AND org_id=$2::uuid AND server_id=$3::uuid
		    AND deleted_at IS NULL AND doc_root=$4
		  FOR UPDATE`,
		siteID, orgID, serverID, docRoot,
	).Scan(&ok)
	return eventSiteLockResult(err, ok)
}

func lockEventSiteDomain(ctx context.Context, tx storeTx, orgID, serverID, siteID, expected string) error {
	var domain string
	var fieldsOK bool
	err := tx.QueryRow(ctx,
		`SELECT CASE WHEN octet_length(domain) BETWEEN 1 AND $4 THEN domain ELSE '' END,
		        octet_length(domain) BETWEEN 1 AND $4
		   FROM sites
		  WHERE id=$1::uuid AND org_id=$2::uuid AND server_id=$3::uuid
		    AND deleted_at IS NULL
		  FOR UPDATE`,
		siteID, orgID, serverID, MaxSiteDomainBytes,
	).Scan(&domain, &fieldsOK)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidEventSiteLineage
	}
	if err != nil {
		return fmt.Errorf("storage: insert event: lock site lineage: %w", err)
	}
	if !fieldsOK || !validSiteText(domain, MaxSiteDomainBytes, false) || !strings.EqualFold(domain, expected) {
		return ErrInvalidEventSiteLineage
	}
	return nil
}

func eventSiteLockResult(err error, ok bool) error {
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && !ok:
		return ErrInvalidEventSiteLineage
	case err != nil:
		return fmt.Errorf("storage: insert event: lock site lineage: %w", err)
	default:
		return nil
	}
}

type eventQueryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func insertEventRow(ctx context.Context, q eventQueryRower, row EventRow, data string) (EventWriteResult, error) {
	var result EventWriteResult
	if err := q.QueryRow(ctx,
		`INSERT INTO events (org_id, server_id, agent_seq, type, data, trace_key, site_id, created_at)
		 VALUES ($1,$2,$3,$4::event_type_t,$5::jsonb,$6,$7::uuid,COALESCE($8, now()))
		 RETURNING id, COALESCE(site_id::text,'')`,
		row.OrgID,
		row.ServerID,
		nullSeq(row.AgentSeq),
		NormalizeEventType(row.Type),
		data,
		nullStr(row.TraceKey),
		nullStr(row.SiteID),
		nullTime(row.OccurredAt),
	).Scan(&result.ID, &result.SiteID); err != nil {
		return EventWriteResult{}, fmt.Errorf("storage: insert event: %w", err)
	}
	result.Inserted = true
	if err := ValidateEventWriteResult(result); err != nil {
		return EventWriteResult{}, err
	}
	return result, nil
}

// InsertFinding 持久化一个检测结果并返回 uuid 与是否首次插入。非零 EventID 会在同一
// 事务先证明唯一源 Event 的 org/server/site 与 Finding 完全一致，再认领
// finding_ingest_keys、插入 finding 并回填 id；重放还须复核既有 Finding 谱系后才返回
// id 与 inserted=false。Entities 的 nil 归一为 {},EventID=0 以及空
// description/ai_summary 存为 NULL。
func (p *Postgres) InsertFinding(ctx context.Context, row FindingRow) (string, bool, error) {
	entities, err := marshalJSONObject(row.Entities)
	if err != nil {
		return "", false, fmt.Errorf("storage: insert finding: marshal entities: %w", err)
	}
	if row.EventID == 0 {
		id, err := insertFindingRow(ctx, p.pool, row, entities)
		return id, err == nil, err
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return "", false, fmt.Errorf("storage: insert finding: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// events 的主键因分区包含 created_at，数据库层不能单独强制 id 唯一；因此不仅
	// 要求存在匹配行，还必须证明该 id 当前恰好对应一个源 Event。Worker 只获得这四个
	// 谱系列的列级 SELECT，不可读取事件正文。
	var sourceOK bool
	err = tx.QueryRow(ctx,
		`SELECT count(*)=1
		        AND COALESCE(bool_and(
		              org_id=$2::uuid
		              AND server_id=$3::uuid
		              AND site_id IS NOT DISTINCT FROM $4::uuid
		            ),false) AS lineage_ok
		   FROM events
		  WHERE id=$1`,
		row.EventID, row.OrgID, row.ServerID, nullStr(row.SiteID),
	).Scan(&sourceOK)
	if err != nil {
		return "", false, fmt.Errorf("storage: insert finding: validate source event: %w", err)
	}
	if !sourceOK {
		return "", false, ErrInvalidFindingLineage
	}

	var claimedEventID int64
	err = tx.QueryRow(ctx,
		`INSERT INTO finding_ingest_keys (event_id)
		 VALUES ($1)
		 ON CONFLICT (event_id) DO NOTHING
		 RETURNING event_id`,
		row.EventID,
	).Scan(&claimedEventID)
	switch {
	case err == nil:
		// 首次认领,继续在同一事务插入 finding。
	case errors.Is(err, pgx.ErrNoRows):
		var existingID string
		if err := tx.QueryRow(ctx,
			`SELECT k.finding_id::text
			   FROM finding_ingest_keys k
			   JOIN findings f ON f.id=k.finding_id
			  WHERE k.event_id=$1
			    AND f.event_id=$1
			    AND f.org_id=$2::uuid
			    AND f.server_id=$3::uuid
			    AND f.site_id IS NOT DISTINCT FROM $4::uuid`,
			row.EventID, row.OrgID, row.ServerID, nullStr(row.SiteID),
		).Scan(&existingID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", false, ErrInvalidFindingLineage
			}
			return "", false, fmt.Errorf("storage: insert finding: load claimed id: %w", err)
		}
		return existingID, false, nil
	default:
		return "", false, fmt.Errorf("storage: insert finding: claim key: %w", err)
	}

	id, err := insertFindingRow(ctx, tx, row, entities)
	if err != nil {
		return "", false, err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE finding_ingest_keys SET finding_id=$2 WHERE event_id=$1`, row.EventID, id,
	); err != nil {
		return "", false, fmt.Errorf("storage: insert finding: bind key: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, fmt.Errorf("storage: insert finding: commit: %w", err)
	}
	return id, true, nil
}

func insertFindingRow(ctx context.Context, q eventQueryRower, row FindingRow, entities string) (string, error) {
	var id string
	if err := q.QueryRow(ctx,
		`INSERT INTO findings
		   (org_id, server_id, rule_id, event_id, type, title, description, score, confidence, severity, entities, ai_summary, site_id)
		 VALUES ($1,$2,$3::uuid,$4,$5::event_type_t,$6,$7,$8,$9,$10::severity_t,$11::jsonb,$12,$13::uuid)
		 RETURNING id::text`,
		row.OrgID,
		row.ServerID,
		nullStr(row.RuleID),
		nullInt64(row.EventID),
		NormalizeEventType(row.Type),
		row.Title,
		nullStr(row.Description),
		row.Score,
		row.Confidence,
		NormalizeSeverity(row.Severity),
		entities,
		nullStr(row.AISummary),
		nullStr(row.SiteID),
	).Scan(&id); err != nil {
		return "", fmt.Errorf("storage: insert finding: %w", err)
	}
	return id, nil
}

const findingReadColumns = `f.id::text,f.server_id::text,COALESCE(f.rule_id::text,''),f.type::text, ` +
	`CASE WHEN octet_length(f.title) BETWEEN 1 AND $2 THEN f.title ELSE '' END, ` +
	`CASE WHEN octet_length(COALESCE(f.description,'')) <= $3 THEN COALESCE(f.description,'') ELSE '' END, ` +
	`f.score,f.confidence,f.severity::text,f.status::text, ` +
	`CASE WHEN jsonb_typeof(f.entities)='object' AND octet_length(f.entities::text) <= $4 ` +
	`THEN f.entities ELSE '{}'::jsonb END, ` +
	`CASE WHEN octet_length(COALESCE(f.ai_summary,'')) <= $5 THEN COALESCE(f.ai_summary,'') ELSE '' END, ` +
	`COALESCE(f.assignee_user_id::text,''), ` +
	`CASE WHEN f.assignee_user_id IS NULL THEN '' ` +
	`WHEN u.id IS NOT NULL AND octet_length(u.username) BETWEEN 1 AND $6 THEN u.username ELSE '' END, ` +
	`CASE WHEN f.assignee_user_id IS NULL THEN false ` +
	`ELSE COALESCE(u.is_active AND u.deleted_at IS NULL,false) END, ` +
	`f.assignee_version,f.version,f.created_at, ` +
	`octet_length(f.title) BETWEEN 1 AND $2 ` +
	`AND octet_length(COALESCE(f.description,'')) <= $3 ` +
	`AND jsonb_typeof(f.entities)='object' AND octet_length(f.entities::text) <= $4 ` +
	`AND octet_length(COALESCE(f.ai_summary,'')) <= $5 ` +
	`AND (f.assignee_user_id IS NULL OR (u.id IS NOT NULL AND u.org_id=f.org_id ` +
	`AND octet_length(u.username) BETWEEN 1 AND $6))`

type findingScanner interface {
	Scan(dest ...any) error
}

func scanFindingRead(scanner findingScanner) (Finding, error) {
	var (
		f        Finding
		entBytes []byte
		fieldsOK bool
	)
	if err := scanner.Scan(
		&f.ID, &f.ServerID, &f.RuleID, &f.Type, &f.Title, &f.Description,
		&f.Score, &f.Confidence, &f.Severity, &f.Status,
		&entBytes, &f.AISummary, &f.AssigneeUserID, &f.AssigneeUsername,
		&f.AssigneeActive, &f.AssignmentVersion, &f.Version, &f.CreatedAt, &fieldsOK,
	); err != nil {
		return Finding{}, err
	}
	if !fieldsOK || len(entBytes) > MaxFindingEntitiesJSONBytes {
		return Finding{}, ErrInvalidFindingList
	}
	if len(entBytes) > 0 {
		entities := make(map[string]string)
		if err := json.Unmarshal(entBytes, &entities); err != nil {
			return Finding{}, ErrInvalidFindingList
		}
		if len(entities) > 0 {
			f.Entities = entities
		}
	}
	if _, valid := findingListItemCost(f); !valid {
		return Finding{}, ErrInvalidFindingList
	}
	return f, nil
}

// GetFinding returns one tenant-scoped Finding with the same pre-materialization
// and success-value boundary as ListFindings.
func (p *Postgres) GetFinding(ctx context.Context, orgID, findingID string) (Finding, error) {
	if !validFindingUUID(orgID) || !validFindingUUID(findingID) {
		return Finding{}, ErrInvalidFindingList
	}
	args := []any{orgID, MaxFindingTitleBytes, MaxFindingDescriptionBytes,
		MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, findingID}
	row := p.pool.QueryRow(ctx, `SELECT `+findingReadColumns+
		` FROM findings f LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id `+
		`WHERE f.org_id=$1::uuid AND f.id=$7::uuid`, args...)
	f, err := scanFindingRead(row)
	switch {
	case err == nil:
		return f, nil
	case errors.Is(err, pgx.ErrNoRows):
		return Finding{}, ErrNotFound
	case errors.Is(err, ErrInvalidFindingList):
		return Finding{}, ErrInvalidFindingList
	default:
		return Finding{}, fmt.Errorf("storage: get finding: %w", err)
	}
}

// ListFindings returns findings matching q, newest first. 排序固定为
// (created_at DESC,id DESC)；新客户端提供双字段游标，旧客户端只有 Before 时继续使用
// 原时间语义。Filters are applied dynamically; the limit is clamped to
// [1, MaxFindingLimit]. The result is always a non-nil slice.
func (p *Postgres) ListFindings(ctx context.Context, q FindingQuery) ([]Finding, error) {
	if (q.Before.IsZero() && q.BeforeID != "") || (q.BeforeID != "" && !validFindingUUID(q.BeforeID)) {
		return nil, ErrInvalidFindingList
	}
	if (q.AssigneeUserID != "" && !validFindingUUID(q.AssigneeUserID)) ||
		(q.AssigneeUserID != "" && q.Unassigned) {
		return nil, ErrInvalidFindingList
	}
	var sb strings.Builder
	sb.WriteString(`SELECT ` + findingReadColumns +
		` FROM findings f LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id ` +
		`WHERE f.org_id=$1`)

	args := []any{q.OrgID, MaxFindingTitleBytes, MaxFindingDescriptionBytes,
		MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes}
	n := 6
	add := func(v any) int {
		args = append(args, v)
		n++
		return n
	}

	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND f.server_id=$%d", add(q.ServerID))
	}
	if len(q.Severity) > 0 {
		fmt.Fprintf(&sb, " AND f.severity = ANY($%d::severity_t[])", add(q.Severity))
	}
	if len(q.Status) > 0 {
		fmt.Fprintf(&sb, " AND f.status = ANY($%d::finding_status[])", add(q.Status))
	}
	if q.AssigneeUserID != "" {
		fmt.Fprintf(&sb, " AND f.assignee_user_id=$%d::uuid", add(q.AssigneeUserID))
	} else if q.Unassigned {
		sb.WriteString(" AND f.assignee_user_id IS NULL")
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		if q.BeforeID == "" {
			fmt.Fprintf(&sb, " AND f.created_at < $%d", beforeArg)
		} else {
			idArg := add(q.BeforeID)
			fmt.Fprintf(&sb, " AND (f.created_at < $%d OR (f.created_at = $%d AND f.id < $%d::uuid))",
				beforeArg, beforeArg, idArg)
		}
	}
	fmt.Fprintf(&sb, " ORDER BY f.created_at DESC,f.id DESC LIMIT $%d", add(ClampFindingLimit(q.Limit)))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list findings: %w", err)
	}
	defer rows.Close()

	limit := ClampFindingLimit(q.Limit)
	findings := make([]Finding, 0, limit)
	used := 0
	for rows.Next() {
		if len(findings) >= limit {
			return nil, ErrInvalidFindingList
		}
		f, err := scanFindingRead(rows)
		if err != nil {
			if errors.Is(err, ErrInvalidFindingList) {
				return nil, ErrInvalidFindingList
			}
			return nil, fmt.Errorf("storage: list findings: scan: %w", err)
		}
		cost, valid := findingListItemCost(f)
		if !valid || cost > MaxFindingListBatchBytes-used {
			return nil, ErrInvalidFindingList
		}
		used += cost
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list findings: rows: %w", err)
	}
	return findings, nil
}

// Ping verifies pool connectivity.
func (p *Postgres) Ping(ctx context.Context) error {
	if p == nil || !callPostgresPing(ctx, p.pool) {
		return errPostgresUnavailable
	}
	return nil
}

// Close releases the underlying connection pool.
func (p *Postgres) Close() {
	if p != nil {
		safeClosePostgresPool(p.pool)
	}
}

// marshalJSONObject renders a map as a JSONB payload, mapping a nil/absent map
// to the empty object "{}" (json.Marshal(nil) yields "null", which is not a
// valid empty object for our columns). The result is a string so it is sent as
// text and cast with ::jsonb rather than as bytea.
func marshalJSONObject[V any](m map[string]V) (string, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// nullStr maps an empty string to a SQL NULL, otherwise the string itself.
func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullInt64 maps a zero id to a SQL NULL, otherwise the value.
func nullInt64(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

// nullSeq 把零序号映射为 SQL NULL；其它值已由 InsertEvent 证明位于 BIGINT 正数范围。
func nullSeq(u uint64) any {
	if u == 0 {
		return nil
	}
	return int64(u)
}

// nullTime maps the zero time to a SQL NULL (so a COALESCE default applies),
// otherwise the timestamp itself.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}
