// Package storage is the center's PostgreSQL persistence seam. It defines the
// contract (interfaces + row projections) that ingest (enroll provisioning),
// the analysis worker (event + finding persistence) and the api (finding
// queries) depend on, decoupled from any concrete driver.
//
// The concrete implementation (postgres.go) is pgx-backed; this file stays
// dependency-light (stdlib only) so the contract — and its fakes — carry no
// database imports. Interfaces are split by consumer so each caller depends only
// on the narrow surface it uses and can be tested with a minimal fake:
//
//	ingest  → Provisioner   (enroll: create servers/agents rows)
//	worker  → EventStore    (persist raw events + findings)
//	api     → FindingReader (tenant-scoped finding list/detail reads)
//	main    → Store         (the union, plus lifecycle: Ping/Close)
package storage

import (
	"context"
	"errors"
	"strings"
	"time"
)

// DefaultOrgID is the well-known organization every agent is attached to until
// the token→org mapping lands. It is upserted on first provision, so a fresh
// database and the deploy seed converge on the same tenant. Fixed (not random)
// so it is stable across restarts and reproducible in tests.
const DefaultOrgID = "00000000-0000-0000-0000-000000000001"

// ErrNotFound is returned by reads (e.g. ResolveAgent) when no row matches.
var ErrNotFound = errors.New("storage: not found")

// ErrInvalidAgentLineage 表示 Agent 行存在，但其父 Server 缺失或与 Agent 不属于
// 同一组织。该类别必须与真正未入册的 ErrNotFound 区分：Worker 应保留事件重试，
// 不得把异常谱系误送未知 Agent 隔离流。
var ErrInvalidAgentLineage = errors.New("storage: invalid agent lineage")

// ErrInvalidEventLineage 表示带 Agent 身份的遥测写入没有同时证明当前 Agent、组织与
// Server 的一致绑定。该错误必须保留 Redis 记录重试，不能降级成 unknown Agent。
var ErrInvalidEventLineage = errors.New("storage: invalid event lineage")

// ErrInvalidEventSiteLineage 表示首次写入的非空站点归属无法证明为 Event 当前
// Org/Server 下的活跃 Site。该类别允许 Processor 只降级可选站点富化并重试一次；
// 数据库故障与普通 Event 谱系错误不得映射到此类别。
var ErrInvalidEventSiteLineage = errors.New("storage: invalid event site lineage")

// ErrInvalidEventWriteResult 表示 EventStore 返回的写入成功值无法证明一个已持久化
// Event：ID 必须为正，站点归属必须为空或规范小写 UUID。替代 Store 的畸形成功值
// 不得进入 Finding、告警或响应分支。
var ErrInvalidEventWriteResult = errors.New("storage: invalid event write result")

// ErrInvalidFindingLineage 表示派生 Finding 没有精确继承其唯一源 Event 的组织、
// Server 与站点归属。该错误必须保留 Redis 记录重试，不能把已提交的 Event 误送
// unknown Agent 隔离或把不一致的派生事实伪装成幂等成功。
var ErrInvalidFindingLineage = errors.New("storage: invalid finding lineage")

// ErrAgentUnauthorized 表示已存在的 Agent 身份不得继续使用当前客户端证书：
// Agent/Server 已吊销、Server 已删除或证书指纹与入册事实不一致均统一映射到该类别，
// 调用方不得把更细原因暴露给客户端形成身份状态预言机。
var ErrAgentUnauthorized = errors.New("storage: agent unauthorized")

// AgentRef is the tenancy/asset mapping for an enrolled agent: which org and
// server its events belong to. Resolved once per agent id (cert CN) and cached
// by the worker, so this is not a hot-path query.
type AgentRef struct {
	OrgID    string
	ServerID string
}

// ProvisionInput is what enroll knows about a newly-enrolled agent. AgentID is
// the issued cert CommonName and becomes agents.id, so events (which carry the
// CN) resolve back to this server without a side mapping.
type ProvisionInput struct {
	AgentID     string
	OrgID       string // enrollment token tenant; empty is legacy/default only
	ServerID    string // pre-created target server; empty creates a legacy server
	Hostname    string
	Version     string
	Fingerprint string // client-cert fingerprint (agents.cert_fpr)
}

// EnrollmentTargetSeed is one Center-generated first-install package identity.
// Token is transient input only; storage persists its SHA-256 digest. Hostname,
// OrgID and Architecture are operator-frozen metadata, never inferred from the
// enrolling request.
type EnrollmentTargetSeed struct {
	Token        string
	OrgID        string
	Hostname     string
	Architecture string
	ExpiresAt    time.Time
}

// EnrollmentGrant is the durable token claim returned to ingest. Replayed is
// true only for an exact retry from the same public key and expected hostname;
// the raw token is never returned or persisted.
type EnrollmentGrant struct {
	AgentID  string
	OrgID    string
	ServerID string
	Replayed bool
}

// EventSiteMatchKind 记录 Worker 本拍为何把 Event 归属到 Site。该证明只用于
// 首次写入事务内重验当前清册，不持久化，也不得覆盖幂等重放已经冻结的 SiteID。
type EventSiteMatchKind uint8

const (
	EventSiteMatchNone EventSiteMatchKind = iota
	EventSiteMatchID
	EventSiteMatchPath
	EventSiteMatchDomain
)

// EventRow is one raw event to persist into the (month-partitioned) events
// table. OrgID/ServerID come from the AgentRef; Type/Severity are normalized to
// the DB enums by the store if not already valid. Data is the full event
// projection stored as JSONB for later correlation/tracing.
type EventRow struct {
	AgentID  string
	OrgID    string
	ServerID string
	AgentSeq uint64
	Type     string
	TraceKey string
	// SiteID stamps the event with the hosted site it belongs to (multi-tenant
	// isolation, M3.7b). Empty => stored as NULL (unattributed). Resolved by the
	// worker from the event's file entity against the server's site census.
	SiteID string
	// SiteMatchKind/SiteMatchValue 是 SiteID 的非持久匹配证明：显式 UUID 不携带
	// 动态值，路径携带 resolver 命中的 doc_root，域名携带规范小写 domain。
	SiteMatchKind  EventSiteMatchKind
	SiteMatchValue string
	Data           map[string]any
	OccurredAt     time.Time
}

// EventWriteResult 是 Event 首次写入或幂等重放后由持久层返回的冻结事实。SiteID 必须
// 来自实际持久化行，而不是调用方本拍重新计算的 resolver 结果；这样 Event 已提交而
// Finding 尚未完成时，即使站点清册变化，补偿重放仍继承首次接受的站点归属。
type EventWriteResult struct {
	ID       int64
	Inserted bool
	SiteID   string
}

// ValidateEventWriteResult 为 Processor 对替代 EventStore 的成功值提供第二道边界。
func ValidateEventWriteResult(result EventWriteResult) error {
	if result.ID <= 0 || result.SiteID != "" &&
		(len(result.SiteID) != 36 || result.SiteID != strings.ToLower(result.SiteID) || !validFindingUUID(result.SiteID)) {
		return ErrInvalidEventWriteResult
	}
	return nil
}

// FindingRow is one detection to persist into the findings table. EventID links
// back to the originating events row (0 => NULL). Confidence is 0..1; Score is
// 0..100; Severity is a severity_t value (normalized by the store).
type FindingRow struct {
	OrgID       string
	ServerID    string
	RuleID      string
	EventID     int64
	Type        string
	Title       string
	Description string
	Score       int
	Confidence  float64
	Severity    string
	Entities    map[string]string
	AISummary   string
	// SiteID stamps the finding with the hosted site it belongs to (multi-tenant
	// isolation, M3.7b). Empty => stored as NULL. Mirrors the originating event's
	// site attribution so per-tenant dashboards can scope findings by site.
	SiteID string
}

// Finding is a stored finding as returned to the API/dashboard.
type Finding struct {
	ID                string            `json:"id"`
	ServerID          string            `json:"server_id"`
	RuleID            string            `json:"rule_id,omitempty"`
	Type              string            `json:"type"`
	Title             string            `json:"title"`
	Description       string            `json:"description,omitempty"`
	Score             int               `json:"score"`
	Confidence        float64           `json:"confidence"`
	Severity          string            `json:"severity"`
	Status            string            `json:"status"`
	Entities          map[string]string `json:"entities,omitempty"`
	AISummary         string            `json:"ai_summary,omitempty"`
	Version           int64             `json:"version"`
	AssigneeUserID    string            `json:"assignee_user_id,omitempty"`
	AssigneeUsername  string            `json:"assignee_username,omitempty"`
	AssigneeActive    bool              `json:"assignee_active"`
	AssignmentVersion int64             `json:"assignment_version"`
	CreatedAt         time.Time         `json:"created_at"`
}

// FindingStatusUpdate 是分析员对单条 Finding 的显式状态变更。ExpectedVersion
// 提供乐观并发围栏；ActorUserID 只能来自已验证 JWT claims，Store 仍会在事务内
// 证明该用户属于同一组织且当前有效。
type FindingStatusUpdate struct {
	OrgID           string
	ActorUserID     string
	FindingID       string
	Status          string
	ExpectedVersion int64
}

// FindingStatusResult 是状态写入或同状态幂等重放后返回的冻结事实。
type FindingStatusResult struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Version int64  `json:"version"`
}

// FindingStatusBatchItem 是批量处置中单条 Finding 的乐观并发声明。
type FindingStatusBatchItem struct {
	FindingID       string `json:"id"`
	ExpectedVersion int64  `json:"expected_version"`
}

// FindingStatusBatchUpdate 对最多100条 Finding 应用同一目标状态。Store 必须整批
// 原子提交；任一身份、版本、审计写入失败都不得留下部分状态变化。
type FindingStatusBatchUpdate struct {
	OrgID       string
	ActorUserID string
	Status      string
	Items       []FindingStatusBatchItem
}

// FindingStatusBatchResult 保持请求顺序，方便客户端原地采用权威版本。
type FindingStatusBatchResult struct {
	Items []FindingStatusResult `json:"items"`
	Count int                   `json:"count"`
}

// FindingAssignment 是单条 Finding 当前负责人投影。AssigneeUserID 为空表示未
// 分配；非空时 Username 是该稳定用户 identity 的当前显示名，Active 表示它
// 当前仍可被再次选择。AssignmentVersion 与状态 Version 相互独立。
type FindingAssignment struct {
	FindingID         string `json:"finding_id"`
	AssigneeUserID    string `json:"assignee_user_id,omitempty"`
	AssigneeUsername  string `json:"assignee_username,omitempty"`
	AssigneeActive    bool   `json:"assignee_active"`
	AssignmentVersion int64  `json:"assignment_version"`
}

// FindingAssignmentUpdate 是 analyst 对负责人字段的显式 CAS 写入。空
// AssigneeUserID 表示解除分配；ActorUserID 只能来自验证后的 JWT claims。
type FindingAssignmentUpdate struct {
	OrgID                     string
	ActorUserID               string
	FindingID                 string
	AssigneeUserID            string
	ExpectedAssignmentVersion int64
}

// FindingAssignmentBatchItem 是批量负责人变更中单条 Finding 的独立 CAS 声明。
type FindingAssignmentBatchItem struct {
	FindingID                 string `json:"id"`
	ExpectedAssignmentVersion int64  `json:"expected_assignment_version"`
}

// FindingAssignmentBatchUpdate 对最多100条 Finding 应用同一负责人。空
// AssigneeUserID 表示整批解除分配；任何冲突必须回滚整个事务。
type FindingAssignmentBatchUpdate struct {
	OrgID          string
	ActorUserID    string
	AssigneeUserID string
	Items          []FindingAssignmentBatchItem
}

// FindingAssignmentBatchResult 保持请求顺序，供客户端原地采用权威负责人版本。
type FindingAssignmentBatchResult struct {
	Items []FindingAssignment `json:"items"`
	Count int                 `json:"count"`
}

// AssignableFindingUser 是负责人候选目录的最小投影；密码、邮箱、MFA 与登录
// 时间等账户字段永不进入本接口。
type AssignableFindingUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// FindingComment 是不可编辑的协作记录。CommentID 使用十进制字符串，避免数据库
// BIGINT identity 进入 JavaScript number；RequestID 是响应丢失重试的幂等身份。
type FindingComment struct {
	CommentID     string    `json:"comment_id"`
	RequestID     string    `json:"request_id"`
	FindingID     string    `json:"finding_id"`
	ActorUserID   string    `json:"actor_user_id"`
	ActorUsername string    `json:"actor_username"`
	Body          string    `json:"body"`
	CreatedAt     time.Time `json:"created_at"`
}

// FindingCommentQuery 以 comment identity 倒序分页；BeforeCommentID=0 表示最新。
type FindingCommentQuery struct {
	OrgID           string
	FindingID       string
	Limit           int
	BeforeCommentID int64
}

// FindingCommentCreate 只接受JWT冻结的actor与客户端生成的请求UUID。
type FindingCommentCreate struct {
	OrgID       string
	ActorUserID string
	FindingID   string
	RequestID   string
	Body        string
}

// FindingCommentWriteResult 区分首次创建(201)与响应丢失后的幂等重放(200)。
type FindingCommentWriteResult struct {
	Comment  FindingComment
	Inserted bool
}

const (
	DefaultFindingCommentLimit = 25
	MaxFindingCommentLimit     = 100
)

// FindingStatusHistoryEntry 是单条已提交状态变化的只读审计投影。AuditID 使用
// 十进制字符串，避免 PostgreSQL BIGINT identity 越过浏览器安全整数后丢失精度。
type FindingStatusHistoryEntry struct {
	AuditID       string    `json:"audit_id"`
	ActorUserID   string    `json:"actor_user_id"`
	ActorUsername string    `json:"actor_username,omitempty"`
	FromStatus    string    `json:"from_status"`
	ToStatus      string    `json:"to_status"`
	FromVersion   int64     `json:"from_version"`
	ToVersion     int64     `json:"to_version"`
	CreatedAt     time.Time `json:"created_at"`
}

// FindingStatusHistoryQuery 以 audit_logs identity 倒序分页。BeforeAuditID=0
// 表示从最新记录开始；该游标只在服务端作为 int64 使用，JSON 始终返回字符串。
type FindingStatusHistoryQuery struct {
	OrgID         string
	FindingID     string
	Limit         int
	BeforeAuditID int64
}

// FindingAssignmentHistoryEntry 是单条已提交负责人变化的最小审计投影。用户显示名
// 与 active 状态是读取时的当前事实；稳定 UUID 与版本链才是审计身份。
type FindingAssignmentHistoryEntry struct {
	AuditID              string    `json:"audit_id"`
	ActorUserID          string    `json:"actor_user_id"`
	ActorUsername        string    `json:"actor_username,omitempty"`
	FromAssigneeUserID   string    `json:"from_assignee_user_id,omitempty"`
	FromAssigneeUsername string    `json:"from_assignee_username,omitempty"`
	FromAssigneeActive   bool      `json:"from_assignee_active"`
	ToAssigneeUserID     string    `json:"to_assignee_user_id,omitempty"`
	ToAssigneeUsername   string    `json:"to_assignee_username,omitempty"`
	ToAssigneeActive     bool      `json:"to_assignee_active"`
	FromVersion          int64     `json:"from_assignment_version"`
	ToVersion            int64     `json:"to_assignment_version"`
	CreatedAt            time.Time `json:"created_at"`
}

// FindingAssignmentHistoryQuery 以 audit_logs identity 倒序分页。
type FindingAssignmentHistoryQuery struct {
	OrgID         string
	FindingID     string
	Limit         int
	BeforeAuditID int64
}

const (
	DefaultFindingStatusHistoryLimit = 25
	MaxFindingStatusHistoryLimit     = 100
)

// FindingQuery filters and paginates the findings list endpoint. Severity/Status
// are any-of filters; empty means no constraint. Pagination is keyset by
// (created_at, id); BeforeID 为空仅保留旧客户端的时间游标兼容语义。
type FindingQuery struct {
	OrgID          string
	ServerID       string
	AssigneeUserID string // 规范UUID；与Unassigned互斥
	Unassigned     bool   // true表示只读取未分配负责人项
	Severity       []string
	Status         []string
	Limit          int       // clamped to [1, MaxFindingLimit]; 0 => DefaultFindingLimit
	Before         time.Time // zero => newest first
	BeforeID       string    // non-empty => created_at/id composite cursor
}

// Finding list pagination bounds.
const (
	DefaultFindingLimit = 50
	MaxFindingLimit     = 200
)

// SiteInput is one hosted-site census record as reported by the agent's siteguard
// collector (M3.7b). It is the structured tenant map of a server: which domain
// lives at which document root, owned by which system user. DocRoot is the
// identity key (a site is stamped by matching an event's file path against it);
// Domain is required by the schema (defaulted to DocRoot when the vhost had none).
// SystemUser/CMS/PHPVersion are best-effort and stored as NULL when empty. Only
// domain/doc_root/system_user/cms/php_version ever transit here — never secrets.
type SiteInput struct {
	Domain     string
	DocRoot    string
	SystemUser string
	CMS        string
	PHPVersion string
}

// SiteRoot 是 Worker 站点解析器所需的最小活跃投影。Domain 允许 Agent 的
// site_by_log 使用人类可配置域名，但 Worker 最终只落稳定的 canonical SiteID。
type SiteRoot struct {
	SiteID  string
	DocRoot string
	Domain  string
}

// SiteStore is the worker's site-census surface (M3.7b). It is a separate,
// optional interface (not part of the Store union) so it is opt-in via a runtime
// type assertion, exactly like ChainCorrelationStore / CommandStore: a bring-up
// (nil) store simply lacks it and site stamping stays disabled.
type SiteStore interface {
	// UpsertCensus replaces a server's live site census with sites: existing rows
	// matched by doc_root are refreshed (keeping their id), new roots are inserted,
	// and live rows whose doc_root is absent from sites are soft-deleted. It is a
	// census-replace mirror of the agent collector's cross-scan alive-prune, so a
	// removed site clears and a re-added one re-appears. The whole replace runs in
	// one transaction. An empty sites slice is a no-op at caller and Store boundaries;
	// invalid replacement snapshots fail as a whole and never mass-soft-delete sites.
	UpsertCensus(ctx context.Context, orgID, serverID string, sites []SiteInput) error
	// ListSiteRoots 返回已证明属于 orgID 的服务器活跃
	// (site_id,doc_root,domain) 投影；父 Server 或任一 Site 谱系异常须整批失败。
	ListSiteRoots(ctx context.Context, orgID, serverID string) ([]SiteRoot, error)
}

// Provisioner creates the servers/agents rows for an enrolled agent (ingest).
type Provisioner interface {
	// ProvisionAgent attaches a new server+agent (keyed by in.AgentID as
	// agents.id) to the default org and returns its tenancy mapping. It upserts
	// the default org first, so it is safe on a database seeded only with schema.
	ProvisionAgent(ctx context.Context, in ProvisionInput) (AgentRef, error)
}

// AgentAuthenticator 是 ingest 在读取 Agent 请求正文或触碰 Redis/命令队列前使用的
// 在线授权面。mTLS 只证明证书由 CA 签发，本接口再把证书绑定到当前未吊销资产事实。
type AgentAuthenticator interface {
	// AuthorizeAgent 要求 Agent 与父 Server 同组织且均未 revoked、Server 未软删除，
	// 数据库 cert_fpr 与当前证书 DER 的 SHA-256 小写十六进制完全一致。未知身份返回
	// ErrNotFound，已知但拒绝统一返回 ErrAgentUnauthorized。
	AuthorizeAgent(ctx context.Context, agentID, certificateFingerprint string) error
}

// RetiredAgentVerifier 是带外 cursor 回收工具使用的永久退役证明面。它与在线授权
// 语义相反：只允许 Agent 自身 tombstone 精确为 revoked，父 Server 状态不能替代。
type RetiredAgentVerifier interface {
	// VerifyRetiredAgent 要求 Agent 行仍存在、status=revoked，且保存的规范证书指纹与
	// 运维显式提供值常量时间相等。其它状态统一返回 ErrAgentUnauthorized。
	VerifyRetiredAgent(ctx context.Context, agentID, certificateFingerprint string) error
}

// EventStore is the worker's persistence surface.
type EventStore interface {
	// ResolveAgent 只读取由 mTLS enroll/heartbeat 建立的 org/server 映射；未知身份
	// 返回 ErrNotFound；已存在但父 Server 缺失或跨组织时返回 ErrInvalidAgentLineage。
	// 绝不从 Redis 队列内容创建资产。
	ResolveAgent(ctx context.Context, agentID string) (AgentRef, error)
	// InsertEvent 持久化原始事件并返回数据库实际冻结的 id/site_id 与是否首次插入。
	// AgentID 与 AgentSeq 均存在时,写入会原子认领持久幂等键;重放必须返回首次 Event
	// 的持久 site_id,供 Worker 安全续跑尚未完成的 finding 阶段。两者必须同时存在或
	// 同时为空；Agent 事件还须在事务内证明当前 Agent/Org/Server 谱系。首次写入的
	// 非空 SiteID 还须证明属于同一 Org/Server 且当前活跃；失败返回
	// ErrInvalidEventSiteLineage，幂等重放则始终返回历史冻结 SiteID。
	InsertEvent(ctx context.Context, row EventRow) (EventWriteResult, error)
	// InsertFinding 持久化检测结果并返回 uuid 与是否首次插入。非零 EventID 是幂等键;
	// 写入与重放都须精确继承唯一源 Event 的 org/server/site 谱系，否则返回
	// ErrInvalidFindingLineage。合法重放返回既有 finding id 与 inserted=false,下游不得
	// 重复告警或执行响应动作。
	InsertFinding(ctx context.Context, row FindingRow) (id string, inserted bool, err error)
}

// FindingReader is the api's read surface.
type FindingReader interface {
	// ListFindings returns findings matching q, newest first.
	ListFindings(ctx context.Context, q FindingQuery) ([]Finding, error)
	// GetFinding returns one tenant-scoped Finding. Missing and cross-tenant IDs
	// are indistinguishable and return ErrNotFound.
	GetFinding(ctx context.Context, orgID, findingID string) (Finding, error)
}

// FindingStatusStore 是管理 API 的单 Finding 处置面。状态、版本与 audit_logs 必须
// 在同一事务提交；同状态重放不增加版本，也不产生重复审计。
type FindingStatusStore interface {
	UpdateFindingStatus(ctx context.Context, update FindingStatusUpdate) (FindingStatusResult, error)
}

// FindingStatusBatchStore 是独立的批量处置能力，避免给只实现单条状态更新的替代
// Store 扩大接口。结果必须与请求顺序一一对应。
type FindingStatusBatchStore interface {
	BatchUpdateFindingStatus(ctx context.Context, update FindingStatusBatchUpdate) (FindingStatusBatchResult, error)
}

// FindingStatusHistoryReader 是管理 API 的最小处置审计读取面。它只返回固定的
// finding.status_changed 投影，不暴露通用 audit_logs detail 或请求 IP。
type FindingStatusHistoryReader interface {
	ListFindingStatusHistory(ctx context.Context, q FindingStatusHistoryQuery) ([]FindingStatusHistoryEntry, error)
}

// FindingAssignmentHistoryReader 只返回 finding.assignee_changed 的固定投影；
// 通用 detail、请求 IP 和其它审计 action 不可见。
type FindingAssignmentHistoryReader interface {
	ListFindingAssignmentHistory(ctx context.Context, q FindingAssignmentHistoryQuery) ([]FindingAssignmentHistoryEntry, error)
}

// AuditActivityReader is the fixed, tenant-scoped management activity union.
// It never returns audit_logs.detail, request IP, unknown actions or secret bytes.
type AuditActivityReader interface {
	ListAuditActivities(ctx context.Context, q AuditActivityQuery) ([]AuditActivity, error)
}

// FindingAssignmentStore 是 JWT 管理面唯一的负责人读写能力。候选目录只返回
// 同组织、active、未软删除账户；写入与 append-only audit 必须同事务提交。
type FindingAssignmentStore interface {
	GetFindingAssignment(ctx context.Context, orgID, findingID string) (FindingAssignment, error)
	ListAssignableFindingUsers(ctx context.Context, orgID string) ([]AssignableFindingUser, error)
	UpdateFindingAssignment(ctx context.Context, update FindingAssignmentUpdate) (FindingAssignment, error)
}

// FindingAssignmentBatchStore 是独立的批量负责人写能力，避免扩大只实现单条
// assignment 的替代 Store 接口。
type FindingAssignmentBatchStore interface {
	BatchUpdateFindingAssignment(ctx context.Context, update FindingAssignmentBatchUpdate) (FindingAssignmentBatchResult, error)
}

// FindingCommentStore 是JWT管理面的追加式协作面。实现只能追加/读取，不提供任何
// UPDATE/DELETE 能力；同一个(org,request_id)只能代表同一作者、Finding与正文。
type FindingCommentStore interface {
	ListFindingComments(ctx context.Context, q FindingCommentQuery) ([]FindingComment, error)
	CreateFindingComment(ctx context.Context, create FindingCommentCreate) (FindingCommentWriteResult, error)
}

// Store is the full persistence layer: every consumer surface plus lifecycle.
// HeartbeatWriter (defined in assets.go) is part of the union so the single
// *Postgres handed to ingest's main satisfies both enroll provisioning and the
// heartbeat liveness path without narrowing at the call site.
type Store interface {
	Provisioner
	AgentAuthenticator
	EventStore
	FindingReader
	HeartbeatWriter
	// Ping verifies connectivity (readiness checks / startup).
	Ping(ctx context.Context) error
	// Close releases the connection pool.
	Close()
}

// validEventTypes mirrors the event_type_t enum in the DB schema.
var validEventTypes = map[string]struct{}{
	"fim": {}, "webshell": {}, "ssh": {}, "process": {}, "network": {},
	"weblog": {}, "honeypot": {}, "integrity": {}, "vuln": {}, "other": {},
}

// validSeverities mirrors the severity_t enum in the DB schema.
var validSeverities = map[string]struct{}{
	"info": {}, "low": {}, "medium": {}, "high": {}, "critical": {},
}

// NormalizeEventType maps an arbitrary agent-supplied type to a valid
// event_type_t, defaulting to "other" so a novel type can never break an INSERT.
func NormalizeEventType(t string) string {
	if _, ok := validEventTypes[t]; ok {
		return t
	}
	return "other"
}

// NormalizeSeverity maps an arbitrary severity to a valid severity_t, defaulting
// to "medium".
func NormalizeSeverity(s string) string {
	if _, ok := validSeverities[s]; ok {
		return s
	}
	return "medium"
}

// ClampFindingLimit applies the list endpoint's default/max bounds.
func ClampFindingLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultFindingLimit
	case n > MaxFindingLimit:
		return MaxFindingLimit
	default:
		return n
	}
}
