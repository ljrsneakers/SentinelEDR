package storage

// 溯源域(攻击链)的存储契约。与 assets.go 一样保持"零驱动依赖"(仅标准库),使契约及
// 其伪实现无需引入 pgx —— 具体 pgx 实现见 chain_postgres.go。表结构在 0001 基线里已存在
// (attack_chains + attack_chain_events;findings.chain_id 为归属外键),故本里程碑不新增
// 迁移,只补齐"关联引擎 / 存储 / 只读 API"三层。接口按消费者切分:仪表盘只读走
// ChainReader,分析 worker 的关联落库走 ChainWriter,各自只依赖自己用到的最窄面,便于用
// 最小伪实现测试。

import (
	"context"
	"time"
)

// Chain 是仪表盘攻击链列表中的一条链投影(attack_chains 行 + 事件计数聚合)。可空文本列
// (site_id/src_ip/title/stage)在 SQL 层 COALESCE 成空串以便 omitempty;可空时间列
// (started_at/last_at)用指针表达 NULL,避免前端把零值时间误当真实时间。EventCount 是该
// 链下 attack_chain_events 的行数,由子查询聚合,免前端二次请求。
type Chain struct {
	ID         string     `json:"id"`
	ServerID   string     `json:"server_id"`
	SiteID     string     `json:"site_id,omitempty"`
	SrcIP      string     `json:"src_ip,omitempty"`
	Title      string     `json:"title,omitempty"`
	Stage      string     `json:"stage,omitempty"`
	TotalScore int        `json:"total_score"`
	Severity   string     `json:"severity"`
	Status     string     `json:"status"`
	EventCount int        `json:"event_count"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	LastAt     *time.Time `json:"last_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ChainEvent 是攻击链时间线上的一步(attack_chain_events 行投影)。entity_before/after 是
// JSONB 实体快照,扫描为 map;可空文本列(finding_id/tactic/description)COALESCE 成空串
// 以便 omitempty。按 seq 升序返回,呈现攻击推进顺序。
type ChainEvent struct {
	Seq          int               `json:"seq"`
	FindingID    string            `json:"finding_id,omitempty"`
	OccurredAt   time.Time         `json:"occurred_at"`
	Tactic       string            `json:"tactic,omitempty"`
	Action       string            `json:"action"`
	Description  string            `json:"description,omitempty"`
	EntityBefore map[string]string `json:"entity_before,omitempty"`
	EntityAfter  map[string]string `json:"entity_after,omitempty"`
}

// ChainDetail 是单条链及其有序时间线(GET /chains/{id})。内嵌 Chain 复用其字段与 JSON
// 标签;Timeline 恒为非 nil 切片(空链序列化为 [] 而非 null)。
type ChainDetail struct {
	Chain
	Timeline []ChainEvent `json:"timeline"`
}

// ChainQuery 过滤/分页攻击链列表。Severity/Status 为任一匹配(空则不约束);分页用
// LIMIT/OFFSET(与资产列表一致 —— 链集合规模小、更贴合前端表格翻页,不必用 findings 的
// keyset 游标)。
type ChainQuery struct {
	OrgID    string
	ServerID string
	Severity []string
	Status   []string
	Limit    int
	Offset   int
}

// 攻击链列表分页边界。与 findings/assets 的同类常量刻意用不同名字,避免同包常量冲突,也
// 让三条列表各自独立调参。
const (
	DefaultChainLimit = 50
	MaxChainLimit     = 200
)

// ClampChainLimit 应用链列表的默认/上限边界。导出以便 api 层回显"生效页大小"(与
// ClampFindingLimit/ClampAssetLimit 用法一致)。
func ClampChainLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultChainLimit
	case n > MaxChainLimit:
		return MaxChainLimit
	default:
		return n
	}
}

// ChainRow 是一条待创建的攻击链(写入 attack_chains)。OrgID/ServerID 来自 AgentRef;空
// SiteID/SrcIP/Title/Stage 存为 NULL;零 StartedAt/LastAt 由 store 兜底为 now()。Severity
// 归一化为 severity_t;新链 status 采用 DB 默认 'open'(不在本行暴露,由 UpdateChainRollup
// 后续升级)。
type ChainRow struct {
	OrgID      string
	ServerID   string
	SiteID     string
	SrcIP      string
	Title      string
	Stage      string
	TotalScore int
	Severity   string
	StartedAt  time.Time
	LastAt     time.Time
}

// ChainRollup 是链在增长时需要刷新的汇总字段(每并入一步新事件后更新)。空
// Title/Stage/Severity/Status 表示"保持原值"(store 用 nullStr + COALESCE 实现);零 LastAt
// 表示不更新最近活动时间。TotalScore 为并入后的新总分(由关联器算好后整体覆盖)。
type ChainRollup struct {
	Title      string
	Stage      string
	TotalScore int
	Severity   string
	Status     string
	LastAt     time.Time
}

// ChainEventRow 是待追加到某链的一步时间线(写入 attack_chain_events)。空
// FindingID/Tactic/Description 存为 NULL;EntityBefore/After 为 nil 时存 '{}'。Seq 由调用方
// (关联器)按并入顺序单调赋值,与 ix_chainev_chain(chain_id, seq)对齐。
type ChainEventRow struct {
	ChainID      string
	FindingID    string
	Seq          int
	OccurredAt   time.Time
	Tactic       string
	Action       string
	Description  string
	EntityBefore map[string]string
	EntityAfter  map[string]string
}

// ChainReader 是 api 的攻击链只读面:链列表与单链详情(含时间线)。
type ChainReader interface {
	// ListChains 返回 org 下匹配 q 的攻击链,按
	// (COALESCE(last_at,created_at) DESC,id DESC) 严格全序；结果恒为非 nil 切片。
	ListChains(ctx context.Context, q ChainQuery) ([]Chain, error)
	// GetChain 返回单条链及其按 seq 升序的时间线;不存在(id+org 不匹配)返回 ErrNotFound。
	GetChain(ctx context.Context, orgID, chainID string) (ChainDetail, error)
}

// ChainWriter 是分析 worker 的攻击链落库面:创建链、刷新汇总、追加时间线事件。关联的"身份"
// (哪些事件属于同一条链)由内存关联器持有,存储层只做无状态 CRUD。
type ChainWriter interface {
	// CreateChain 插入一条新链并返回其生成的 uuid。空可空列存 NULL,零时间兜底 now(),
	// status 取 DB 默认 'open'。
	CreateChain(ctx context.Context, row ChainRow) (string, error)
	// UpdateChainRollup 刷新链的汇总字段(标题/阶段/总分/严重度/状态/最近活动时间)。链不
	// 存在(id+org 不匹配)返回 ErrNotFound。
	UpdateChainRollup(ctx context.Context, orgID, chainID string, r ChainRollup) error
	// AppendChainEvent 向链追加一步时间线并返回其自增 id。
	AppendChainEvent(ctx context.Context, row ChainEventRow) (int64, error)
}

// ChainStore 是攻击链存储的读写并集(供 main/DI 一处装配 *Postgres)。
type ChainStore interface {
	ChainReader
	ChainWriter
}
