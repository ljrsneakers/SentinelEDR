package storage

// 资产域(servers/agents)的存储契约。本文件与 storage.go 一样保持"零驱动依赖"
// (仅标准库),使得契约及其伪实现无需引入 pgx —— 具体的 pgx 实现见
// assets_postgres.go。接口按消费者切分:仪表盘只读走 AssetReader,ingest 的
// 心跳写入走 HeartbeatWriter,各自只依赖自己用到的最窄面,便于用最小伪实现测试。

import (
	"context"
	"time"
)

// Server 是仪表盘资产列表中的一台服务器投影。字段与 servers 表对应,但把可空文本列
// (primary_ip/os/os_version/panel)在 SQL 层 COALESCE 成空串,以便 JSON 直接省略
// (omitempty),前端无需区分 NULL 与空。AgentCount 是该服务器下的 agent 数量,由
// 子查询聚合得到,避免前端再发一次请求。
type Server struct {
	ID         string     `json:"id"`
	Hostname   string     `json:"hostname"`
	PrimaryIP  string     `json:"primary_ip,omitempty"`
	OS         string     `json:"os,omitempty"`
	OSVersion  string     `json:"os_version,omitempty"`
	Panel      string     `json:"panel,omitempty"`
	RiskScore  int        `json:"risk_score"`
	Status     string     `json:"status"`
	AgentCount int        `json:"agent_count"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Agent 是某服务器上的一个 agent 投影(join servers 拿 hostname 便于列表直接展示归属
// 主机)。可空时间列(last_heartbeat/enrolled_at/revoked_at)用指针表达"尚无该事实",
// 而非零值时间,以免前端把 0001-01-01 误当成真实时间。
type Agent struct {
	ID               string     `json:"id"`
	ServerID         string     `json:"server_id"`
	Hostname         string     `json:"hostname,omitempty"`
	Version          string     `json:"version,omitempty"`
	Status           string     `json:"status"`
	LifecycleVersion int64      `json:"lifecycle_version"`
	LastHeartbeat    *time.Time `json:"last_heartbeat,omitempty"`
	EnrolledAt       *time.Time `json:"enrolled_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// AssetQuery 过滤/分页资产列表(servers 与 agents 共用)。Status 为任一匹配(空则不
// 约束);Limit 由 ClampAssetLimit 夹到 [1,MaxAssetLimit],0 => DefaultAssetLimit。
// 新客户端用 Before+BeforeID 组成 (created_at,id) 复合游标；Offset 仅为旧客户端兼容，
// 不能与非零复合游标同时使用。
type AssetQuery struct {
	OrgID  string
	Status []string
	// ServerID 仅对 agents 列表生效:非空时把探针约束到该服务器(避免全局窗口截断漏
	// 掉本机探针)。servers 列表忽略此字段。
	ServerID string
	Limit    int
	Offset   int
	Before   time.Time
	BeforeID string
}

// 资产列表分页边界。与 findings 的 DefaultFindingLimit/MaxFindingLimit 刻意用不同名字,
// 避免同包常量冲突,也让两条列表各自独立调参。
const (
	DefaultAssetLimit = 50
	MaxAssetLimit     = 200
)

// ClampAssetLimit 应用资产列表的默认/上限边界。导出以便 api 层回显"生效页大小"
// (与 storage.ClampFindingLimit 的用法一致),避免把夹取逻辑在 handler 里重复一遍。
func ClampAssetLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultAssetLimit
	case n > MaxAssetLimit:
		return MaxAssetLimit
	default:
		return n
	}
}

// clampAssetOffset 把负偏移归零。偏移分页对越界(过大)是安全的(返回空页),故只需
// 兜住负数这一非法输入。
func clampAssetOffset(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// ValidateAssetPagination 验证 direct Store 调用的分页组合。无游标时继续保留负
// Offset 归零语义；游标必须成对、时间可 JSON 表示、ID 为规范 UUID，且不得与非零
// Offset 混用。HTTP 层另外拒绝显式 offset=0 与游标混用，防止传输契约歧义。
func ValidateAssetPagination(q AssetQuery) error {
	if q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) ||
			!validFindingUUID(q.BeforeID) || q.Offset != 0)) {
		return ErrInvalidAssetResult
	}
	return nil
}

// AssetReader 是 api 的资产只读面:服务器/agent 列表与单体详情。
type AssetReader interface {
	// ListServers 返回 org 下未删除的服务器,按 (created_at,id) 严格倒序;结果恒为非 nil 切片。
	ListServers(ctx context.Context, q AssetQuery) ([]Server, error)
	// GetServer 返回单台服务器详情;不存在(或已软删)返回 ErrNotFound。
	GetServer(ctx context.Context, orgID, serverID string) (Server, error)
	// ListAgents 返回 org 下的 agent(join 主机名),按 (created_at,id) 严格倒序;结果恒为非 nil 切片。
	ListAgents(ctx context.Context, q AssetQuery) ([]Agent, error)
	// GetAgent 返回单个同组织 Agent；父 Server 已软删时也视为不可见。
	GetAgent(ctx context.Context, orgID, agentID string) (Agent, error)
}

// RevokeAgentInput 是 Owner 永久吊销单个 Agent 的版本化请求。ExpectedLifecycleVersion
// 冻结用户确认时看到的身份状态；Store 必须在同一事务内重新证明 actor 仍是同组织
// active Owner，且不得联动吊销父 Server 或删除 Agent 身份。
type RevokeAgentInput struct {
	OrgID                    string
	ActorUserID              string
	AgentID                  string
	ExpectedLifecycleVersion int64
}

// AgentRevocation 是永久吊销的最小提交证明。Agent/Server UUID 与证书指纹仍留在数据库；
// 本投影不暴露证书材料，只返回控制台更新当前行所需的稳定事实。
type AgentRevocation struct {
	ID               string    `json:"id"`
	ServerID         string    `json:"server_id"`
	Status           string    `json:"status"`
	LifecycleVersion int64     `json:"lifecycle_version"`
	RevokedAt        time.Time `json:"revoked_at"`
}

// AgentLifecycleStore 是管理 API 唯一的 Agent 生命周期写面。永久吊销不包含恢复、
// 物理删除、父 Server 状态、证书 CA/CRL 或 Redis cursor 清理。
type AgentLifecycleStore interface {
	RevokeAgent(ctx context.Context, in RevokeAgentInput) (AgentRevocation, error)
}

// HeartbeatWriter 供 ingest 在收到 agent 心跳时更新 last_heartbeat/version/status,并连带
// 复活其父服务器。与只读面分开,是因为心跳写入属于遥测热路径,调用方只需这一窄方法,不
// 应耦合整个读面。
type HeartbeatWriter interface {
	// UpdateHeartbeat 仅在 Agent/Server 未吊销、Server 未删除且 cert_fpr 与当前 mTLS
	// 证书一致且 Agent/父 Server 同组织时原子刷新心跳并复活 offline/enrolling 状态。
	// 不存在返回 ErrNotFound 供 heartbeat 自愈；已知但拒绝返回 ErrAgentUnauthorized，
	// 绝不能进入 Provision 分支。
	UpdateHeartbeat(ctx context.Context, agentID, version, certificateFingerprint string) error
}

// SweepResult 汇总一次离线扫描改动的行数,便于调用方按需记日志/暴露指标。
// AgentsMarked 为本轮由 online 翻成 offline 的 agent 数;ServersMarked 为随之
// (已无在线 agent)翻成 offline 的服务器数。两者均为幂等扫描的"本轮实际改动量"。
type SweepResult struct {
	AgentsMarked  int64
	ServersMarked int64
}

// LivenessSweeper 是"存活扫描"的写入面:把超过阈值未心跳的 agent(及其随之无在线
// agent 的服务器)置为 offline。与 HeartbeatWriter 互为正/反面 —— 心跳把 agent 点亮,
// 扫描把长期沉默的 agent 熄灭。作为独立最窄契约,供后台扫描循环消费,不耦合读面。
type LivenessSweeper interface {
	// SweepOffline 将 COALESCE(last_heartbeat, enrolled_at, created_at) 早于
	// now()-staleAfter 且当前为 online 的 agent 置为 offline,再把因此不再拥有任何
	// 在线 agent 的 online 服务器一并置为 offline,返回两者的改动行数。全局扫描(不限
	// org),属运维维护动作;staleAfter <= 0 视为非法(会瞬间熄灭全部)并返回错误。
	SweepOffline(ctx context.Context, staleAfter time.Duration) (SweepResult, error)
}
