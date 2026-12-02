// 命令域(agent_commands)的存储契约:center→agent 的自动封禁指令队列。经心跳
// 回程投递 —— worker(scan)在发现携带网络实体、且严重度越过阈值的 finding 时入队,
// ingest(heartbeat)在 agent 心跳时把 pending 命令随响应带下并消费 agent 回传的 ack。
//
// 与 storage.go 一样保持"零驱动依赖"(仅 stdlib),契约与其 fake 都不引入数据库包;
// pgx 实现见 commands_postgres.go。接口按消费者拆分(CommandStore),让 ingest/worker
// 各自只依赖用得到的窄面。
package storage

import (
	"context"
	"time"
)

// 命令动作:与 response_type_t 枚举一一对应,agent 侧 response 管理器可直接理解。
const (
	CmdBlockIP   = "block_ip"
	CmdUnblockIP = "unblock_ip"
)

// 命令状态生命周期(agent_command_status 枚举):
//
//	pending   -> 已入队,尚未交付任何 agent
//	delivered -> 已随某次心跳响应下发(待 ack);block 幂等,故重复下发安全
//	acked     -> agent 报告执行成功
//	failed    -> agent 报告执行失败(detail 记录原因)
const (
	CmdPending   = "pending"
	CmdDelivered = "delivered"
	CmdAcked     = "acked"
	CmdFailed    = "failed"
)

// CommandRow 是一条待入队的 center→agent 指令。AgentID 为目标 agent 的证书 CN
// (= agents.id);Action 取 CmdBlockIP/CmdUnblockIP;IP 为文本目标(调用方已用
// net.ParseIP 校验);TTLSec 为封禁租约提示(0 => agent 默认/永久);SourceFinding
// 关联触发它的同租户、同 Server finding(空 => NULL)。目标 Agent 与父 Server 还必须同组织、
// 处于当前未吊销状态，且父 Server 未软删除，避免写入永远无法下发的命令。
type CommandRow struct {
	OrgID         string
	AgentID       string
	ActorUserID   string // manual API actor uuid; empty => automated/non-management enqueue
	Action        string
	IP            string
	Reason        string
	TTLSec        int
	SourceFinding string // finding uuid;"" => NULL
}

// Command 是随心跳下发给 agent 的一条 pending 指令投影。EnqueueSeq 与 CreatedAt
// 仅供 Center 证明数据库入队顺序及时间合法性；ingest 会显式转换 wire.Command，
// 不把二者发给 Agent。
type Command struct {
	ID         string
	Action     string
	IP         string
	Reason     string
	TTLSec     int
	EnqueueSeq int64
	CreatedAt  time.Time
}

// CommandResult 是 agent 对此前下发命令的 ack。Status 取 CmdAcked(已执行)或
// CmdFailed;Detail 记录失败/跳过原因。
type CommandResult struct {
	ID     string
	Status string
	Detail string
}

// CommandStore 是 center 的 per-agent 命令队列。
//
// EnqueueCommand 在 (agent_id, action, target_ip) 维度对仍处于 pending/delivered
// 的命令幂等 —— 反复触发的同一 finding 不会堆叠重复封禁。
// PendingCommands 原子地"取出并标记 delivered":覆盖 pending 与 delivered 两态,
// 使某次心跳交付后 agent 崩溃未 ack 的命令下次仍会重发(block 幂等,重发无害)。
// 投递与 Ack 均以 mTLS 客户端证书 CN 对应的 agentID 作为唯一身份边界;存储层同时校验
// 命令 org_id 与 agents.org_id 一致,不信任调用方传入租户。未知/越权 id 静默忽略,
// 使重复 ack 不致卡死且不能确认另一 agent 的命令。
type CommandStore interface {
	// EnqueueCommand 仅接受可由 heartbeat 下发的规范 UUID/IP/action/reason/TTL，插入
	// 一条 pending 命令并返回规范 UUID；目标 Agent/父 Server 必须同组织、当前未吊销且父
	// Server 未软删除，非空 SourceFinding 必须属于同一组织与同一 Server；非空
	// ActorUserID 必须是同组织、当前有效的用户，并与新命令在同一语句写入固定审计事实。任一不满足均
	// 返回 ErrNotFound，不暴露资源存在性。
	// 若该 agent 已有等价命令处于
	// pending/delivered,则为幂等 no-op,返回 ("", nil)(去重,而非错误)。
	EnqueueCommand(ctx context.Context, cmd CommandRow) (string, error)
	// PendingCommands 仅接受规范小写证书 agentID 与 1..MaxPendingCommands 的 limit，
	// 返回至多 limit 条命令/Agent/父 Server 组织一致的 pending/delivered 命令，
	// 按 enqueue_seq 严格升序（最旧优先），并在同一次调用内把它们标记为
	// delivered，并只在首次交付时写 delivered_at；重发不得覆盖首次交付证据。
	// 任一畸形成功行须使整批固定失败。
	PendingCommands(ctx context.Context, agentID string, limit int) ([]Command, error)
	// AckCommand 仅接受规范小写证书 agentID、标准命令 UUID、精确 acked/failed 与
	// 有界 detail，并在命令属于该 agent、Agent/命令/父 Server 组织一致时记录终态。
	// 未知、跨 agent、历史租户不一致或已终态 id 均为幂等 no-op。
	AckCommand(ctx context.Context, agentID string, res CommandResult) error
}

// CommandView 是命令历史列表中的一条命令投影(agent_commands 行)。可空文本/inet 列
// (target_ip/reason/source_finding/detail)在 SQL 层 COALESCE 成空串以便 omitempty;
// 可空时间列(delivered_at/acked_at)用指针表达 NULL,避免前端把零值时间误当真实时间。
type CommandView struct {
	ID            string     `json:"id"`
	AgentID       string     `json:"agent_id"`
	Action        string     `json:"action"`
	IP            string     `json:"ip,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	Status        string     `json:"status"`
	TTLSec        int        `json:"ttl_sec"`
	SourceFinding string     `json:"source_finding,omitempty"`
	Detail        string     `json:"detail,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
	AckedAt       *time.Time `json:"acked_at,omitempty"`
}

// CommandQuery 过滤/分页命令历史。Action/Status 为任一匹配(空则不约束)。新客户端
// 用 Before+BeforeID 组成 (created_at,id) 复合游标；Offset 只为旧客户端兼容，不能与
// 复合游标同时使用。
type CommandQuery struct {
	OrgID    string
	AgentID  string
	Action   []string // 任一匹配;空 => 不约束
	Status   []string // 任一匹配;空 => 不约束
	Limit    int
	Offset   int       // legacy only; composite cursor requires zero
	Before   time.Time // non-zero only together with BeforeID
	BeforeID string    // canonical UUID; non-empty only together with Before
}

// 命令历史列表分页边界。与 findings/assets/chains 的同类常量刻意用不同名字,避免同包常量
// 冲突,也让各条列表各自独立调参。
const (
	DefaultCommandLimit = 50
	MaxCommandLimit     = 200
)

// ClampCommandLimit 应用命令列表的默认/上限边界。导出以便 api 层回显"生效页大小"(与
// ClampChainLimit/ClampAssetLimit 用法一致)。
func ClampCommandLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultCommandLimit
	case n > MaxCommandLimit:
		return MaxCommandLimit
	default:
		return n
	}
}

// CommandReader 是 api 的命令历史只读面:org 域内按时间倒序分页的命令记录。
type CommandReader interface {
	// ListCommands 返回 org 下匹配 q 的命令,按 (created_at,id) 严格倒序(最新优先),
	// 至多 Limit 条；结果恒为非 nil 切片(无匹配则为空切片)。
	ListCommands(ctx context.Context, q CommandQuery) ([]CommandView, error)
}
