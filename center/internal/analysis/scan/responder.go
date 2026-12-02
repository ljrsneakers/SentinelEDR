package scan

import (
	"context"
	"log/slog"
	"net"
	"strings"

	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/storage"
)

const automaticCommandReason = "automatic response"

// responder 把携带网络实体、且严重度达到阈值的 finding 转成一条 block_ip 命令,
// 入队到 per-agent 命令队列(storage.CommandStore),由目标 agent 心跳时取走并本地
// 幂等执行。它不直接操作任何防火墙,只记录“封禁意图”。入队尽力而为:出错记日志并吞掉
// (与 processor.correlate 一样发生在 finding 落库之后,绝不拖垮流水线)。
type responder struct {
	store  storage.CommandStore
	minSev int // 触发自动封禁的最小严重度序(severityRank 标度);低于此不封
	ttlSec int // 交给 agent 的封禁租约提示(0 => agent 默认)
	log    *slog.Logger
}

// newResponder 构造 responder。store 为 nil 时返回 nil(调用方据此判断是否启用)。
// minSeverity 为严重度字符串(info/low/medium/high/critical);非法值回落到 "high"。
// log 为 nil 时用 slog.Default()。
func newResponder(store storage.CommandStore, minSeverity string, ttlSec int, log *slog.Logger) *responder {
	if store == nil {
		return nil
	}
	min := severityRank(minSeverity)
	if min < 0 {
		min = severityRank("high")
	}
	if log == nil {
		log = slog.Default()
	}
	return &responder{store: store, minSev: min, ttlSec: ttlSec, log: log}
}

// enqueueBlock 在 finding 落库后被调用(agentID = 事件来源 agent 的证书 CN)。
// 满足全部条件才入队:finding 带 Entities["ip"] 且为合法 IP、severity 达到 minSev。
// 空 receiver / 空 store 直接返回(未启用)。错误尽力而为记日志、吞掉。
func (r *responder) enqueueBlock(ctx context.Context, agentID string, row storage.FindingRow, findingID string) {
	if r == nil || r.store == nil {
		return
	}
	ip := strings.TrimSpace(row.Entities["ip"])
	if ip == "" {
		return // 无网络实体 —— 无从封禁
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		// 纵深防御;agent 侧还会再校验一次。
		safeResponderLog(r.log, slog.LevelWarn, "responder: finding ip unparseable; skip auto-block")
		return
	}
	ip = parsed.String()
	// 绝不自动封禁保留/非路由地址(环回、RFC1918 私网、链路本地、CGNAT、文档/测试段等)。
	// 反向代理/NAT/堡垒机拓扑下,采集器记录的源 IP 可能是内网网关地址;若把它当外部威胁
	// DROP 会切断服务器全部入站流量 —— 一次攻击者可诱发的自我 DoS。复用威胁情报侧同一份
	// 保留地址定义(ClassifyReserved),使"绝不外发/绝不封禁"在两条路径上判定一致。
	if cat, reserved := threatintel.ClassifyReserved(parsed); reserved {
		safeResponderLog(r.log, slog.LevelWarn,
			"responder: target ip is reserved/non-routable; skip auto-block",
			"ip", ip, "class", cat)
		return
	}
	if severityRank(row.Severity) < r.minSev {
		return // 未达阈值
	}
	cmd := storage.CommandRow{
		OrgID:         row.OrgID,
		AgentID:       agentID,
		Action:        storage.CmdBlockIP,
		IP:            ip,
		Reason:        automaticCommandReason,
		TTLSec:        r.ttlSec,
		SourceFinding: findingID,
	}
	if err := storage.ValidateCommandRow(cmd); err != nil {
		safeResponderLog(r.log, slog.LevelWarn, "responder: command row invalid; skip auto-block")
		return
	}
	id, failed := callEnqueueCommand(r.store, ctx, cmd)
	if failed {
		safeResponderLog(r.log, slog.LevelError, "responder: enqueue block failed",
			"ip", ip, "agent", agentID)
		return
	}
	if id == "" {
		safeResponderLog(r.log, slog.LevelDebug, "responder: block already queued (dedup)",
			"ip", ip, "agent", agentID)
		return
	}
	safeResponderLog(r.log, slog.LevelInfo, "responder: auto-block queued",
		"id", id, "ip", ip, "agent", agentID)
}

// callEnqueueCommand 隔离 finding 落库后的可选 CommandStore 边界。入队属于尽力而为
// 的响应副作用：panic/error 都只能令本次响应失败，不能让已经提交的 finding 所属事件
// 回到 Redis pending。底层 error 与 recovered value 均不越过本函数，避免第三方正文或
// 凭据进入 Worker 日志。
func callEnqueueCommand(store storage.CommandStore, ctx context.Context, cmd storage.CommandRow) (id string, failed bool) {
	defer func() {
		if recover() != nil {
			id = ""
			failed = true
		}
	}()
	id, err := store.EnqueueCommand(ctx, cmd)
	if err != nil || storage.ValidateCommandEnqueueResult(id) != nil {
		return "", true
	}
	return id, false
}

// safeResponderLog 隔离 finding/命令提交后的诊断依赖。日志 Handler panic 只能丢失
// 当前诊断，不能把已经持久化的 finding 或命令改写成 Redis PEL 重投。
func safeResponderLog(log *slog.Logger, level slog.Level, message string, args ...any) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message, args...)
}

// severityRank 把严重度词表映射为可比较的序:info<low<medium<high<critical。
// 未知返回 -1(从而任何阈值都不会误触发)。大小写/空白不敏感。
func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return -1
	}
}
