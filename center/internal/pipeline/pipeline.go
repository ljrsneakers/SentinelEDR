// Package pipeline is the center's event backbone between the agent-facing edge
// and the analysis workers, built on Redis Streams.
//
//	ingest ──XADD──▶ stream "events:raw" ──XREADGROUP──▶ worker consumer group
//	                                        │                    │
//	                                        └── XAUTOCLAIM ◀──────┘ (reclaim stalled)
//
// Delivery is at-least-once and horizontally scalable:
//
//   - Production ingest 通过 Producer.AcceptBatch 在单个 Lua 线性化点读取
//     per-Agent 持久 cursor、XADD 新事件并推进 cursor；跨副本同批重放只发布一次。
//     发布失败返回 ingest (→ HTTP 503 → Agent 保留事件并重试)，不用未确认裁剪
//     换取假成功。独立批次逆序、Redis AOF 掉电窗口与跨系统原子性仍明确保留。
//   - Workers join a consumer group and pull with XREADGROUP; each entry is
//     XACK'd only after its handler succeeds. 普通 Handler error 留在 PEL 重试；
//     只有固定的未知 Agent 类别在宽限期和投递次数均满足后原子转入 quarantine。
//   - A single Consumer fans entries out across a bounded pool of handler
//     goroutines (ConsumerConfig.Concurrency), so slow per-event work (an AI
//     round-trip) runs in parallel while the pool size caps in-flight work and
//     backpressures the reader. This is the "Worker 池消费" of the architecture.
//   - If a worker dies mid-batch, its pending entries are re-delivered to a live
//     worker by a periodic XAUTOCLAIM reclaim pass (MinIdle guards against
//     stealing entries a slow-but-alive worker is still processing).
//   - Workers periodically compute a conservative watermark across every
//     existing group and trim only entries older than both that watermark and
//     the retention floor. New groups can replay only the retained history.
//   - The managed group periodically removes only stale consumer metadata with
//     an atomically verified empty PEL. Groups and pending ownership are never
//     deleted by this maintenance path.
//
// The transport is intentionally decoupled from the domain: it moves
// model.Event values and knows nothing about detection, scoring or AI.
package pipeline

import "time"

const (
	// DefaultStream is the raw-event stream key ingest writes and workers read.
	DefaultStream = "events:raw"
	// DefaultGroup is the analysis worker consumer group.
	DefaultGroup = "analysis"
	// DefaultConcurrency is the per-consumer handler-pool size. Event handling is
	// dominated by an optional AI round-trip (I/O-bound, seconds), so a small
	// pool already yields a large throughput win; tune via EVENTS_CONCURRENCY.
	DefaultConcurrency = 4
	// DefaultQuarantineStream 保存超过建档竞态宽限期的未知 Agent 事件，
	// 供后续受权检查/回放；它不是静默丢弃队列。
	DefaultQuarantineStream = "events:quarantine"
	// DefaultUnknownAgentGrace 给 enroll/heartbeat 自愈留下宽裕窗口。
	DefaultUnknownAgentGrace = 15 * time.Minute
	// DefaultUnknownAgentDeliveries 要求至少一次重投后才允许隔离。
	DefaultUnknownAgentDeliveries = int64(2)
	// DefaultStreamRetention 保留最近已确认历史，兼顾排障与短期新组回放。
	DefaultStreamRetention = 24 * time.Hour
	// DefaultTrimInterval 控制 Consumer 原子计算全组安全水位的周期。
	DefaultTrimInterval = time.Minute
	// DefaultTrimBatch 限制单次近似 MINID 裁剪的最大驱逐工作。
	DefaultTrimBatch = int64(4096)
	// DefaultConsumerCleanupIdle 只把一整天未交互的零 PEL consumer 视为陈旧元数据。
	DefaultConsumerCleanupIdle = 24 * time.Hour
	// DefaultConsumerCleanupInterval 控制当前 managed group 的 consumer 元数据清理周期。
	DefaultConsumerCleanupInterval = 10 * time.Minute
	// DefaultConsumerCleanupBatch 限制单拍删除的零 PEL 陈旧 consumer 数量。
	DefaultConsumerCleanupBatch = int64(64)
)
