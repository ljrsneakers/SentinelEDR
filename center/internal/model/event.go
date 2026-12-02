// Package model holds the center's shared domain/DTO types — the ones that cross
// package boundaries (ingest edge, pipeline transport, worker analysis, storage).
// Keeping the event contract here, rather than inside ingest, lets the pipeline
// produce and consume events without importing the agent-facing edge package,
// and gives every stage one canonical shape to (de)serialize.
//
// Event is the wire contract shared verbatim with the agent (a separate Go
// module): identical JSON field names, so an agent-emitted event round-trips
// through ingest -> Redis Stream -> worker unchanged.
package model

import "time"

// MaxEventSequence 与 PostgreSQL BIGINT 的持久幂等表示一致。
// Agent 独立模块保留同值常量；修改协议上限时必须同步两侧。
const MaxEventSequence uint64 = 1<<63 - 1

// Event is one detection/telemetry record produced by an agent collector.
//
// Kept permissive on purpose: Data is an opaque bag (collector-specific fields
// like code snippets, rule hits, log lines) and unknown JSON fields are ignored,
// so agent and center can evolve the schema independently within a major version.
type Event struct {
	// Seq is the agent's per-agent monotonic sequence (bbolt NextSequence).
	// It is the center's idempotency key: (agentID, Seq) dedups replays.
	Seq uint64 `json:"seq"`
	// Type is the detection family; see event_type_t in the DB schema
	// (fim|webshell|ssh|process|network|weblog|honeypot|integrity|vuln|other).
	Type string `json:"type"`
	// Severity is the agent's local severity (info|low|medium|high|critical).
	Severity string `json:"severity"`
	// Score is the agent's local 0-100 heuristic score.
	Score int `json:"score"`
	// Title is a short human-readable label.
	Title string `json:"title"`
	// Message is a longer human-readable description.
	Message string `json:"message"`
	// TraceKey stitches related events into an attack chain (P3 correlation).
	TraceKey string `json:"trace_key,omitempty"`
	// SiteID 是不可信站点引用；Worker 落库前须经证书绑定服务器的活跃清册解析。
	SiteID string `json:"site_id,omitempty"`
	// Entities carries typed identifiers (ip, file, user, pid, ...). Used by the
	// AI triage gate to locate the artifact under analysis (e.g. Entities["file"]).
	Entities map[string]string `json:"entities,omitempty"`
	// Data is collector-specific structured detail. For AI candidates it may hold
	// the code excerpt (snippet/content/code) and rule_hits.
	Data map[string]any `json:"data,omitempty"`
	// Timestamp is when the agent observed the event.
	Timestamp time.Time `json:"ts"`
}
