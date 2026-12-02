// Package model defines the unified telemetry types shared by all collectors.
package model

import "time"

// MaxEventSequence matches PostgreSQL BIGINT, the Center's durable idempotency
// representation. Keep this constant synchronized with center/internal/model.
const MaxEventSequence uint64 = 1<<63 - 1

// EventType classifies the source/kind of a security event.
type EventType string

const (
	EventFIM       EventType = "fim"
	EventWebshell  EventType = "webshell"
	EventSSH       EventType = "ssh"
	EventProcess   EventType = "process"
	EventNetwork   EventType = "network"
	EventVuln      EventType = "vuln"      // security-baseline / misconfiguration finding
	EventIntegrity EventType = "integrity" // host persistence / backdoor / integrity tampering
	EventWebLog    EventType = "weblog"
	EventHoneypot  EventType = "honeypot"
	EventResponse  EventType = "response" // audit of an automated response action
	// EventCorrelation is a synthetic multi-signal event: a chain the local
	// detectors stitched together from two or more primary events (e.g. an SSH
	// accepted login followed by a high-risk command from the same user).
	EventCorrelation EventType = "correlation"
	EventOther       EventType = "other"
)

// Severity mirrors the center-side severity enum.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Event is the unified unit of telemetry produced by collectors and shipped
// to the center. Seq and Timestamp are stamped centrally by the agent's emit
// function so collectors never need to worry about ordering or the clock.
type Event struct {
	Seq       uint64            `json:"seq"`
	Type      EventType         `json:"type"`
	Severity  Severity          `json:"severity"`
	Score     int               `json:"score"` // 0-100 local pre-score
	Title     string            `json:"title"`
	Message   string            `json:"message"`
	TraceKey  string            `json:"trace_key,omitempty"` // ip / session / inode / pid-lineage
	SiteID    string            `json:"site_id,omitempty"`
	Entities  map[string]string `json:"entities,omitempty"` // ip, file, pid, user, url...
	Data      map[string]any    `json:"data,omitempty"`
	Timestamp time.Time         `json:"ts"`
}
