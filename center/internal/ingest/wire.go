// Package ingest is the center's agent-facing edge: it terminates mTLS, enrolls
// new agents (one-time token -> CA-signed client cert) and accepts batched event
// uploads, handing them to a pluggable Sink (the Redis Stream producer lands in
// P1.6). It is deliberately thin — authenticate, validate, enqueue, never block
// the agent — per the architecture's "削峰" ingest contract.
package ingest

import (
	"time"

	"github.com/sentineledr/center/internal/model"
)

// EnrollRequest is posted to POST /api/v1/enroll over server-auth TLS (the agent
// has no client cert yet). The agent generates its keypair locally and sends
// only a CSR, so its private key never leaves the host.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	CSRPEM   string `json:"csr_pem"`
}

// EnrollResponse returns the signed client cert plus the CA cert the agent uses
// to verify the ingest server on subsequent mTLS connections.
type EnrollResponse struct {
	AgentID     string    `json:"agent_id"`
	CertPEM     string    `json:"cert_pem"`
	CACertPEM   string    `json:"ca_cert_pem"`
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
}

// Event is the shared event contract (see internal/model). Aliased here so the
// ingest wire types read naturally and existing references keep working, while
// the pipeline producer — which accepts []model.Event — structurally satisfies
// Sink without importing this package (no import cycle).
type Event = model.Event

// BatchRequest is posted to POST /api/v1/events:batch over mTLS.
type BatchRequest struct {
	Events []Event `json:"events"`
}

// BatchResponse tells the agent the highest sequence number durably accepted so
// it can Ack its offline buffer up to AckedSeq. Accepted counts non-duplicate
// events this call ingested.
type BatchResponse struct {
	AckedSeq uint64 `json:"acked_seq"`
	Accepted int    `json:"accepted"`
}

// Command is a center→agent instruction delivered on the heartbeat response
// (M2.6 auto-block loop). Action is "block_ip"/"unblock_ip"; IP is the textual
// target; TTLSec is a block-lease hint (0 => agent default/permanent). The agent
// echoes ID in its CommandAck so the center can close the loop.
type Command struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	IP     string `json:"ip"`
	Reason string `json:"reason,omitempty"`
	TTLSec int    `json:"ttl_sec,omitempty"`
}

// CommandAck reports the outcome of a previously delivered command, carried up
// on the next heartbeat request. Status is "acked" (executed) or "failed";
// Detail carries the error/skip reason when failed.
type CommandAck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type UpgradeCommand struct {
	JobID         string `json:"job_id"`
	ClaimEpoch    int64  `json:"claim_epoch"`
	ReleaseID     string `json:"release_id"`
	TargetVersion string `json:"target_version"`
	Architecture  string `json:"architecture"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Signature     string `json:"signature"`
}

type UpgradeAck struct {
	JobID      string `json:"job_id"`
	ClaimEpoch int64  `json:"claim_epoch"`
	SHA256     string `json:"sha256"`
	Status     string `json:"status"`
}

// MaintenanceUpgradeCommand is a fixed-target signed CLI release. Tool and
// destination path are intentionally absent: both are compiled into the Agent.
type MaintenanceUpgradeCommand struct {
	JobID         string `json:"job_id"`
	ReleaseID     string `json:"release_id"`
	TargetVersion string `json:"target_version"`
	Architecture  string `json:"architecture"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Signature     string `json:"signature"`
}

type MaintenanceUpgradeAck struct {
	JobID  string `json:"job_id"`
	Status string `json:"status"`
}

type ConfigCommand struct {
	JobID      string `json:"job_id"`
	ClaimEpoch int64  `json:"claim_epoch"`
	ConfigID   string `json:"config_id"`
	Revision   int64  `json:"revision"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Signature  string `json:"signature"`
}

type ConfigAck struct {
	JobID      string `json:"job_id"`
	ClaimEpoch int64  `json:"claim_epoch"`
	SHA256     string `json:"sha256"`
	Status     string `json:"status"`
}

// HostResponseCommand is a separately approved destructive host action. It
// contains only an immutable quarantine, restore or process identity; no
// absolute path, command line, shell, signal number, environment or free text
// is allowed on this channel.
type HostResponseCommand struct {
	RequestID                string `json:"request_id"`
	SourceEventID            string `json:"source_event_id,omitempty"`
	QuarantineRequestID      string `json:"quarantine_request_id,omitempty"`
	Action                   string `json:"action"`
	RootID                   string `json:"root_id,omitempty"`
	RelativePath             string `json:"relative_path,omitempty"`
	ExpectedDevice           uint64 `json:"expected_device,omitempty"`
	ExpectedInode            uint64 `json:"expected_inode,omitempty"`
	ExpectedNlink            uint64 `json:"expected_nlink,omitempty"`
	ExpectedSize             int64  `json:"expected_size,omitempty"`
	ExpectedSHA256           string `json:"expected_sha256,omitempty"`
	BootID                   string `json:"boot_id,omitempty"`
	PID                      int    `json:"pid,omitempty"`
	ExpectedStartTicks       uint64 `json:"expected_start_ticks,omitempty"`
	ExpectedExecutableDevice uint64 `json:"expected_executable_device,omitempty"`
	ExpectedExecutableInode  uint64 `json:"expected_executable_inode,omitempty"`
	ExpectedUID              uint32 `json:"expected_uid,omitempty"`
	Escalate                 bool   `json:"escalate,omitempty"`
}

// HostResponseAck reports only a fixed state transition. Diagnostic text is
// deliberately absent so privileged executor output cannot cross this edge.
type HostResponseAck struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

// HeartbeatRequest is posted to POST /api/v1/heartbeat over mTLS. The agent id
// comes from the client-cert CN, so the body carries only mutable liveness
// facts. Hostname/Version let the center self-heal the asset row (get-or-create)
// when a heartbeat arrives before any event has materialized it — e.g. an idle
// host whose collectors have produced nothing yet, or after a center DB reset.
// Acks carries results of commands delivered on prior heartbeats (M2.6).
type HeartbeatRequest struct {
	Hostname         string                  `json:"hostname,omitempty"`
	Version          string                  `json:"version,omitempty"`
	Acks             []CommandAck            `json:"acks,omitempty"`
	UpgradeAcks      []UpgradeAck            `json:"upgrade_acks,omitempty"`
	MaintenanceAcks  []MaintenanceUpgradeAck `json:"maintenance_upgrade_acks,omitempty"`
	ConfigAcks       []ConfigAck             `json:"config_acks,omitempty"`
	HostResponseAcks []HostResponseAck       `json:"host_response_acks,omitempty"`
}

// HeartbeatResponse acknowledges liveness. OK is always true on a 200; it exists
// so the agent can assert a well-formed body (vs. a proxy's opaque 200) and so
// server-driven fields can be added without changing the status contract.
// Commands carries pending center→agent instructions for this agent (M2.6);
// empty/omitted when there is nothing to do.
type HeartbeatResponse struct {
	OK           bool                       `json:"ok"`
	Commands     []Command                  `json:"commands,omitempty"`
	Upgrade      *UpgradeCommand            `json:"upgrade,omitempty"`
	Maintenance  *MaintenanceUpgradeCommand `json:"maintenance_upgrade,omitempty"`
	Config       *ConfigCommand             `json:"config,omitempty"`
	HostResponse *HostResponseCommand       `json:"host_response,omitempty"`
}
