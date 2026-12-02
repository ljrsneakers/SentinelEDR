package transport

import (
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// enrollRequest is posted to POST /api/v1/enroll over server-auth TLS. The agent
// keeps its private key local and sends only a CSR. Mirrors the center's
// ingest.EnrollRequest wire contract (the two live in separate Go modules).
type enrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	CSRPEM   string `json:"csr_pem"`
}

// enrollResponse carries the CA-signed client cert plus the CA cert.
type enrollResponse struct {
	AgentID     string    `json:"agent_id"`
	CertPEM     string    `json:"cert_pem"`
	CACertPEM   string    `json:"ca_cert_pem"`
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
}

// batchRequest is posted to POST /api/v1/events:batch over mTLS. model.Event's
// JSON tags match the center's ingest.Event exactly, so events ship as-is.
type batchRequest struct {
	Events []model.Event `json:"events"`
}

// batchResponse reports the highest sequence the center durably accepted. The
// client verifies that it covers the submitted batch before reporting success;
// the shipper then removes that exact batch from its offline buffer.
type batchResponse struct {
	AckedSeq uint64 `json:"acked_seq"`
	Accepted int    `json:"accepted"`
}

// Command is a center→agent instruction delivered on the heartbeat response
// (M2.6 auto-block loop). Mirrors the center's ingest.Command wire contract.
// Action is "block_ip"/"unblock_ip"; TTLSec is a block-lease hint (0 => the
// agent's configured default/permanent). Exported so the heartbeat loop (package
// main) can hand commands to the executor and echo IDs in acks.
type Command struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	IP     string `json:"ip"`
	Reason string `json:"reason,omitempty"`
	TTLSec int    `json:"ttl_sec,omitempty"`
}

// CommandAck reports a delivered command's outcome back to the center on the
// next heartbeat. Mirrors the center's ingest.CommandAck. Status is "acked"
// (executed) or "failed"; Detail carries the error/skip reason.
type CommandAck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// UpgradeCommand is a separate high-privilege channel from firewall commands.
// It carries only signed release identity; the artifact is fetched by SHA-256
// from the fixed mTLS Center endpoint, never from a wire-provided URL/path.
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

// ConfigCommand is a separate signed configuration channel. It carries no URL,
// path, YAML body or trust material; the artifact is fetched by digest from the
// same mTLS Center.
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

// HostResponseCommand is the immutable identity envelope for one separately
// approved file-quarantine, file-restore or process-termination request. It
// deliberately has no absolute path, command line, shell, signal number,
// environment or detail.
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

// HostResponseAck carries only a fixed state. Executor diagnostics remain
// local and can never become a heartbeat payload or Center log.
type HostResponseAck struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

// heartbeatRequest is posted to POST /api/v1/heartbeat over mTLS. The agent id
// is taken from the client-cert CN server-side, so only mutable liveness facts
// travel in the body. Mirrors the center's ingest.HeartbeatRequest contract.
// Acks carries results of commands delivered on prior heartbeats (M2.6).
type heartbeatRequest struct {
	Hostname         string                  `json:"hostname,omitempty"`
	Version          string                  `json:"version,omitempty"`
	Acks             []CommandAck            `json:"acks,omitempty"`
	UpgradeAcks      []UpgradeAck            `json:"upgrade_acks,omitempty"`
	MaintenanceAcks  []MaintenanceUpgradeAck `json:"maintenance_upgrade_acks,omitempty"`
	ConfigAcks       []ConfigAck             `json:"config_acks,omitempty"`
	HostResponseAcks []HostResponseAck       `json:"host_response_acks,omitempty"`
}

// heartbeatResponse is the center's liveness ack (ok=true on success). Commands
// carries pending center→agent instructions this agent must execute (M2.6).
type heartbeatResponse struct {
	OK           bool                       `json:"ok"`
	Commands     []Command                  `json:"commands,omitempty"`
	Upgrade      *UpgradeCommand            `json:"upgrade,omitempty"`
	Maintenance  *MaintenanceUpgradeCommand `json:"maintenance_upgrade,omitempty"`
	Config       *ConfigCommand             `json:"config,omitempty"`
	HostResponse *HostResponseCommand       `json:"host_response,omitempty"`
}
