package hostaction

import (
	"errors"
	"time"
)

const (
	OutcomeReady            = "ready"
	OutcomeSucceeded        = "succeeded"
	OutcomeStaleOrUnsafe    = "stale_or_unsafe"
	OutcomeRejected         = "rejected"
	OutcomeFailed           = "failed"
	OutcomeExecutionUnknown = "execution_unknown"
)

var ErrExecutorUnavailable = errors.New("host action executor unavailable")

// FileExecutorConfig contains only local, startup-time authority. Roots maps a
// stable RootID to its absolute local directory; neither this mapping, VaultDir,
// keys nor evidence holds may come from a Center request.
type FileExecutorConfig struct {
	Policy            Policy
	Roots             map[string]string
	VaultDir          string
	MasterKey         []byte
	PreviousMasterKey []byte
	EvidenceHoldIDs   []string
}

// FileResult deliberately contains no path, digest, inode or diagnostic text.
// Replayed means the persistent ledger returned an already-fixed terminal fact.
type FileResult struct {
	RequestID string
	Outcome   string
	Replayed  bool
}

// ProcessExecutorConfig contains only local startup authority. Acceptance mode
// requires descendants of the local test process. Production mode disables
// that fixture relationship only when an exact cgroup-v2 allowlist is present.
type ProcessExecutorConfig struct {
	Policy            Policy
	ProcRoot          string
	CgroupRoot        string
	StateDir          string
	GracePeriod       time.Duration
	RequireDescendant bool
	// AllowedCgroups is a local exact cgroup-v2 allowlist used only when
	// RequireDescendant is false. It must never come from Center.
	AllowedCgroups   []string
	ProtectedCgroups []string
}

// ProcessResult never contains a PID, executable identity or diagnostic text.
type ProcessResult struct {
	RequestID string
	Outcome   string
	Replayed  bool
}
