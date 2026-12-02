package toolupgrade

import "context"

const (
	BootstrapManifestFile  = "release.json"
	BootstrapCandidateFile = "candidate"
	DaemonCapabilityV1     = "maintenance-cli-upgrade-v1"
)

// BootstrapOptions contains only locally frozen paths. Production callers use
// compile-time constants; fields remain injectable so the same boundary can be
// exercised against isolated test roots.
type BootstrapOptions struct {
	StagingRoot     string
	TransactionRoot string
	ToolPath        string
	PublicKeyPath   string
	AgentBinaryPath string
	ClientCertPath  string
	ClientKeyPath   string
	CACertPath      string
	ExpectedAgentID string
	Architecture    string
}

type BootstrapPrecondition interface {
	Check(context.Context) error
}

// Bootstrap installs the first signed quarantinekeyctl only when no current
// tool or maintenance transaction exists. It never creates upgrade state or a
// synthetic known-good copy.
func Bootstrap(ctx context.Context, options BootstrapOptions, stopped BootstrapPrecondition,
	capability HealthChecker, health HealthChecker) error {
	return bootstrapPlatform(ctx, options, stopped, capability, health)
}
