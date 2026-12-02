//go:build !linux

package hostaction

type RetentionMaintainer struct{}

func OpenRetentionMaintainer(*FileExecutor, RetentionMaintenanceConfig) (*RetentionMaintainer, error) {
	return nil, ErrExecutorUnavailable
}

func (*RetentionMaintainer) Sweep() RetentionSweepResult {
	return RetentionSweepResult{Failed: 1}
}
