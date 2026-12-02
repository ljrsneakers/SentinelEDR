//go:build !linux

package hostaction

type RetentionLocalStatus struct {
	Version     int
	UpdatedUnix int64
	Scanned     int
	Purged      int
	Retained    int
	Failed      int
}

type RetentionControlSnapshot struct {
	EvidenceHoldCount int
	StatusAvailable   bool
	Status            RetentionLocalStatus
}

func SetRetentionEvidenceHold(string, string, bool) (int, error) {
	return 0, ErrExecutorUnavailable
}

func ReadRetentionControlSnapshot(string) (RetentionControlSnapshot, error) {
	return RetentionControlSnapshot{}, ErrExecutorUnavailable
}
