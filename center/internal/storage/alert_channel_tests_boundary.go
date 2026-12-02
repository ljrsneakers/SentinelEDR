package storage

func ValidateAlertChannelTestInput(in AlertChannelTestInput) error {
	if !ValidLoginUUID(in.RequestID) || !validAlertChannelKind(in.Kind) ||
		in.ExpectedVersion < 1 || in.ExpectedVersion > MaxAlertPolicyVersion {
		return ErrInvalidAlertChannelTestResult
	}
	return nil
}

func ValidateAlertChannelTest(test AlertChannelTest) error {
	if !ValidLoginUUID(test.RequestID) || !validAlertChannelKind(test.Kind) ||
		test.TestedVersion < 1 || test.TestedVersion > MaxAlertPolicyVersion ||
		!validFindingTime(test.RequestedAt) {
		return ErrInvalidAlertChannelTestResult
	}
	switch test.Status {
	case AlertChannelTestQueued:
		if test.ClaimedAt != nil || test.CompletedAt != nil {
			return ErrInvalidAlertChannelTestResult
		}
	case AlertChannelTestRunning:
		if test.ClaimedAt == nil || test.CompletedAt != nil ||
			!validFindingTime(*test.ClaimedAt) || test.ClaimedAt.Before(test.RequestedAt) {
			return ErrInvalidAlertChannelTestResult
		}
	case AlertChannelTestSucceeded, AlertChannelTestUnknown, AlertChannelTestUnavailable:
		if test.ClaimedAt == nil || test.CompletedAt == nil ||
			!validFindingTime(*test.ClaimedAt) || !validFindingTime(*test.CompletedAt) ||
			test.ClaimedAt.Before(test.RequestedAt) || test.CompletedAt.Before(*test.ClaimedAt) {
			return ErrInvalidAlertChannelTestResult
		}
	case AlertChannelTestStale:
		if test.ClaimedAt != nil || test.CompletedAt == nil ||
			!validFindingTime(*test.CompletedAt) || test.CompletedAt.Before(test.RequestedAt) {
			return ErrInvalidAlertChannelTestResult
		}
	default:
		return ErrInvalidAlertChannelTestResult
	}
	return nil
}

func ValidateAlertChannelTestForInput(test AlertChannelTest, in AlertChannelTestInput) error {
	if ValidateAlertChannelTestInput(in) != nil || ValidateAlertChannelTest(test) != nil ||
		test.RequestID != in.RequestID || test.Kind != in.Kind ||
		test.TestedVersion != in.ExpectedVersion {
		return ErrInvalidAlertChannelTestResult
	}
	return nil
}

func validAlertChannelTestTerminal(status string) bool {
	return status == AlertChannelTestSucceeded || status == AlertChannelTestUnknown ||
		status == AlertChannelTestUnavailable
}
