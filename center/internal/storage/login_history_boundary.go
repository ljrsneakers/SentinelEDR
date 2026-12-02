package storage

func ValidLoginHistoryMethod(value string) bool {
	return value == LoginMethodPassword || value == LoginMethodPasswordTOTP ||
		value == LoginMethodPasswordRecovery
}

func ValidLoginSessionKind(value string) bool {
	return value == LoginSessionFull || value == LoginSessionPasswordChange
}

func ValidateLoginHistoryInput(in LoginHistoryInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.UserID) ||
		in.ExpectedAuthVersion < 1 || in.ExpectedAuthVersion > MaxLoginGeneration ||
		!ValidLoginHistoryMethod(in.Method) || !ValidLoginSessionKind(in.SessionKind) {
		return ErrInvalidLoginHistory
	}
	return nil
}

func ValidateLoginHistory(entries []LoginHistoryEntry, limit int) error {
	if limit < 1 || limit > MaxLoginHistoryLimit || len(entries) > limit {
		return ErrInvalidLoginHistory
	}
	previous := int64(MaxLoginGeneration + 1)
	seen := make(map[int64]struct{}, len(entries))
	for _, entry := range entries {
		if !ValidLoginUUID(entry.OrgID) || !ValidLoginUUID(entry.UserID) ||
			entry.Generation < 1 || entry.Generation > MaxLoginGeneration || entry.Generation >= previous ||
			!ValidLoginHistoryMethod(entry.Method) || !ValidLoginSessionKind(entry.SessionKind) ||
			entry.OccurredAt.IsZero() {
			return ErrInvalidLoginHistory
		}
		if _, err := entry.OccurredAt.MarshalJSON(); err != nil {
			return ErrInvalidLoginHistory
		}
		if _, exists := seen[entry.Generation]; exists {
			return ErrInvalidLoginHistory
		}
		seen[entry.Generation] = struct{}{}
		previous = entry.Generation
	}
	return nil
}

func ValidateLoginHistoryPage(entries []LoginHistoryEntry, orgID, userID string, beforeGeneration int64, limit int) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || beforeGeneration < 0 ||
		beforeGeneration > MaxLoginGeneration || ValidateLoginHistory(entries, limit) != nil {
		return ErrInvalidLoginHistory
	}
	for _, entry := range entries {
		if entry.OrgID != orgID || entry.UserID != userID ||
			(beforeGeneration > 0 && entry.Generation >= beforeGeneration) {
			return ErrInvalidLoginHistory
		}
	}
	return nil
}

func ValidLoginHistoryEntry(entry LoginHistoryEntry) bool {
	return ValidateLoginHistory([]LoginHistoryEntry{entry}, 1) == nil
}
