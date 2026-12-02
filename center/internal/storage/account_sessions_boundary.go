package storage

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func ValidateLoginSessionInput(in LoginSessionInput) error {
	if ValidateLoginHistoryInput(in.LoginHistoryInput) != nil || !ValidLoginUUID(in.SessionID) ||
		in.AccessTTL < time.Second || in.AccessTTL%time.Second != 0 {
		return ErrInvalidAccountSession
	}
	if in.Refresh != nil && !validRefreshSessionIssue(*in.Refresh, in.AccessTTL, in.SessionKind) {
		return ErrInvalidAccountSession
	}
	return nil
}

func validRefreshSessionIssue(value RefreshSessionIssue, accessTTL time.Duration, sessionKind string) bool {
	if sessionKind != LoginSessionFull || value.Generation != 1 || len(value.CurrentHash) != 32 ||
		len(value.CSRFHash) != 32 || len(value.KeyIdentity) != 32 ||
		value.FamilyTTL < time.Hour || value.FamilyTTL > 90*24*time.Hour ||
		value.FamilyTTL <= accessTTL || value.FamilyTTL%time.Second != 0 {
		return false
	}
	return true
}

func ValidLoginSessionResult(value LoginSessionResult) bool {
	if !ValidAccountSession(value.Session) || !ValidLoginHistoryEntry(value.History) ||
		value.Session.OrgID != value.History.OrgID || value.Session.UserID != value.History.UserID ||
		value.Session.SessionKind != value.History.SessionKind ||
		value.Session.AuthMethod != value.History.Method ||
		!value.Session.CreatedAt.Equal(value.History.OccurredAt) ||
		value.Session.CreatedAt.Nanosecond() != 0 || value.Session.ExpiresAt.Nanosecond() != 0 {
		return false
	}
	if value.RefreshExpiresAt.IsZero() {
		return true
	}
	if value.Session.SessionKind != LoginSessionFull ||
		!value.RefreshExpiresAt.After(value.Session.ExpiresAt) || value.RefreshExpiresAt.Nanosecond() != 0 {
		return false
	}
	_, err := value.RefreshExpiresAt.MarshalJSON()
	return err == nil
}

func ValidateRefreshRotationInput(in RefreshRotationInput, replayGrace time.Duration) error {
	if !ValidLoginUUID(in.SessionID) || in.PresentedGeneration < 1 ||
		in.PresentedGeneration >= MaxLoginGeneration || len(in.PresentedHash) != 32 ||
		len(in.SuccessorHash) != 32 || len(in.CSRFHash) != 32 || len(in.KeyIdentity) != 32 ||
		in.AccessTTL <= 0 ||
		replayGrace < time.Second || replayGrace > time.Minute {
		return ErrInvalidRefreshSession
	}
	return nil
}

func ValidRefreshRotationResult(value RefreshRotationResult) bool {
	if !ValidLoginUUID(value.OrgID) || !ValidLoginUUID(value.UserID) || !validManagedRole(value.Role) ||
		value.AuthVersion < 1 || value.AuthVersion > MaxLoginGeneration ||
		!ValidLoginSessionKind(value.SessionKind) || value.Generation < 2 ||
		value.Generation > MaxLoginGeneration || value.IssuedAt.IsZero() || value.IssuedAt.Unix() < 0 ||
		value.AccessExpiresAt.IsZero() || !value.AccessExpiresAt.After(value.IssuedAt) ||
		value.RefreshExpiresAt.IsZero() || value.AccessExpiresAt.After(value.RefreshExpiresAt) ||
		(value.Disposition != RefreshDispositionRotated && value.Disposition != RefreshDispositionReplayed) {
		return false
	}
	if _, err := value.IssuedAt.MarshalJSON(); err != nil {
		return false
	}
	if _, err := value.AccessExpiresAt.MarshalJSON(); err != nil {
		return false
	}
	if _, err := value.RefreshExpiresAt.MarshalJSON(); err != nil {
		return false
	}
	return true
}

func ValidAccountSession(value AccountSession) bool {
	if !ValidLoginUUID(value.ID) || !ValidLoginUUID(value.OrgID) || !ValidLoginUUID(value.UserID) ||
		value.Generation < 1 || value.Generation > MaxLoginGeneration ||
		!ValidLoginSessionKind(value.SessionKind) || !ValidAccountSessionAuthMethod(value.AuthMethod) ||
		!ValidAccountSessionDisplayName(value.DisplayName) ||
		value.CreatedAt.IsZero() || value.ExpiresAt.IsZero() ||
		value.ExpiresAt.Before(value.CreatedAt) {
		return false
	}
	if _, err := value.CreatedAt.MarshalJSON(); err != nil {
		return false
	}
	if _, err := value.ExpiresAt.MarshalJSON(); err != nil {
		return false
	}
	if value.RevokedAt != nil {
		if value.RevokedAt.Before(value.CreatedAt) {
			return false
		}
		if _, err := value.RevokedAt.MarshalJSON(); err != nil {
			return false
		}
	}
	return true
}

// ValidAccountSessionAuthMethod accepts unknown only for rows created before
// M4.287a. ValidateLoginSessionInput still requires one of the three proven
// LoginMethod values, so new writes cannot manufacture an unknown method.
func ValidAccountSessionAuthMethod(value string) bool {
	return value == AccountSessionAuthMethodUnknown || ValidLoginHistoryMethod(value)
}

// ValidAccountSessionDisplayName 验证用户备注的最小文本边界。空串表示清除；
// 非空值必须保持原样，禁止控制字符和会改变视觉顺序的双向格式符。
func ValidAccountSessionDisplayName(value string) bool {
	if len(value) > MaxAccountSessionDisplayNameBytes || !utf8.ValidString(value) {
		return false
	}
	if value == "" {
		return true
	}
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || isBidiFormatRune(r) {
			return false
		}
	}
	return true
}

func isBidiFormatRune(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' ||
		(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

func ValidateAccountSessions(values []AccountSession, orgID, userID string, limit int) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(userID) || limit < 1 ||
		limit > MaxAccountSessionLimit || len(values) > limit {
		return ErrInvalidAccountSession
	}
	previous := int64(MaxLoginGeneration + 1)
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !ValidAccountSession(value) || value.OrgID != orgID || value.UserID != userID ||
			value.Generation >= previous {
			return ErrInvalidAccountSession
		}
		if _, exists := seen[value.ID]; exists {
			return ErrInvalidAccountSession
		}
		seen[value.ID] = struct{}{}
		previous = value.Generation
	}
	return nil
}
