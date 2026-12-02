package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateAccountSessionsRequiresExactIdentityOrderAndBound(t *testing.T) {
	now := time.Date(2026, 8, 21, 2, 0, 0, 0, time.UTC)
	valid := AccountSession{ID: "33333333-3333-4333-8333-333333333333", OrgID: testLoginOrgID,
		UserID: testLoginUserID, Generation: 2, SessionKind: LoginSessionFull, AuthMethod: LoginMethodPasswordTOTP,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := ValidateAccountSessions([]AccountSession{valid}, testLoginOrgID, testLoginUserID, 1); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*AccountSession){
		"bad id":      func(v *AccountSession) { v.ID = "session-1" },
		"cross org":   func(v *AccountSession) { v.OrgID = testLoginUserID },
		"zero gen":    func(v *AccountSession) { v.Generation = 0 },
		"bad kind":    func(v *AccountSession) { v.SessionKind = "refresh" },
		"bad method":  func(v *AccountSession) { v.AuthMethod = "trusted_device" },
		"bad name":    func(v *AccountSession) { v.DisplayName = "name\u202e" },
		"bad expiry":  func(v *AccountSession) { v.ExpiresAt = now.Add(-time.Second) },
		"bad revoked": func(v *AccountSession) { old := now.Add(-time.Second); v.RevokedAt = &old },
	} {
		t.Run(name, func(t *testing.T) {
			value := valid
			edit(&value)
			if err := ValidateAccountSessions([]AccountSession{value}, testLoginOrgID, testLoginUserID, 1); !errors.Is(err, ErrInvalidAccountSession) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	duplicate := []AccountSession{valid, valid}
	if err := ValidateAccountSessions(duplicate, testLoginOrgID, testLoginUserID, 2); !errors.Is(err, ErrInvalidAccountSession) {
		t.Fatalf("duplicate error=%v", err)
	}
}

func TestValidAccountSessionAuthMethodKeepsOnlyExplicitLegacyUnknown(t *testing.T) {
	for _, value := range []string{AccountSessionAuthMethodUnknown, LoginMethodPassword,
		LoginMethodPasswordTOTP, LoginMethodPasswordRecovery} {
		if !ValidAccountSessionAuthMethod(value) {
			t.Fatalf("valid method rejected: %q", value)
		}
	}
	for _, value := range []string{"", "UNKNOWN", "password_recovery "} {
		if ValidAccountSessionAuthMethod(value) {
			t.Fatalf("invalid method accepted: %q", value)
		}
	}
}

func TestValidAccountSessionDisplayName(t *testing.T) {
	for _, value := range []string{"", "值班终端", strings.Repeat("a", 64), "开发\u200d终端"} {
		if !ValidAccountSessionDisplayName(value) {
			t.Fatalf("valid value rejected: %q", value)
		}
	}
	for _, value := range []string{
		strings.Repeat("a", 65), " leading", "trailing ", "line\nfeed", "tab\tname",
		"name\u061c", "name\u202e", "name\u2066", string([]byte{0xff}),
	} {
		if ValidAccountSessionDisplayName(value) {
			t.Fatalf("invalid value accepted: %q", value)
		}
	}
}

func TestLoginSessionBoundaryAcceptsDurationsAndAuthorityResult(t *testing.T) {
	issuedAt := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	input := LoginSessionInput{LoginHistoryInput: LoginHistoryInput{OrgID: testLoginOrgID,
		UserID: testLoginUserID, ExpectedAuthVersion: 7, Method: LoginMethodPassword,
		SessionKind: LoginSessionFull}, SessionID: "33333333-3333-4333-8333-333333333333",
		AccessTTL: 15 * time.Minute, Refresh: &RefreshSessionIssue{Generation: 1,
			CurrentHash: make([]byte, 32), CSRFHash: make([]byte, 32), KeyIdentity: make([]byte, 32),
			FamilyTTL: 30 * 24 * time.Hour}}
	if err := ValidateLoginSessionInput(input); err != nil {
		t.Fatal(err)
	}
	result := LoginSessionResult{Session: AccountSession{ID: input.SessionID, OrgID: input.OrgID,
		UserID: input.UserID, Generation: 1, SessionKind: input.SessionKind, AuthMethod: input.Method,
		CreatedAt: issuedAt, ExpiresAt: issuedAt.Add(input.AccessTTL)},
		History: LoginHistoryEntry{OrgID: input.OrgID, UserID: input.UserID, Generation: 1,
			Method: input.Method, SessionKind: input.SessionKind, OccurredAt: issuedAt},
		RefreshExpiresAt: issuedAt.Add(input.Refresh.FamilyTTL)}
	if !ValidLoginSessionResult(result) {
		t.Fatal("valid authority result rejected")
	}
	for name, edit := range map[string]func(*LoginSessionInput){
		"subsecond access ttl":  func(v *LoginSessionInput) { v.AccessTTL = time.Nanosecond },
		"fractional access ttl": func(v *LoginSessionInput) { v.AccessTTL += time.Nanosecond },
		"short family":          func(v *LoginSessionInput) { v.Refresh.FamilyTTL = 59 * time.Minute },
		"fractional family":     func(v *LoginSessionInput) { v.Refresh.FamilyTTL += time.Nanosecond },
		"family before access":  func(v *LoginSessionInput) { v.Refresh.FamilyTTL = v.AccessTTL },
		"refresh on restricted": func(v *LoginSessionInput) {
			v.SessionKind = LoginSessionPasswordChange
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := input
			refresh := *input.Refresh
			value.Refresh = &refresh
			edit(&value)
			if err := ValidateLoginSessionInput(value); !errors.Is(err, ErrInvalidAccountSession) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	result.History.OccurredAt = issuedAt.Add(time.Second)
	if ValidLoginSessionResult(result) {
		t.Fatal("mismatched authority result accepted")
	}
	result.History.OccurredAt = issuedAt.Add(time.Nanosecond)
	result.Session.CreatedAt = result.History.OccurredAt
	result.Session.ExpiresAt = result.Session.CreatedAt.Add(input.AccessTTL)
	result.RefreshExpiresAt = result.Session.CreatedAt.Add(input.Refresh.FamilyTTL)
	if ValidLoginSessionResult(result) {
		t.Fatal("fractional authority result accepted")
	}
}

func TestRefreshRotationBoundaryRequiresTTLAndAuthorityTime(t *testing.T) {
	now := time.Date(2026, 8, 21, 9, 0, 0, 0, time.UTC)
	input := RefreshRotationInput{SessionID: "33333333-3333-4333-8333-333333333333",
		PresentedGeneration: 1, PresentedHash: make([]byte, 32), SuccessorHash: make([]byte, 32),
		CSRFHash: make([]byte, 32), KeyIdentity: make([]byte, 32), AccessTTL: 15 * time.Minute}
	if err := ValidateRefreshRotationInput(input, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	input.AccessTTL = 0
	if err := ValidateRefreshRotationInput(input, 30*time.Second); !errors.Is(err, ErrInvalidRefreshSession) {
		t.Fatalf("zero ttl error=%v", err)
	}
	result := RefreshRotationResult{OrgID: testLoginOrgID, UserID: testLoginUserID, Role: "viewer",
		AuthVersion: 1, SessionKind: LoginSessionFull, Generation: 2,
		Disposition: RefreshDispositionRotated, IssuedAt: now,
		AccessExpiresAt: now.Add(15 * time.Minute), RefreshExpiresAt: now.Add(time.Hour)}
	if !ValidRefreshRotationResult(result) {
		t.Fatal("valid authority result rejected")
	}
	result.IssuedAt = time.Time{}
	if ValidRefreshRotationResult(result) {
		t.Fatal("missing authority time accepted")
	}
}
