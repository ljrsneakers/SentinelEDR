package storage

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
)

const (
	DefaultManagedAccountLimit = 50
	MaxManagedAccountLimit     = 200
	MaxManagedAccountPageCost  = 1 << 20
)

var (
	ErrInvalidManagedAccounts   = errors.New("storage: invalid managed accounts")
	ErrAccountActorUnauthorized = errors.New("storage: account actor unauthorized")
	ErrAccountUsernameConflict  = errors.New("storage: account username conflict")
	ErrAccountVersionConflict   = errors.New("storage: account version conflict")
	ErrAccountMFAConflict       = errors.New("storage: account MFA conflict")
	ErrLastActiveOwner          = errors.New("storage: last active owner")
)

// ManagedAccount is the credential-free projection exposed to an organization owner.
// Password hashes, email, MFA secrets/recovery material and login metadata never
// cross this boundary. MFAEnabled is only the fixed policy bit required to offer
// the explicit owner recovery action without reading any credential material.
type ManagedAccount struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	Role               string    `json:"role"`
	IsActive           bool      `json:"is_active"`
	AuthVersion        int64     `json:"auth_version"`
	MustChangePassword bool      `json:"must_change_password"`
	MFAEnabled         bool      `json:"mfa_enabled"`
	CreatedAt          time.Time `json:"created_at"`
}

type ManagedAccountQuery struct {
	OrgID       string
	ActorUserID string
	Limit       int
	Before      time.Time
	BeforeID    string
}

type CreateManagedAccountInput struct {
	OrgID        string
	ActorUserID  string
	Username     string
	PasswordHash string
	Role         string
}

type UpdateManagedAccountInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
	Role                string
	IsActive            bool
	ChangeRole          bool
	ChangeActive        bool
}

type ResetManagedAccountPasswordInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
	PasswordHash        string
}

type DeleteManagedAccountInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
}

// DeletedManagedAccount is the credential-free completion proof returned by
// the Store. The HTTP boundary intentionally emits no deleted account body.
type DeletedManagedAccount struct {
	ID          string
	AuthVersion int64
	DeletedAt   time.Time
}

// ManagedDeletedAccount is the credential-free tombstone projection exposed
// to an organization owner. It is intentionally separate from ManagedAccount:
// a deleted identity must never be mistaken for a login-capable account.
type ManagedDeletedAccount struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	AuthVersion int64     `json:"auth_version"`
	CreatedAt   time.Time `json:"created_at"`
	DeletedAt   time.Time `json:"deleted_at"`
}

type ManagedDeletedAccountQuery struct {
	OrgID       string
	ActorUserID string
	Limit       int
	Before      time.Time
	BeforeID    string
}

type RestoreManagedAccountInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
	PasswordHash        string
}

type RevokeManagedAccountSessionsInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
}

// ResetManagedAccountMFAInput is an owner-authorized, cross-user recovery
// request. It deliberately carries no TOTP secret, recovery code or password.
type ResetManagedAccountMFAInput struct {
	OrgID               string
	ActorUserID         string
	TargetUserID        string
	ExpectedAuthVersion int64
}

type AccountManagementStore interface {
	ListManagedAccounts(ctx context.Context, q ManagedAccountQuery) ([]ManagedAccount, error)
	ListDeletedManagedAccounts(ctx context.Context, q ManagedDeletedAccountQuery) ([]ManagedDeletedAccount, error)
	CreateManagedAccount(ctx context.Context, in CreateManagedAccountInput) (ManagedAccount, error)
	UpdateManagedAccount(ctx context.Context, in UpdateManagedAccountInput) (ManagedAccount, error)
	ResetManagedAccountPassword(ctx context.Context, in ResetManagedAccountPasswordInput) (ManagedAccount, error)
	DeleteManagedAccount(ctx context.Context, in DeleteManagedAccountInput) (DeletedManagedAccount, error)
	RestoreManagedAccount(ctx context.Context, in RestoreManagedAccountInput) (ManagedAccount, error)
	RevokeManagedAccountSessions(ctx context.Context, in RevokeManagedAccountSessionsInput) (ManagedAccount, error)
	ResetManagedAccountMFA(ctx context.Context, in ResetManagedAccountMFAInput) (ManagedAccount, error)
}

func ValidateResetManagedAccountMFAInput(in ResetManagedAccountMFAInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ActorUserID == in.TargetUserID || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion >= 9007199254740991 {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateRevokeManagedAccountSessionsInput(in RevokeManagedAccountSessionsInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ActorUserID == in.TargetUserID || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion >= 9007199254740991 {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateRestoreManagedAccountInput(in RestoreManagedAccountInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ActorUserID == in.TargetUserID || in.ExpectedAuthVersion < 2 ||
		in.ExpectedAuthVersion > 9007199254740991 || !auth.ValidPasswordHash(in.PasswordHash) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateManagedDeletedAccountQuery(q ManagedDeletedAccountQuery) error {
	if !ValidLoginUUID(q.OrgID) || !ValidLoginUUID(q.ActorUserID) || q.Limit < 0 || q.Limit > MaxManagedAccountLimit ||
		q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) || !ValidLoginUUID(q.BeforeID))) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateManagedDeletedAccount(item ManagedDeletedAccount) error {
	if !ValidLoginUUID(item.ID) || !validManagedUsername(item.Username) || !validManagedRole(item.Role) ||
		item.AuthVersion < 2 || item.AuthVersion > 9007199254740991 ||
		!validFindingTime(item.CreatedAt) || !validFindingTime(item.DeletedAt) || item.DeletedAt.Before(item.CreatedAt) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateManagedDeletedAccounts(items []ManagedDeletedAccount, limit int) error {
	limit = ClampManagedAccountLimit(limit)
	if len(items) > limit {
		return ErrInvalidManagedAccounts
	}
	seen := make(map[string]struct{}, len(items))
	cost := 0
	for i, item := range items {
		if ValidateManagedDeletedAccount(item) != nil {
			return ErrInvalidManagedAccounts
		}
		if _, exists := seen[item.ID]; exists {
			return ErrInvalidManagedAccounts
		}
		seen[item.ID] = struct{}{}
		cost += len(item.ID) + len(item.Username) + len(item.Role) + 48
		if cost > MaxManagedAccountPageCost {
			return ErrInvalidManagedAccounts
		}
		if i > 0 {
			previous := items[i-1]
			if item.DeletedAt.After(previous.DeletedAt) ||
				(item.DeletedAt.Equal(previous.DeletedAt) && item.ID >= previous.ID) {
				return ErrInvalidManagedAccounts
			}
		}
	}
	return nil
}

func ValidateDeleteManagedAccountInput(in DeleteManagedAccountInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ActorUserID == in.TargetUserID || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion > 9007199254740991 {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateDeletedManagedAccount(item DeletedManagedAccount) error {
	if !ValidLoginUUID(item.ID) || item.AuthVersion < 2 || item.AuthVersion > 9007199254740991 ||
		!validFindingTime(item.DeletedAt) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateResetManagedAccountPasswordInput(in ResetManagedAccountPasswordInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ActorUserID == in.TargetUserID || in.ExpectedAuthVersion < 1 ||
		in.ExpectedAuthVersion > 9007199254740991 || !auth.ValidPasswordHash(in.PasswordHash) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ClampManagedAccountLimit(limit int) int {
	switch {
	case limit <= 0:
		return DefaultManagedAccountLimit
	case limit > MaxManagedAccountLimit:
		return MaxManagedAccountLimit
	default:
		return limit
	}
}

func ValidateManagedAccountQuery(q ManagedAccountQuery) error {
	if !ValidLoginUUID(q.OrgID) || !ValidLoginUUID(q.ActorUserID) || q.Limit < 0 || q.Limit > MaxManagedAccountLimit ||
		q.Before.IsZero() != (q.BeforeID == "") ||
		(!q.Before.IsZero() && (!validFindingTime(q.Before) || !ValidLoginUUID(q.BeforeID))) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateCreateManagedAccountInput(in CreateManagedAccountInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) ||
		!validManagedUsername(in.Username) || !validManagedRole(in.Role) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateUpdateManagedAccountInput(in UpdateManagedAccountInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.ActorUserID) || !ValidLoginUUID(in.TargetUserID) ||
		in.ExpectedAuthVersion < 1 || in.ExpectedAuthVersion > 9007199254740991 ||
		(!in.ChangeRole && !in.ChangeActive) || (in.ChangeRole && !validManagedRole(in.Role)) {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateManagedAccount(item ManagedAccount) error {
	if !ValidLoginUUID(item.ID) || !validManagedUsername(item.Username) || !validManagedRole(item.Role) ||
		!validFindingTime(item.CreatedAt) || item.AuthVersion < 1 || item.AuthVersion > 9007199254740991 {
		return ErrInvalidManagedAccounts
	}
	return nil
}

func ValidateManagedAccounts(items []ManagedAccount, limit int) error {
	limit = ClampManagedAccountLimit(limit)
	if len(items) > limit {
		return ErrInvalidManagedAccounts
	}
	seen := make(map[string]struct{}, len(items))
	cost := 0
	for i, item := range items {
		if ValidateManagedAccount(item) != nil {
			return ErrInvalidManagedAccounts
		}
		if _, exists := seen[item.ID]; exists {
			return ErrInvalidManagedAccounts
		}
		seen[item.ID] = struct{}{}
		cost += len(item.ID) + len(item.Username) + len(item.Role) + 32
		if cost > MaxManagedAccountPageCost {
			return ErrInvalidManagedAccounts
		}
		if i > 0 {
			previous := items[i-1]
			if item.CreatedAt.After(previous.CreatedAt) ||
				(item.CreatedAt.Equal(previous.CreatedAt) && item.ID >= previous.ID) {
				return ErrInvalidManagedAccounts
			}
		}
	}
	return nil
}

func validManagedUsername(value string) bool {
	if !ValidLoginUsername(value) || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validManagedRole(role string) bool {
	switch role {
	case "owner", "admin", "analyst", "viewer":
		return true
	default:
		return false
	}
}
