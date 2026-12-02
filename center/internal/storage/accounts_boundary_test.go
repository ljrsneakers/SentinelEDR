package storage

import (
	"errors"
	"strings"
	"testing"
)

const (
	testLoginUserID = "abcdefab-cdef-4abc-8def-abcdefabcdef"
	testLoginOrgID  = "22222222-2222-4222-8222-222222222222"
)

func TestValidateLoginAccount(t *testing.T) {
	valid := UserRow{
		ID: testLoginUserID, OrgID: testLoginOrgID, Username: "管理员", Role: "viewer", IsActive: true, AuthVersion: 1,
	}
	if err := ValidateLoginAccount(valid, testLoginOrgID); err != nil {
		t.Fatalf("ValidateLoginAccount: %v", err)
	}
	exact := valid
	exact.Username = strings.Repeat("u", MaxLoginUsernameBytes)
	if err := ValidateLoginAccount(exact, testLoginOrgID); err != nil {
		t.Fatalf("max username rejected: %v", err)
	}
	enabled := valid
	enabled.MFAEnabled = true
	enabled.MFASecretCiphertext = make([]byte, 36)
	enabled.MFASecretNonce = make([]byte, 12)
	enabled.MFASecretKeyIdentity = make([]byte, 32)
	for _, count := range []int{0, 8} {
		enabled.MFARecoveryCodesRemaining = count
		if count == 0 {
			enabled.MFARecoveryKeyIdentity = nil
		} else {
			enabled.MFARecoveryKeyIdentity = make([]byte, 32)
		}
		if err := ValidateLoginAccount(enabled, testLoginOrgID); err != nil {
			t.Fatalf("enabled recovery count %d rejected: %v", count, err)
		}
	}

	tests := []struct {
		name string
		edit func(*UserRow)
		org  string
	}{
		{name: "bad id", edit: func(v *UserRow) { v.ID = "user-1" }, org: testLoginOrgID},
		{name: "uppercase id", edit: func(v *UserRow) { v.ID = strings.ToUpper(testLoginUserID) }, org: testLoginOrgID},
		{name: "bad org", edit: func(v *UserRow) { v.OrgID = "org-1" }, org: testLoginOrgID},
		{name: "cross org", edit: func(*UserRow) {}, org: "33333333-3333-4333-8333-333333333333"},
		{name: "empty username", edit: func(v *UserRow) { v.Username = "" }, org: testLoginOrgID},
		{name: "oversized username", edit: func(v *UserRow) { v.Username = strings.Repeat("a", MaxLoginUsernameBytes+1) }, org: testLoginOrgID},
		{name: "invalid utf8 username", edit: func(v *UserRow) { v.Username = string([]byte{0xff}) }, org: testLoginOrgID},
		{name: "unknown role", edit: func(v *UserRow) { v.Role = "root" }, org: testLoginOrgID},
		{name: "zero auth version", edit: func(v *UserRow) { v.AuthVersion = 0 }, org: testLoginOrgID},
		{name: "negative recovery count", edit: func(v *UserRow) { v.MFARecoveryCodesRemaining = -1 }, org: testLoginOrgID},
		{name: "too many recovery codes", edit: func(v *UserRow) { v.MFARecoveryCodesRemaining = 9 }, org: testLoginOrgID},
		{name: "disabled with recovery codes", edit: func(v *UserRow) { v.MFARecoveryCodesRemaining = 1 }, org: testLoginOrgID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := valid
			tt.edit(&got)
			if err := ValidateLoginAccount(got, tt.org); !errors.Is(err, ErrInvalidLoginAccount) {
				t.Fatalf("error=%v, want ErrInvalidLoginAccount", err)
			}
		})
	}
}

func TestNormalizeLoginOrgID(t *testing.T) {
	upper := strings.ToUpper(testLoginOrgID)
	if got, ok := NormalizeLoginOrgID("  " + upper + "  "); !ok || got != testLoginOrgID {
		t.Fatalf("NormalizeLoginOrgID=%q,%v", got, ok)
	}
	for _, bad := range []string{"", "{" + testLoginOrgID + "}", strings.ReplaceAll(testLoginOrgID, "-", ""), "org-1"} {
		if _, ok := NormalizeLoginOrgID(bad); ok {
			t.Fatalf("accepted non-canonical org carrier %q", bad)
		}
	}
}
