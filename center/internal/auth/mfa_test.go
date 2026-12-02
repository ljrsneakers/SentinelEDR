package auth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func testMFAService(t *testing.T) *MFAService {
	t.Helper()
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	service, err := NewMFAService(key)
	if err != nil {
		t.Fatal(err)
	}
	random := make([]byte, 512)
	for i := range random {
		random[i] = byte(i)
	}
	service.random = bytes.NewReader(random)
	return service
}

func TestMFAEnrollmentEncryptionAndIdentityBinding(t *testing.T) {
	service := testMFAService(t)
	enrollment, err := service.GenerateEnrollment("org-1", "user-1", "管理员")
	if err != nil {
		t.Fatal(err)
	}
	if enrollment.Secret == "" || !strings.HasPrefix(enrollment.URI, "otpauth://totp/") ||
		bytes.Contains(enrollment.Ciphertext, []byte(enrollment.Secret)) {
		t.Fatalf("invalid enrollment: %#v", enrollment)
	}
	plain, err := service.OpenSecret("org-1", "user-1", enrollment.Ciphertext, enrollment.Nonce)
	if err != nil || len(plain) != mfaSecretBytes {
		t.Fatalf("open secret len=%d err=%v", len(plain), err)
	}
	if _, err := service.OpenSecret("org-1", "user-2", enrollment.Ciphertext, enrollment.Nonce); err == nil {
		t.Fatal("ciphertext opened for a different identity")
	}
}

func TestMFATOTPWindowAndShape(t *testing.T) {
	service := testMFAService(t)
	secret := bytes.Repeat([]byte{0x31}, mfaSecretBytes)
	now := time.Unix(1_700_000_000, 0)
	counter := now.Unix() / 30
	code := totpCode(secret, uint64(counter))
	if got, ok := service.VerifyTOTP(secret, code, now); !ok || got != counter {
		t.Fatalf("VerifyTOTP=(%d,%t), want (%d,true)", got, ok, counter)
	}
	previous := totpCode(secret, uint64(counter-1))
	if got, ok := service.VerifyTOTP(secret, previous, now); !ok || got != counter-1 {
		t.Fatalf("previous=(%d,%t)", got, ok)
	}
	for _, bad := range []string{"", "12345", "1234567", "１２３４５６", "12345x"} {
		if _, ok := service.VerifyTOTP(secret, bad, now); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestMFARecoveryCodesAreBoundedAndDomainHashed(t *testing.T) {
	service := testMFAService(t)
	codes, hashes, err := service.GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != MFARecoveryCodeCount || len(hashes) != MFARecoveryCodeCount {
		t.Fatalf("codes=%d hashes=%d", len(codes), len(hashes))
	}
	seen := make(map[string]struct{}, len(codes))
	for i, code := range codes {
		if len(code) != 19 || len(hashes[i]) != 32 {
			t.Fatalf("code[%d]=%q hash_len=%d", i, code, len(hashes[i]))
		}
		if _, exists := seen[code]; exists {
			t.Fatalf("duplicate code %q", code)
		}
		seen[code] = struct{}{}
		lowerHash, ok := service.HashRecoveryCode(strings.ToLower(code))
		if !ok || !bytes.Equal(lowerHash, hashes[i]) {
			t.Fatalf("case normalization failed for %q", code)
		}
	}
	for _, bad := range []string{"", "AAAA", "AAAA-BBBB-CCCC-DDD1", "AAAA_BBBB_CCCC_DDDD"} {
		if _, ok := service.HashRecoveryCode(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestMFAServiceRejectsBadMasterKeys(t *testing.T) {
	for _, value := range []string{"", "bad", base64.RawURLEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := NewMFAService(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestMFAKeyIdentityIsDeterministicDomainSeparatedAndCopied(t *testing.T) {
	service := testMFAService(t)
	first, err := service.KeyIdentity()
	if err != nil || len(first) != 32 {
		t.Fatalf("KeyIdentity len=%d err=%v", len(first), err)
	}
	second, err := service.KeyIdentity()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second KeyIdentity mismatch err=%v", err)
	}
	if bytes.Equal(first, service.keys[0].recoveryKey[:]) {
		t.Fatal("key identity reused the recovery-code derivation")
	}
	first[0] ^= 0xff
	third, err := service.KeyIdentity()
	if err != nil || !bytes.Equal(second, third) {
		t.Fatal("caller mutation changed frozen key identity")
	}

	otherKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x43}, 32))
	other, err := NewMFAService(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := other.KeyIdentity()
	if err != nil || bytes.Equal(second, otherIdentity) {
		t.Fatal("different master keys produced the same identity")
	}
	var nilService *MFAService
	if _, err := nilService.KeyIdentity(); !errors.Is(err, ErrMFAConfiguration) {
		t.Fatalf("nil KeyIdentity error=%v", err)
	}
}

func TestMFAServiceSelectsStableIdentityAcrossRotation(t *testing.T) {
	oldEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x61}, 32))
	newEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x62}, 32))
	oldService, err := NewMFAService(oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := oldService.GenerateEnrollment("org-1", "user-1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewMFAService(newEncoded, oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := rotated.OpenSecretForIdentity("org-1", "user-1", enrollment.Ciphertext,
		enrollment.Nonce, enrollment.KeyIdentity)
	if err != nil || len(plain) != mfaSecretBytes {
		t.Fatalf("OpenSecretForIdentity len=%d err=%v", len(plain), err)
	}
	previous, err := rotated.PreviousKeyIdentity()
	if err != nil || !bytes.Equal(previous, enrollment.KeyIdentity) {
		t.Fatalf("PreviousKeyIdentity mismatch err=%v", err)
	}
	previous[0] ^= 0xff
	again, err := rotated.PreviousKeyIdentity()
	if err != nil || !bytes.Equal(again, enrollment.KeyIdentity) {
		t.Fatal("caller mutation changed frozen previous identity")
	}
	if _, err := rotated.OpenSecretForIdentity("org-1", "user-1", enrollment.Ciphertext,
		enrollment.Nonce, bytes.Repeat([]byte{0x7f}, 32)); !errors.Is(err, ErrMFAConfiguration) {
		t.Fatalf("unknown identity error=%v", err)
	}
	if _, ok := rotated.HashRecoveryCodeForIdentity("AAAA-BBBB-CCCC-DDDD", enrollment.KeyIdentity); !ok {
		t.Fatal("previous recovery key was not selected by stable identity")
	}
}

func TestMFAServiceRejectsAmbiguousRotationConfiguration(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x71}, 32))
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x72}, 32))
	padded := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x73}, 32))
	for _, previous := range [][]string{{key}, {padded}, {other, key}} {
		if _, err := NewMFAService(key, previous...); !errors.Is(err, ErrMFAConfiguration) {
			t.Fatalf("previous=%q error=%v", previous, err)
		}
	}
}

func TestMFAServiceRewrapsPreviousSecretWithFreshNonceAndSameAAD(t *testing.T) {
	oldEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, 32))
	newEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x32}, 32))
	oldService, err := NewMFAService(oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	oldService.random = bytes.NewReader(bytes.Repeat([]byte{0x41}, 64))
	enrollment, err := oldService.GenerateEnrollment("org-1", "user-1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewMFAService(newEncoded, oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	rotated.random = bytes.NewReader(bytes.Repeat([]byte{0x52}, 64))
	result, err := rotated.RewrapSecretToActive("org-1", "user-1", enrollment.Ciphertext,
		enrollment.Nonce, enrollment.KeyIdentity)
	if err != nil || len(result.Ciphertext) != 36 || len(result.Nonce) != 12 ||
		bytes.Equal(result.Nonce, enrollment.Nonce) {
		t.Fatalf("rewrap=%#v err=%v", result, err)
	}
	activeIdentity, err := rotated.KeyIdentity()
	if err != nil || !bytes.Equal(result.KeyIdentity, activeIdentity) {
		t.Fatalf("active identity mismatch err=%v", err)
	}
	plain, err := rotated.OpenSecretForIdentity("org-1", "user-1", result.Ciphertext,
		result.Nonce, result.KeyIdentity)
	if err != nil || len(plain) != mfaSecretBytes {
		t.Fatalf("open rewrapped len=%d err=%v", len(plain), err)
	}
	if _, err := rotated.OpenSecretForIdentity("org-2", "user-1", result.Ciphertext,
		result.Nonce, result.KeyIdentity); err == nil {
		t.Fatal("rewrapped secret escaped original AAD")
	}
}

func TestMFAServiceRewrapRejectsNonPreviousSource(t *testing.T) {
	activeEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, 32))
	previousEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x32}, 32))
	service, err := NewMFAService(activeEncoded, previousEncoded)
	if err != nil {
		t.Fatal(err)
	}
	activeIdentity, _ := service.KeyIdentity()
	if _, err := service.RewrapSecretToActive("org-1", "user-1", make([]byte, 36),
		make([]byte, 12), activeIdentity); !errors.Is(err, ErrMFAConfiguration) {
		t.Fatalf("active source error=%v", err)
	}
}
