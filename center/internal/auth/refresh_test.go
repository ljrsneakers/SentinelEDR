package auth

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const refreshTestSessionID = "00000000-0000-4000-8000-00000000abcd"

func refreshTestKey(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func newRefreshTestService(t *testing.T) *RefreshService {
	t.Helper()
	service, err := NewRefreshService(refreshTestKey(0x71))
	if err != nil {
		t.Fatal(err)
	}
	service.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	return service
}

func TestRefreshFamilyAndDeterministicSuccessor(t *testing.T) {
	service := newRefreshTestService(t)
	initial, err := service.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Parsed.Generation != 1 || initial.Parsed.SessionID != refreshTestSessionID ||
		len(initial.Digest) != 32 || len(initial.CSRFDigest) != 32 || len(initial.KeyIdentity) != 32 {
		t.Fatalf("unexpected initial issue: %#v", initial)
	}
	first, err := service.Successor(initial.Parsed)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.Successor(initial.Parsed)
	if err != nil {
		t.Fatal(err)
	}
	if first.Token != second.Token || !bytes.Equal(first.Digest, second.Digest) ||
		!bytes.Equal(first.KeyIdentity, initial.KeyIdentity) || first.Parsed.Generation != 2 {
		t.Fatal("same predecessor did not produce the same successor")
	}
	if first.Token == initial.Token {
		t.Fatal("successor reused predecessor token")
	}
}

func TestRefreshParseRejectsAliasesAndTampering(t *testing.T) {
	service := newRefreshTestService(t)
	issue, err := service.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(issue.Token, ".")
	tests := []string{
		"", strings.Repeat("x", MaxRefreshTokenBytes+1),
		strings.Replace(issue.Token, ".1.", ".01.", 1),
		strings.Replace(issue.Token, refreshTestSessionID, strings.ToUpper(refreshTestSessionID), 1),
		strings.Join(append(parts[:4], strings.Repeat("A", len(parts[4]))), "."),
		issue.Token + ".extra",
	}
	for _, value := range tests {
		if _, ok := service.Parse(value); ok {
			t.Fatalf("accepted invalid refresh token of length %d", len(value))
		}
	}
}

func TestRefreshCSRFIsCanonicalAndDomainSeparated(t *testing.T) {
	service := newRefreshTestService(t)
	issue, err := service.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if got := service.HashCSRF(issue.CSRFToken); !bytes.Equal(got, issue.CSRFDigest) {
		t.Fatal("csrf digest mismatch")
	}
	if service.HashCSRF(issue.CSRFToken+"=") != nil || service.HashCSRF("short") != nil {
		t.Fatal("accepted non-canonical csrf token")
	}
	if bytes.Equal(issue.CSRFDigest, issue.Digest) {
		t.Fatal("csrf and refresh digest domains collided")
	}
}

func TestRefreshMasterKeyMustBeCanonical32Bytes(t *testing.T) {
	for _, value := range []string{"", "bad", base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		base64.RawURLEncoding.EncodeToString(make([]byte, 33)), " " + refreshTestKey(0x71)} {
		if _, err := NewRefreshService(value); err == nil {
			t.Fatalf("accepted invalid key length %d", len(value))
		}
	}
	if _, err := NewRefreshService(refreshTestKey(0x71), refreshTestKey(0x71)); err == nil {
		t.Fatal("accepted identical active and previous keys")
	}
	if _, err := NewRefreshService(refreshTestKey(0x71), "bad"); err == nil {
		t.Fatal("accepted invalid previous key")
	}
	if _, err := NewRefreshService(refreshTestKey(0x71), refreshTestKey(0x72), refreshTestKey(0x73)); err == nil {
		t.Fatal("accepted more than one previous key")
	}
}

func TestRefreshKeyRotationPreservesOldFamilyDomains(t *testing.T) {
	oldOnly, err := NewRefreshService(refreshTestKey(0x71))
	if err != nil {
		t.Fatal(err)
	}
	oldOnly.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	oldIssue, err := oldOnly.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	oldSuccessor, err := oldOnly.Successor(oldIssue.Parsed)
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := NewRefreshService(refreshTestKey(0x72), refreshTestKey(0x71))
	if err != nil {
		t.Fatal(err)
	}
	parsedOld, ok := rotated.Parse(oldIssue.Token)
	if !ok {
		t.Fatal("rotated service rejected previous-key family")
	}
	rotatedSuccessor, err := rotated.Successor(parsedOld)
	if err != nil {
		t.Fatal(err)
	}
	if rotatedSuccessor.Token != oldSuccessor.Token ||
		!bytes.Equal(rotatedSuccessor.Digest, oldSuccessor.Digest) ||
		!bytes.Equal(rotated.Digest(oldIssue.Token), oldIssue.Digest) ||
		!bytes.Equal(rotatedSuccessor.KeyIdentity, oldIssue.KeyIdentity) {
		t.Fatal("previous-key family changed successor or storage digest after rotation")
	}
	if got := rotated.HashCSRFFor(parsedOld, oldIssue.CSRFToken); !bytes.Equal(got, oldIssue.CSRFDigest) {
		t.Fatal("previous-key family changed csrf digest after rotation")
	}
	if bytes.Equal(rotated.HashCSRF(oldIssue.CSRFToken), oldIssue.CSRFDigest) {
		t.Fatal("active-key csrf digest unexpectedly matched previous-key family")
	}

	rotated.random = bytes.NewReader(bytes.Repeat([]byte{0x43}, 64))
	newIssue, err := rotated.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	newOnly, err := NewRefreshService(refreshTestKey(0x72))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := newOnly.Parse(newIssue.Token); !ok {
		t.Fatal("new family was not signed by active key")
	}
	if _, ok := oldOnly.Parse(newIssue.Token); ok {
		t.Fatal("new family was signed by previous key")
	}
	prepared, err := NewRefreshService(refreshTestKey(0x71), refreshTestKey(0x72))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := prepared.Parse(oldIssue.Token); !ok {
		t.Fatal("prepare-stage service rejected active-key family")
	}
	if _, ok := prepared.Parse(newIssue.Token); !ok {
		t.Fatal("prepare-stage service rejected staged previous key")
	}
	if _, ok := newOnly.Parse(oldIssue.Token); ok {
		t.Fatal("retired previous key still accepted old family")
	}
}

func TestRefreshKeyIdentityIsStableDomainSeparatedAndDefensive(t *testing.T) {
	oldOnly, err := NewRefreshService(refreshTestKey(0x71))
	if err != nil {
		t.Fatal(err)
	}
	active, err := oldOnly.ActiveKeyIdentity()
	if err != nil || len(active) != 32 {
		t.Fatalf("active identity len=%d err=%v", len(active), err)
	}
	if previous, err := oldOnly.PreviousKeyIdentity(); err != nil || previous != nil {
		t.Fatalf("single-key previous=%x err=%v", previous, err)
	}
	if bytes.Equal(active, oldOnly.keys[0].tokenKey[:]) ||
		bytes.Equal(active, oldOnly.keys[0].digestKey[:]) ||
		bytes.Equal(active, oldOnly.keys[0].csrfKey[:]) {
		t.Fatal("public identity reused a credential derivation")
	}

	rotated, err := NewRefreshService(refreshTestKey(0x72), refreshTestKey(0x71))
	if err != nil {
		t.Fatal(err)
	}
	previous, err := rotated.PreviousKeyIdentity()
	if err != nil || !bytes.Equal(previous, active) {
		t.Fatalf("previous identity changed across slot swap: %v", err)
	}
	active[0] ^= 0xff
	again, _ := oldOnly.ActiveKeyIdentity()
	if bytes.Equal(active, again) {
		t.Fatal("caller mutated service identity storage")
	}

	oldOnly.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	issue, err := oldOnly.NewFamily(refreshTestSessionID)
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := rotated.KeyIdentity(mustParseRefresh(t, rotated, issue.Token))
	if !ok || !bytes.Equal(identity, issue.KeyIdentity) {
		t.Fatal("token did not select its stable previous identity")
	}
	identity[0] ^= 0xff
	againIdentity, ok := rotated.KeyIdentity(mustParseRefresh(t, rotated, issue.Token))
	if !ok || bytes.Equal(identity, againIdentity) {
		t.Fatal("token identity was not returned defensively")
	}
	forged := RefreshToken{SessionID: refreshTestSessionID, Generation: 1, Raw: issue.Token, keyIndex: 0}
	forged.SessionID = "11111111-1111-4111-8111-111111111111"
	if _, ok := rotated.KeyIdentity(forged); ok {
		t.Fatal("forged parsed token selected an identity")
	}

	var nilService *RefreshService
	if _, err := nilService.ActiveKeyIdentity(); err == nil {
		t.Fatal("nil service returned active identity")
	}
	if _, err := nilService.PreviousKeyIdentity(); err == nil {
		t.Fatal("nil service returned previous identity")
	}
}

func mustParseRefresh(t *testing.T, service *RefreshService, raw string) RefreshToken {
	t.Helper()
	parsed, ok := service.Parse(raw)
	if !ok {
		t.Fatal("refresh token parse failed")
	}
	return parsed
}
