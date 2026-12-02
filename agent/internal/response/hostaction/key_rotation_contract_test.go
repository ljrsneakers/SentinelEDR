package hostaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestNewQuarantineKeySetAndIdentity(t *testing.T) {
	active := bytes.Repeat([]byte{0x31}, QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0x72}, QuarantineMasterKeyBytes)
	activeBefore := append([]byte(nil), active...)
	previousBefore := append([]byte(nil), previous...)

	set, err := NewQuarantineKeySet(active, previous)
	if err != nil {
		t.Fatalf("NewQuarantineKeySet() error = %v", err)
	}
	identity, ok := set.ActiveIdentity()
	if !ok || !validQuarantineKeyIdentity(identity) || !set.HasPrevious() {
		t.Fatalf("key set = (%q, %v, %v)", identity, ok, set.HasPrevious())
	}
	if identity != DeriveQuarantineKeyIdentity(active) || identity == DeriveQuarantineKeyIdentity(previous) {
		t.Fatal("identity derivation or key separation failed")
	}
	rawHash := sha256.Sum256(active)
	if identity == hex.EncodeToString(rawHash[:]) {
		t.Fatal("identity must be domain separated from a raw key hash")
	}
	if !bytes.Equal(active, activeBefore) || !bytes.Equal(previous, previousBefore) {
		t.Fatal("constructor mutated caller key material")
	}
	if strings.Contains(identity, string(active)) || strings.Contains(identity, string(previous)) {
		t.Fatal("identity exposed raw key material")
	}
}

func TestNewQuarantineKeySetRejectsInvalidOrDuplicateKeys(t *testing.T) {
	valid := bytes.Repeat([]byte{0x41}, QuarantineMasterKeyBytes)
	tests := []struct {
		name     string
		active   []byte
		previous []byte
	}{
		{name: "missing active"},
		{name: "short active", active: valid[:31]},
		{name: "short previous", active: valid, previous: valid[:31]},
		{name: "long previous", active: valid, previous: append(append([]byte(nil), valid...), 0)},
		{name: "duplicate", active: valid, previous: append([]byte(nil), valid...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, err := NewQuarantineKeySet(tt.active, tt.previous)
			if !errors.Is(err, ErrInvalidQuarantineKeySet) || set != (QuarantineKeySet{}) {
				t.Fatalf("NewQuarantineKeySet() = (%+v, %v)", set, err)
			}
		})
	}
	if got := DeriveQuarantineKeyIdentity(valid[:31]); got != "" {
		t.Fatalf("short key identity = %q", got)
	}
}

func TestSelectQuarantineReadKeyLegacyRequiresSingleKey(t *testing.T) {
	active := bytes.Repeat([]byte{0x18}, QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0x29}, QuarantineMasterKeyBytes)
	single, err := NewQuarantineKeySet(active, nil)
	if err != nil {
		t.Fatal(err)
	}
	dual, err := NewQuarantineKeySet(active, previous)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2} {
		if got := SelectQuarantineReadKey(version, "", single); got != (QuarantineKeyDecision{
			Slot: QuarantineKeySlotActive, Reason: QuarantineKeyReasonLegacySingle,
		}) {
			t.Fatalf("single legacy v%d = %+v", version, got)
		}
		if got := SelectQuarantineReadKey(version, "", dual); got != (QuarantineKeyDecision{
			Slot: QuarantineKeySlotNone, Reason: QuarantineKeyReasonLegacyAmbiguous,
		}) {
			t.Fatalf("dual legacy v%d = %+v", version, got)
		}
	}
	if got := SelectQuarantineReadKey(2, single.activeIdentity, single); got.Reason != QuarantineKeyReasonIdentityUnexpected || got.Slot != QuarantineKeySlotNone {
		t.Fatalf("legacy identity-bearing record = %+v", got)
	}
}

func TestSelectQuarantineReadKeyIdentityBearingUsesExactSlot(t *testing.T) {
	active := bytes.Repeat([]byte{0x51}, QuarantineMasterKeyBytes)
	previous := bytes.Repeat([]byte{0xa7}, QuarantineMasterKeyBytes)
	set, err := NewQuarantineKeySet(active, previous)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		version  int
		identity string
		want     QuarantineKeyDecision
	}{
		{name: "active", version: 3, identity: set.activeIdentity, want: QuarantineKeyDecision{Slot: QuarantineKeySlotActive, Reason: QuarantineKeyReasonActive}},
		{name: "previous", version: 3, identity: set.previousIdentity, want: QuarantineKeyDecision{Slot: QuarantineKeySlotPrevious, Reason: QuarantineKeyReasonPrevious}},
		{name: "missing", version: 3, want: QuarantineKeyDecision{Reason: QuarantineKeyReasonIdentityRequired}},
		{name: "uppercase", version: 3, identity: strings.ToUpper(set.activeIdentity), want: QuarantineKeyDecision{Reason: QuarantineKeyReasonIdentityInvalid}},
		{name: "malformed", version: 3, identity: strings.Repeat("g", 64), want: QuarantineKeyDecision{Reason: QuarantineKeyReasonIdentityInvalid}},
		{name: "unknown", version: 3, identity: strings.Repeat("0", 64), want: QuarantineKeyDecision{Reason: QuarantineKeyReasonIdentityUnknown}},
		{name: "future", version: 4, identity: set.activeIdentity, want: QuarantineKeyDecision{Reason: QuarantineKeyReasonUnsupportedVersion}},
		{name: "zero", identity: set.activeIdentity, want: QuarantineKeyDecision{Reason: QuarantineKeyReasonUnsupportedVersion}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SelectQuarantineReadKey(tt.version, tt.identity, set); got != tt.want {
				t.Fatalf("SelectQuarantineReadKey() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestQuarantineKeySetFailClosedWhenFabricated(t *testing.T) {
	invalidSets := []QuarantineKeySet{
		{},
		{activeIdentity: strings.Repeat("0", 63)},
		{activeIdentity: strings.Repeat("0", 64), previousIdentity: strings.Repeat("0", 64)},
		{activeIdentity: strings.Repeat("0", 64), previousIdentity: strings.Repeat("G", 64)},
	}
	for i, set := range invalidSets {
		if identity, ok := set.ActiveIdentity(); ok || identity != "" || set.HasPrevious() {
			t.Fatalf("invalid set %d exposed identity", i)
		}
		if got := SelectQuarantineReadKey(3, strings.Repeat("0", 64), set); got != (QuarantineKeyDecision{
			Slot: QuarantineKeySlotNone, Reason: QuarantineKeyReasonInvalidSet,
		}) {
			t.Fatalf("invalid set %d decision = %+v", i, got)
		}
	}
}
