package hostaction

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const (
	QuarantineMasterKeyBytes           = 32
	QuarantineKeyIdentityRecordVersion = 3
	quarantineKeyIdentityDomain        = "sentineledr-quarantine-master-key-identity-v1"
)

var ErrInvalidQuarantineKeySet = errors.New("invalid quarantine key set")

// QuarantineKeySlot identifies a locally loaded key without carrying key
// bytes. A persisted object identity may select a slot, but callers must never
// probe multiple keys until one decrypts successfully.
type QuarantineKeySlot string

const (
	QuarantineKeySlotNone     QuarantineKeySlot = ""
	QuarantineKeySlotActive   QuarantineKeySlot = "active"
	QuarantineKeySlotPrevious QuarantineKeySlot = "previous"
)

const (
	QuarantineKeyReasonActive             = "active_identity"
	QuarantineKeyReasonPrevious           = "previous_identity"
	QuarantineKeyReasonLegacySingle       = "legacy_single_key"
	QuarantineKeyReasonInvalidSet         = "invalid_key_set"
	QuarantineKeyReasonUnsupportedVersion = "unsupported_record_version"
	QuarantineKeyReasonIdentityRequired   = "key_identity_required"
	QuarantineKeyReasonIdentityUnexpected = "key_identity_unexpected"
	QuarantineKeyReasonIdentityInvalid    = "key_identity_invalid"
	QuarantineKeyReasonIdentityUnknown    = "key_identity_unknown"
	QuarantineKeyReasonLegacyAmbiguous    = "legacy_rotation_ambiguous"
)

// QuarantineKeySet is the non-secret identity projection of a local active
// key and, during a bounded rotation window, one previous key. The raw key
// material is intentionally not retained by this pure contract.
type QuarantineKeySet struct {
	activeIdentity   string
	previousIdentity string
}

// QuarantineKeyDecision is a closed selection result. Reason is always one of
// the fixed categories above and never contains key material or persisted
// input.
type QuarantineKeyDecision struct {
	Slot   QuarantineKeySlot
	Reason string
}

// NewQuarantineKeySet derives stable, domain-separated identities from exact
// 32-byte keys. An empty previous key means single-key mode. Equal keys are
// rejected rather than creating two names for the same authority.
func NewQuarantineKeySet(active, previous []byte) (QuarantineKeySet, error) {
	if len(active) != QuarantineMasterKeyBytes ||
		(len(previous) != 0 && len(previous) != QuarantineMasterKeyBytes) {
		return QuarantineKeySet{}, ErrInvalidQuarantineKeySet
	}
	activeIdentity := DeriveQuarantineKeyIdentity(active)
	if !validQuarantineKeyIdentity(activeIdentity) {
		return QuarantineKeySet{}, ErrInvalidQuarantineKeySet
	}
	set := QuarantineKeySet{activeIdentity: activeIdentity}
	if len(previous) == 0 {
		return set, nil
	}
	previousIdentity := DeriveQuarantineKeyIdentity(previous)
	if !validQuarantineKeyIdentity(previousIdentity) || hmac.Equal(active, previous) ||
		hmac.Equal([]byte(activeIdentity), []byte(previousIdentity)) {
		return QuarantineKeySet{}, ErrInvalidQuarantineKeySet
	}
	set.previousIdentity = previousIdentity
	return set, nil
}

// DeriveQuarantineKeyIdentity returns an opaque lowercase identity. Invalid
// key lengths return an empty string. The result is not a decryption key and
// must not be treated as proof that an object is authentic.
func DeriveQuarantineKeyIdentity(key []byte) string {
	if len(key) != QuarantineMasterKeyBytes {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(quarantineKeyIdentityDomain))
	return hex.EncodeToString(mac.Sum(nil))
}

// ActiveIdentity is the only identity permitted for a new identity-bearing
// object. Previous is read-only during a future bounded rotation window.
func (s QuarantineKeySet) ActiveIdentity() (string, bool) {
	if !s.valid() {
		return "", false
	}
	return s.activeIdentity, true
}

func (s QuarantineKeySet) HasPrevious() bool {
	return s.valid() && s.previousIdentity != ""
}

// PreviousIdentity returns the read-only slot identity only when the complete
// two-key set is valid.
func (s QuarantineKeySet) PreviousIdentity() (string, bool) {
	if !s.valid() || s.previousIdentity == "" {
		return "", false
	}
	return s.previousIdentity, true
}

// SelectQuarantineReadKey selects exactly one key slot from persisted routing
// facts. The selected key must still authenticate the object; identity alone
// is never authenticity proof. Versions 1 and 2 predate key identity and are
// readable only in single-key mode. A dual-key process must hold them for an
// explicit migration; it must not try keys until one decrypts successfully.
func SelectQuarantineReadKey(recordVersion int, persistedIdentity string, set QuarantineKeySet) QuarantineKeyDecision {
	if !set.valid() {
		return rejectQuarantineKey(QuarantineKeyReasonInvalidSet)
	}
	if recordVersion == 1 || recordVersion == 2 {
		if persistedIdentity != "" {
			return rejectQuarantineKey(QuarantineKeyReasonIdentityUnexpected)
		}
		if set.previousIdentity != "" {
			return rejectQuarantineKey(QuarantineKeyReasonLegacyAmbiguous)
		}
		return QuarantineKeyDecision{Slot: QuarantineKeySlotActive, Reason: QuarantineKeyReasonLegacySingle}
	}
	if recordVersion != QuarantineKeyIdentityRecordVersion {
		return rejectQuarantineKey(QuarantineKeyReasonUnsupportedVersion)
	}
	if persistedIdentity == "" {
		return rejectQuarantineKey(QuarantineKeyReasonIdentityRequired)
	}
	if !validQuarantineKeyIdentity(persistedIdentity) {
		return rejectQuarantineKey(QuarantineKeyReasonIdentityInvalid)
	}
	if hmac.Equal([]byte(persistedIdentity), []byte(set.activeIdentity)) {
		return QuarantineKeyDecision{Slot: QuarantineKeySlotActive, Reason: QuarantineKeyReasonActive}
	}
	if set.previousIdentity != "" && hmac.Equal([]byte(persistedIdentity), []byte(set.previousIdentity)) {
		return QuarantineKeyDecision{Slot: QuarantineKeySlotPrevious, Reason: QuarantineKeyReasonPrevious}
	}
	return rejectQuarantineKey(QuarantineKeyReasonIdentityUnknown)
}

func (s QuarantineKeySet) valid() bool {
	return validQuarantineKeyIdentity(s.activeIdentity) &&
		(s.previousIdentity == "" || validQuarantineKeyIdentity(s.previousIdentity) &&
			s.previousIdentity != s.activeIdentity)
}

func validQuarantineKeyIdentity(value string) bool {
	return validSHA256(value)
}

func rejectQuarantineKey(reason string) QuarantineKeyDecision {
	return QuarantineKeyDecision{Slot: QuarantineKeySlotNone, Reason: reason}
}
