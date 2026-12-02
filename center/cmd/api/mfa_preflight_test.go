package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeMFAKeyStore struct {
	statuses []storage.MFAKeyIdentityStatus
	proof    storage.MFAKeyProof
	err      error
	checks   int
	loads    int
	active   []byte
	other    []byte
}

func (s *fakeMFAKeyStore) LoadMFAKeyProof(context.Context) (storage.MFAKeyProof, error) {
	s.loads++
	return s.proof, s.err
}

func (s *fakeMFAKeyStore) CheckMFAKeyring(
	_ context.Context, active, other []byte, proof *storage.MFAKeyProof,
) (storage.MFAKeyIdentityStatus, error) {
	s.checks++
	s.active = append([]byte(nil), active...)
	s.other = append([]byte(nil), other...)
	if s.err != nil {
		return storage.MFAKeyIdentityMismatch, s.err
	}
	if len(s.statuses) == 0 {
		return storage.MFAKeyIdentityMismatch, errors.New("unexpected check")
	}
	status := s.statuses[0]
	s.statuses = s.statuses[1:]
	if s.checks == 2 && proof == nil {
		return storage.MFAKeyIdentityMismatch, errors.New("missing proof")
	}
	return status, nil
}

type fakeMFAKeyService struct {
	identity    []byte
	previous    []byte
	plain       []byte
	identityErr error
	previousErr error
	openErr     error
	opens       int
}

func (s *fakeMFAKeyService) PreviousKeyIdentity() ([]byte, error) {
	if s.previousErr != nil {
		return nil, s.previousErr
	}
	return append([]byte(nil), s.previous...), nil
}

func (s *fakeMFAKeyService) KeyIdentity() ([]byte, error) {
	if s.identityErr != nil {
		return nil, s.identityErr
	}
	return append([]byte(nil), s.identity...), nil
}

func TestPreflightMFAKeyIdentityForwardsPreviousIdentity(t *testing.T) {
	active := bytes.Repeat([]byte{1}, 32)
	previous := bytes.Repeat([]byte{2}, 32)
	store := &fakeMFAKeyStore{statuses: []storage.MFAKeyIdentityStatus{storage.MFAKeyIdentityVerified}}
	service := &fakeMFAKeyService{identity: active, previous: previous}
	if err := preflightMFAKeyIdentity(context.Background(), store, service); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(store.active, active) || !bytes.Equal(store.other, previous) {
		t.Fatalf("active/other not forwarded: %x %x", store.active, store.other)
	}
}

func (s *fakeMFAKeyService) OpenSecret(string, string, []byte, []byte) ([]byte, error) {
	s.opens++
	if s.openErr != nil {
		return nil, s.openErr
	}
	return s.plain, nil
}

func TestPreflightMFAKeyIdentityAlreadyVerified(t *testing.T) {
	store := &fakeMFAKeyStore{statuses: []storage.MFAKeyIdentityStatus{storage.MFAKeyIdentityVerified}}
	service := &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32)}
	if err := preflightMFAKeyIdentity(context.Background(), store, service); err != nil {
		t.Fatal(err)
	}
	if store.checks != 1 || store.loads != 0 || service.opens != 0 {
		t.Fatalf("checks/loads/opens=%d/%d/%d", store.checks, store.loads, service.opens)
	}
}

func TestPreflightMFAKeyIdentityAuthenticatesLegacyProof(t *testing.T) {
	proof := storage.MFAKeyProof{
		OrgID:      "f2850000-0000-4000-8000-000000000001",
		UserID:     "f2850000-0000-4000-8000-000000000002",
		Ciphertext: bytes.Repeat([]byte{0x31}, 36), Nonce: bytes.Repeat([]byte{0x41}, 12),
	}
	plain := bytes.Repeat([]byte{0x51}, 20)
	store := &fakeMFAKeyStore{
		statuses: []storage.MFAKeyIdentityStatus{
			storage.MFAKeyIdentityProofRequired, storage.MFAKeyIdentityVerified,
		},
		proof: proof,
	}
	service := &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32), plain: plain}
	if err := preflightMFAKeyIdentity(context.Background(), store, service); err != nil {
		t.Fatal(err)
	}
	if store.checks != 2 || store.loads != 1 || service.opens != 1 {
		t.Fatalf("checks/loads/opens=%d/%d/%d", store.checks, store.loads, service.opens)
	}
	if !allZero(plain) || !allZero(store.proof.Ciphertext) || !allZero(store.proof.Nonce) {
		t.Fatal("temporary MFA proof material was not cleared")
	}
}

func TestPreflightMFAKeyIdentityWithRealAEADProof(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x72}, 32))
	service, err := auth.NewMFAService(key)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := service.GenerateEnrollment(
		"f2850000-0000-4000-8000-000000000001",
		"f2850000-0000-4000-8000-000000000002", "owner",
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeMFAKeyStore{
		statuses: []storage.MFAKeyIdentityStatus{
			storage.MFAKeyIdentityProofRequired, storage.MFAKeyIdentityVerified,
		},
		proof: storage.MFAKeyProof{
			OrgID: "f2850000-0000-4000-8000-000000000001", UserID: "f2850000-0000-4000-8000-000000000002",
			Ciphertext: enrollment.Ciphertext, Nonce: enrollment.Nonce,
		},
	}
	if err := preflightMFAKeyIdentity(context.Background(), store, service); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightMFAKeyIdentityFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		store   *fakeMFAKeyStore
		service *fakeMFAKeyService
	}{
		{name: "mismatch", store: &fakeMFAKeyStore{statuses: []storage.MFAKeyIdentityStatus{storage.MFAKeyIdentityMismatch}}, service: &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32)}},
		{name: "store error", store: &fakeMFAKeyStore{err: errors.New("database sentinel")}, service: &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32)}},
		{name: "bad service", store: &fakeMFAKeyStore{}, service: &fakeMFAKeyService{identityErr: errors.New("key sentinel")}},
		{name: "proof open fails", store: &fakeMFAKeyStore{statuses: []storage.MFAKeyIdentityStatus{storage.MFAKeyIdentityProofRequired}}, service: &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32), openErr: errors.New("cipher sentinel")}},
		{name: "proof cas fails", store: &fakeMFAKeyStore{statuses: []storage.MFAKeyIdentityStatus{storage.MFAKeyIdentityProofRequired, storage.MFAKeyIdentityMismatch}, proof: storage.MFAKeyProof{}}, service: &fakeMFAKeyService{identity: bytes.Repeat([]byte{1}, 32), plain: bytes.Repeat([]byte{1}, 20)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := preflightMFAKeyIdentity(context.Background(), tc.store, tc.service)
			if !errors.Is(err, errMFAKeyIdentityPreflight) || err.Error() != errMFAKeyIdentityPreflight.Error() {
				t.Fatalf("error=%v, want fixed preflight failure", err)
			}
		})
	}
	if err := preflightMFAKeyIdentity(context.Background(), nil, nil); !errors.Is(err, errMFAKeyIdentityPreflight) {
		t.Fatalf("nil dependencies error=%v", err)
	}
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}
