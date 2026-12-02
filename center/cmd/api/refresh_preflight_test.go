package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

type fakeRefreshKeyStore struct {
	status storage.RefreshKeyIdentityStatus
	err    error
	panic  bool
	active []byte
	other  []byte
}

func (s *fakeRefreshKeyStore) CheckRefreshKeyring(
	_ context.Context, active, other []byte,
) (storage.RefreshKeyIdentityStatus, error) {
	if s.panic {
		panic("refresh store sentinel")
	}
	s.active = append([]byte(nil), active...)
	s.other = append([]byte(nil), other...)
	return s.status, s.err
}

type fakeRefreshKeyService struct {
	active      []byte
	previous    []byte
	activeErr   error
	previousErr error
	panicActive bool
}

func (s *fakeRefreshKeyService) ActiveKeyIdentity() ([]byte, error) {
	if s.panicActive {
		panic("refresh service sentinel")
	}
	return append([]byte(nil), s.active...), s.activeErr
}

func (s *fakeRefreshKeyService) PreviousKeyIdentity() ([]byte, error) {
	return append([]byte(nil), s.previous...), s.previousErr
}

func TestPreflightRefreshKeyIdentityForwardsStablePair(t *testing.T) {
	active := bytes.Repeat([]byte{1}, 32)
	previous := bytes.Repeat([]byte{2}, 32)
	store := &fakeRefreshKeyStore{status: storage.RefreshKeyIdentityVerified}
	service := &fakeRefreshKeyService{active: active, previous: previous}
	if err := preflightRefreshKeyIdentity(context.Background(), store, service); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(store.active, active) || !bytes.Equal(store.other, previous) {
		t.Fatal("active/previous identity not forwarded")
	}
}

func TestPreflightRefreshKeyIdentityFailsClosed(t *testing.T) {
	valid := bytes.Repeat([]byte{1}, 32)
	for _, tc := range []struct {
		name    string
		store   *fakeRefreshKeyStore
		service *fakeRefreshKeyService
	}{
		{name: "mismatch", store: &fakeRefreshKeyStore{status: storage.RefreshKeyIdentityMismatch}, service: &fakeRefreshKeyService{active: valid}},
		{name: "store error", store: &fakeRefreshKeyStore{err: errors.New("database sentinel")}, service: &fakeRefreshKeyService{active: valid}},
		{name: "store panic", store: &fakeRefreshKeyStore{panic: true}, service: &fakeRefreshKeyService{active: valid}},
		{name: "active error", store: &fakeRefreshKeyStore{}, service: &fakeRefreshKeyService{activeErr: errors.New("key sentinel")}},
		{name: "previous error", store: &fakeRefreshKeyStore{}, service: &fakeRefreshKeyService{active: valid, previousErr: errors.New("key sentinel")}},
		{name: "service panic", store: &fakeRefreshKeyStore{}, service: &fakeRefreshKeyService{panicActive: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := preflightRefreshKeyIdentity(context.Background(), tc.store, tc.service)
			if !errors.Is(err, errRefreshKeyIdentityPreflight) || err.Error() != errRefreshKeyIdentityPreflight.Error() {
				t.Fatalf("error=%v, want fixed preflight failure", err)
			}
		})
	}
	if err := preflightRefreshKeyIdentity(context.Background(), nil, nil); !errors.Is(err, errRefreshKeyIdentityPreflight) {
		t.Fatalf("nil dependencies error=%v", err)
	}
}
