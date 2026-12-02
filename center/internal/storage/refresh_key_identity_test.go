package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestCheckRefreshKeyringForwardsStablePair(t *testing.T) {
	active := bytes.Repeat([]byte{0x71}, refreshKeyIdentityBytes)
	other := bytes.Repeat([]byte{0x72}, refreshKeyIdentityBytes)
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_check_or_bind_refresh_keyring`).
		WithArgs(active, other).
		WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(int16(RefreshKeyIdentityVerified)))
	got, err := NewWithPool(mock, nil).CheckRefreshKeyring(context.Background(), active, other)
	if err != nil || got != RefreshKeyIdentityVerified {
		t.Fatalf("CheckRefreshKeyring=(%d,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRefreshKeyringRejectsAmbiguousPairAndStatus(t *testing.T) {
	active := bytes.Repeat([]byte{0x71}, refreshKeyIdentityBytes)
	for _, other := range [][]byte{bytes.Repeat([]byte{0x72}, 31), bytes.Clone(active)} {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatal(err)
		}
		got, err := NewWithPool(mock, nil).CheckRefreshKeyring(context.Background(), active, other)
		mock.Close()
		if got != RefreshKeyIdentityMismatch || !errors.Is(err, ErrInvalidRefreshKeyIdentity) {
			t.Fatalf("other_len=%d got=(%d,%v)", len(other), got, err)
		}
	}

	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_check_or_bind_refresh_keyring`).
		WithArgs(active, nil).
		WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(int16(9)))
	got, err := NewWithPool(mock, nil).CheckRefreshKeyring(context.Background(), active, nil)
	if got != RefreshKeyIdentityMismatch || !errors.Is(err, ErrInvalidRefreshKeyIdentity) {
		t.Fatalf("bad status=(%d,%v)", got, err)
	}
}
