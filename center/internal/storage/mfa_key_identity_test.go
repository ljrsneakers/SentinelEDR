package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	testMFAProofOrg  = "f2850000-0000-4000-8000-000000000001"
	testMFAProofUser = "f2850000-0000-4000-8000-000000000002"
)

func validMFAProofFixture() MFAKeyProof {
	return MFAKeyProof{
		OrgID: testMFAProofOrg, UserID: testMFAProofUser,
		Ciphertext: bytes.Repeat([]byte{0x31}, mfaProofCipherBytes),
		Nonce:      bytes.Repeat([]byte{0x41}, mfaProofNonceBytes),
	}
}

func TestLoadMFAKeyProofIsBounded(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	proof := validMFAProofFixture()
	mock.ExpectQuery(`SELECT org_id::text,id::text,mfa_secret_ciphertext,mfa_secret_nonce.*ORDER BY id.*LIMIT 1`).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "id", "ciphertext", "nonce"}).
			AddRow(proof.OrgID, proof.UserID, proof.Ciphertext, proof.Nonce))

	got, err := NewWithPool(mock, nil).LoadMFAKeyProof(context.Background())
	if err != nil || !bytes.Equal(got.Ciphertext, proof.Ciphertext) || !bytes.Equal(got.Nonce, proof.Nonce) ||
		got.OrgID != proof.OrgID || got.UserID != proof.UserID {
		t.Fatalf("LoadMFAKeyProof = (%+v,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMFAKeyProofAllowsNoCandidate(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT org_id::text,id::text,mfa_secret_ciphertext,mfa_secret_nonce`).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "id", "ciphertext", "nonce"}))
	got, err := NewWithPool(mock, nil).LoadMFAKeyProof(context.Background())
	if err != nil || got.OrgID != "" || got.UserID != "" || got.Ciphertext != nil || got.Nonce != nil {
		t.Fatalf("LoadMFAKeyProof = (%+v,%v), want zero,nil", got, err)
	}
}

func TestCheckMFAKeyIdentityStatusAndProof(t *testing.T) {
	identity := bytes.Repeat([]byte{0x51}, mfaKeyIdentityBytes)
	proof := validMFAProofFixture()
	for _, tc := range []struct {
		name   string
		proof  *MFAKeyProof
		result int16
		want   MFAKeyIdentityStatus
	}{
		{name: "already verified", result: 1, want: MFAKeyIdentityVerified},
		{name: "proof required", result: 2, want: MFAKeyIdentityProofRequired},
		{name: "mismatch", result: 0, want: MFAKeyIdentityMismatch},
		{name: "proof verified", proof: &proof, result: 1, want: MFAKeyIdentityVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(mock.Close)
			args := []any{identity, nil, nil, nil, nil}
			if tc.proof != nil {
				args = []any{identity, proof.OrgID, proof.UserID, proof.Ciphertext, proof.Nonce}
			}
			mock.ExpectQuery(`SELECT public\.sentineledr_check_or_bind_mfa_key_identity`).
				WithArgs(args...).
				WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(tc.result))
			got, err := NewWithPool(mock, nil).CheckMFAKeyIdentity(context.Background(), identity, tc.proof)
			if err != nil || got != tc.want {
				t.Fatalf("CheckMFAKeyIdentity = (%d,%v), want (%d,nil)", got, err, tc.want)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckMFAKeyIdentityRejectsBadInputsAndStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity []byte
		proof    *MFAKeyProof
	}{
		{name: "short identity", identity: bytes.Repeat([]byte{1}, 31)},
		{name: "bad proof", identity: bytes.Repeat([]byte{1}, 32), proof: &MFAKeyProof{OrgID: "bad"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(mock.Close)
			got, err := NewWithPool(mock, nil).CheckMFAKeyIdentity(context.Background(), tc.identity, tc.proof)
			if got != MFAKeyIdentityMismatch || !errors.Is(err, ErrInvalidMFAKeyIdentity) {
				t.Fatalf("CheckMFAKeyIdentity = (%d,%v)", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}

	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	identity := bytes.Repeat([]byte{1}, 32)
	mock.ExpectQuery(`SELECT public\.sentineledr_check_or_bind_mfa_key_identity`).
		WithArgs(identity, nil, nil, nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(int16(9)))
	got, err := NewWithPool(mock, nil).CheckMFAKeyIdentity(context.Background(), identity, nil)
	if got != MFAKeyIdentityMismatch || !errors.Is(err, ErrInvalidMFAKeyIdentity) {
		t.Fatalf("bad status = (%d,%v)", got, err)
	}
}

func TestCheckMFAKeyringForwardsStablePairAndProof(t *testing.T) {
	active := bytes.Repeat([]byte{0x61}, mfaKeyIdentityBytes)
	other := bytes.Repeat([]byte{0x62}, mfaKeyIdentityBytes)
	proof := validMFAProofFixture()
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_check_or_bind_mfa_keyring`).
		WithArgs(active, other, proof.OrgID, proof.UserID, proof.Ciphertext, proof.Nonce).
		WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(int16(MFAKeyIdentityVerified)))
	got, err := NewWithPool(mock, nil).CheckMFAKeyring(context.Background(), active, other, &proof)
	if err != nil || got != MFAKeyIdentityVerified {
		t.Fatalf("CheckMFAKeyring=(%d,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckMFAKeyringRejectsAmbiguousPairBeforeSQL(t *testing.T) {
	active := bytes.Repeat([]byte{0x61}, mfaKeyIdentityBytes)
	for _, other := range [][]byte{bytes.Repeat([]byte{0x62}, 31), bytes.Clone(active)} {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatal(err)
		}
		got, err := NewWithPool(mock, nil).CheckMFAKeyring(context.Background(), active, other, nil)
		mock.Close()
		if got != MFAKeyIdentityMismatch || !errors.Is(err, ErrInvalidMFAKeyIdentity) {
			t.Fatalf("other_len=%d got=(%d,%v)", len(other), got, err)
		}
	}
}
