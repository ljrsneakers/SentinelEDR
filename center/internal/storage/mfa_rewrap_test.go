package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	testRewrapOrg  = "f2930000-0000-4000-8000-000000000001"
	testRewrapUser = "f2930000-0000-4000-8000-000000000002"
)

func TestMFARewrapProgressValidatesPhaseAndScope(t *testing.T) {
	target := bytes.Repeat([]byte{1}, 32)
	source := bytes.Repeat([]byte{2}, 32)
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`FROM public\.sentineledr_mfa_rewrap_progress`).
		WithArgs(testRewrapOrg, target, source).
		WillReturnRows(pgxmock.NewRows([]string{"phase", "totp", "recovery"}).
			AddRow(int16(MFARewrapActivePrevious), int64(7), int64(3)))
	got, err := NewWithPool(mock, nil).MFARewrapProgress(context.Background(), testRewrapOrg, target, source)
	if err != nil || got.Phase != MFARewrapActivePrevious || got.PreviousTOTP != 7 ||
		got.PreviousRecoverySets != 3 {
		t.Fatalf("progress=(%+v,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListMFARewrapCandidatesIsBoundedOrderedAndCopied(t *testing.T) {
	source := bytes.Repeat([]byte{2}, 32)
	ciphertext := bytes.Repeat([]byte{3}, 36)
	nonce := bytes.Repeat([]byte{4}, 12)
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`FROM users.*mfa_secret_key_identity=\$1.*ORDER BY id LIMIT \$3`).
		WithArgs(source, nil, MFARewrapBatch).
		WillReturnRows(pgxmock.NewRows([]string{"org", "user", "cipher", "nonce", "ok"}).
			AddRow(testRewrapOrg, testRewrapUser, ciphertext, nonce, true))
	got, err := NewWithPool(mock, nil).ListMFARewrapCandidates(context.Background(), source, "", MFARewrapBatch)
	if err != nil || len(got) != 1 || got[0].OrgID != testRewrapOrg || got[0].UserID != testRewrapUser ||
		!bytes.Equal(got[0].Ciphertext, ciphertext) || !bytes.Equal(got[0].Nonce, nonce) {
		t.Fatalf("candidates=(%+v,%v)", got, err)
	}
	ciphertext[0] = 0xff
	if got[0].Ciphertext[0] == 0xff {
		t.Fatal("candidate retained mutable row memory")
	}
}

func TestCASRewrapMFASecretForwardsExactOldAndNewFacts(t *testing.T) {
	in := MFARewrapInput{OrgID: testRewrapOrg, UserID: testRewrapUser,
		OldCiphertext: bytes.Repeat([]byte{1}, 36), OldNonce: bytes.Repeat([]byte{2}, 12),
		SourceIdentity: bytes.Repeat([]byte{3}, 32), NewCiphertext: bytes.Repeat([]byte{4}, 36),
		NewNonce: bytes.Repeat([]byte{5}, 12), TargetIdentity: bytes.Repeat([]byte{6}, 32)}
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_rewrap_mfa_totp`).
		WithArgs(in.OrgID, in.UserID, in.OldCiphertext, in.OldNonce, in.SourceIdentity,
			in.NewCiphertext, in.NewNonce, in.TargetIdentity).
		WillReturnRows(pgxmock.NewRows([]string{"changed"}).AddRow(true))
	changed, err := NewWithPool(mock, nil).CASRewrapMFASecret(context.Background(), in)
	if err != nil || !changed {
		t.Fatalf("CAS=(%v,%v)", changed, err)
	}
}

func TestMFARewrapStoreRejectsInvalidSuccessAndInputs(t *testing.T) {
	target := bytes.Repeat([]byte{1}, 32)
	source := bytes.Repeat([]byte{2}, 32)
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`FROM public\.sentineledr_mfa_rewrap_progress`).
		WithArgs(nil, target, source).
		WillReturnRows(pgxmock.NewRows([]string{"phase", "totp", "recovery"}).
			AddRow(int16(MFARewrapPrepared), int64(1), int64(0)))
	if _, err := NewWithPool(mock, nil).MFARewrapProgress(context.Background(), "", target, source); !errors.Is(err, ErrInvalidMFARewrapState) {
		t.Fatalf("invalid progress err=%v", err)
	}
	if _, err := NewWithPool(mock, nil).ListMFARewrapCandidates(context.Background(), source, "", MFARewrapBatch+1); !errors.Is(err, ErrInvalidMFARewrapState) {
		t.Fatalf("oversized list err=%v", err)
	}
	if _, err := NewWithPool(mock, nil).CASRewrapMFASecret(context.Background(), MFARewrapInput{}); !errors.Is(err, ErrInvalidMFARewrapState) {
		t.Fatalf("invalid CAS err=%v", err)
	}
}
