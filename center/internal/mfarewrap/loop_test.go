package mfarewrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const (
	testOrg1  = "11111111-1111-4111-8111-111111111111"
	testUser1 = "22222222-2222-4222-8222-222222222221"
	testUser2 = "22222222-2222-4222-8222-222222222222"
)

type fakeStore struct {
	progress      storage.MFARewrapProgress
	progressErr   error
	progressPanic any
	items         []storage.MFARewrapCandidate
	listErr       error
	listPanic     any
	casResults    []bool
	casErr        error
	casPanic      any
	listCalls     int
	casCalls      int
	lastCursor    string
}

func (f *fakeStore) MFARewrapProgress(context.Context, string, []byte, []byte) (storage.MFARewrapProgress, error) {
	if f.progressPanic != nil {
		panic(f.progressPanic)
	}
	return f.progress, f.progressErr
}

func (f *fakeStore) ListMFARewrapCandidates(_ context.Context, _ []byte, cursor string,
	_ int,
) ([]storage.MFARewrapCandidate, error) {
	f.listCalls++
	f.lastCursor = cursor
	if f.listPanic != nil {
		panic(f.listPanic)
	}
	return f.items, f.listErr
}

func (f *fakeStore) CASRewrapMFASecret(context.Context, storage.MFARewrapInput) (bool, error) {
	f.casCalls++
	if f.casPanic != nil {
		panic(f.casPanic)
	}
	if f.casErr != nil {
		return false, f.casErr
	}
	if len(f.casResults) >= f.casCalls {
		return f.casResults[f.casCalls-1], nil
	}
	return true, nil
}

type fakeCrypto struct {
	calls  int
	errAt  int
	panicV any
	target []byte
}

func (f *fakeCrypto) RewrapSecretToActive(string, string, []byte, []byte, []byte) (auth.MFARewrappedSecret, error) {
	f.calls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	if f.errAt == f.calls {
		return auth.MFARewrappedSecret{}, errors.New("secret-crypto-error")
	}
	return auth.MFARewrappedSecret{Ciphertext: bytes.Repeat([]byte{0x31}, 36),
		Nonce: bytes.Repeat([]byte{0x32}, 12), KeyIdentity: bytes.Clone(f.target)}, nil
}

func newTestLoop(t *testing.T, store *fakeStore, crypto *fakeCrypto, logs *bytes.Buffer) *Loop {
	t.Helper()
	target := bytes.Repeat([]byte{0x11}, 32)
	source := bytes.Repeat([]byte{0x22}, 32)
	crypto.target = target
	var log *slog.Logger
	if logs == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	} else {
		log = slog.New(slog.NewTextHandler(logs, nil))
	}
	loop, err := New(store, crypto, target, source, 0, log)
	if err != nil {
		t.Fatal(err)
	}
	return loop
}

func validCandidates() []storage.MFARewrapCandidate {
	return []storage.MFARewrapCandidate{
		{OrgID: testOrg1, UserID: testUser1, Ciphertext: bytes.Repeat([]byte{1}, 36), Nonce: bytes.Repeat([]byte{2}, 12)},
		{OrgID: testOrg1, UserID: testUser2, Ciphertext: bytes.Repeat([]byte{3}, 36), Nonce: bytes.Repeat([]byte{4}, 12)},
	}
}

func TestRunOnceRequiresActivatedPreviousPhase(t *testing.T) {
	store := &fakeStore{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapPrepared}}
	crypto := &fakeCrypto{}
	loop := newTestLoop(t, store, crypto, nil)
	loop.runOnce(context.Background())
	if store.listCalls != 0 || store.casCalls != 0 || crypto.calls != 0 {
		t.Fatalf("prepared phase performed work: list=%d crypto=%d cas=%d",
			store.listCalls, crypto.calls, store.casCalls)
	}
}

func TestRunOnceContinuesAcrossCryptoFailureAndCASConflict(t *testing.T) {
	items := validCandidates()
	store := &fakeStore{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious,
		PreviousTOTP: 2, PreviousRecoverySets: 1}, items: items, casResults: []bool{false}}
	crypto := &fakeCrypto{errAt: 1}
	loop := newTestLoop(t, store, crypto, nil)
	loop.runOnce(context.Background())
	if crypto.calls != 2 || store.casCalls != 1 || loop.cursor != testUser2 {
		t.Fatalf("calls=(crypto=%d,cas=%d) cursor=%q", crypto.calls, store.casCalls, loop.cursor)
	}
	if items[0].Ciphertext[0] != 1 || items[1].Nonce[0] != 4 {
		t.Fatal("loop mutated Store-owned candidate memory")
	}
}

func TestRunOnceRejectsMalformedSuccessPage(t *testing.T) {
	store := &fakeStore{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious,
		PreviousTOTP: 1}, items: validCandidates()}
	store.items[0].UserID = "not-a-uuid"
	crypto := &fakeCrypto{}
	loop := newTestLoop(t, store, crypto, nil)
	loop.runOnce(context.Background())
	if crypto.calls != 0 || store.casCalls != 0 || loop.cursor != "" {
		t.Fatalf("malformed page reached crypto: crypto=%d cas=%d cursor=%q",
			crypto.calls, store.casCalls, loop.cursor)
	}
}

func TestRunOnceStopsBeforeCryptoWhenContextIsCanceled(t *testing.T) {
	store := &fakeStore{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious,
		PreviousTOTP: 2}, items: validCandidates()}
	crypto := &fakeCrypto{}
	loop := newTestLoop(t, store, crypto, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	loop.runOnce(ctx)
	if crypto.calls != 0 || store.casCalls != 0 {
		t.Fatalf("canceled pass reached crypto or CAS: crypto=%d cas=%d", crypto.calls, store.casCalls)
	}
}

func TestDependencyFailuresAreSynthetic(t *testing.T) {
	const sentinel = "mfa-rewrap-secret-sentinel"
	for _, store := range []*fakeStore{
		{progressPanic: sentinel},
		{progressErr: errors.New(sentinel)},
		{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious, PreviousTOTP: 1}, listPanic: sentinel},
		{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious, PreviousTOTP: 1}, listErr: errors.New(sentinel)},
	} {
		var logs bytes.Buffer
		loop := newTestLoop(t, store, &fakeCrypto{}, &logs)
		loop.runOnce(context.Background())
		if strings.Contains(logs.String(), sentinel) {
			t.Fatalf("diagnostic leaked dependency value: %s", logs.String())
		}
	}
	store := &fakeStore{progress: storage.MFARewrapProgress{Phase: storage.MFARewrapActivePrevious,
		PreviousTOTP: 2}, items: validCandidates(), casPanic: sentinel}
	var logs bytes.Buffer
	loop := newTestLoop(t, store, &fakeCrypto{}, &logs)
	loop.runOnce(context.Background())
	if store.casCalls != 2 || strings.Contains(logs.String(), sentinel) {
		t.Fatalf("CAS panic blocked batch or leaked: calls=%d logs=%s", store.casCalls, logs.String())
	}
}
