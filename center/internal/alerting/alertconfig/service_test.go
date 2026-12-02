package alertconfig

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	testOrgID   = "10000000-0000-4000-8000-000000000001"
	testActorID = "20000000-0000-4000-8000-000000000001"
)

type fakeCredentialStore struct {
	value storage.AlertChannelCredential
	last  storage.AlertChannelCredentialWrite
}

func (f *fakeCredentialStore) GetAlertChannelCredential(_ context.Context, orgID, kind string, version int64) (storage.AlertChannelCredential, error) {
	if f.value.OrgID != orgID || f.value.Kind != kind || version > 0 && f.value.Version != version {
		return storage.AlertChannelCredential{}, storage.ErrNotFound
	}
	return f.value, nil
}

func (f *fakeCredentialStore) UpdateAlertChannelCredential(_ context.Context, in storage.AlertChannelCredentialWrite) (storage.AlertChannelCredential, error) {
	if in.ExpectedVersion != f.value.Version {
		return storage.AlertChannelCredential{}, storage.ErrAlertChannelCredentialVersionConflict
	}
	f.last = in
	f.value.Managed = true
	f.value.Ciphertext = append([]byte(nil), in.Ciphertext...)
	f.value.Nonce = append([]byte(nil), in.Nonce...)
	f.value.Version++
	f.value.UpdatedAt = time.Date(2026, 8, 26, 9, 0, 0, 0, time.UTC)
	return f.value, nil
}

type recordingSender struct{ calls int }

func (s *recordingSender) Send(context.Context, string) error { s.calls++; return nil }

func testMasterKey() string {
	return base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func TestUpdateEncryptsTelegramCredentialsAndReturnsOnlyStatus(t *testing.T) {
	store := &fakeCredentialStore{value: storage.AlertChannelCredential{
		OrgID: testOrgID, Kind: storage.AlertChannelTelegram, Version: 1,
	}}
	service, err := New(store, testMasterKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	token := "123456:replace-only-secret"
	chatID := "-1001234567890"
	view, err := service.Update(context.Background(), testOrgID, testActorID,
		storage.AlertChannelTelegram, Update{ExpectedVersion: 1,
			TelegramToken: token, TelegramChatID: chatID})
	if err != nil {
		t.Fatal(err)
	}
	if view.Mode != "database" || !view.HasSavedCredentials || view.Version != 2 {
		t.Fatalf("view = %+v", view)
	}
	joined := string(store.last.Ciphertext) + string(store.last.Nonce)
	if strings.Contains(joined, token) || strings.Contains(joined, chatID) || len(store.last.Nonce) != 12 {
		t.Fatal("credential material was not stored as opaque AES-GCM output")
	}
	payload, err := service.decrypt(store.value)
	if err != nil || payload.TelegramToken != token || payload.TelegramChatID != chatID {
		t.Fatalf("decrypt failed without exposing values: %v", err)
	}
}

func TestUpdateEncryptsCompleteEmailCredentials(t *testing.T) {
	store := &fakeCredentialStore{value: storage.AlertChannelCredential{
		OrgID: testOrgID, Kind: storage.AlertChannelEmail, Version: 7,
	}}
	service, err := New(store, testMasterKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	update := Update{ExpectedVersion: 7, SMTPServer: "smtp.example.com:587",
		SMTPUsername: "alerts@example.com", SMTPPassword: "smtp-secret-value",
		FromAddress: "alerts@example.com", Recipients: "soc@example.com,oncall@example.com"}
	view, err := service.Update(context.Background(), testOrgID, testActorID,
		storage.AlertChannelEmail, update)
	if err != nil || view.Kind != storage.AlertChannelEmail || view.Mode != "database" || view.Version != 8 {
		t.Fatalf("view=%+v err=%v", view, err)
	}
	encoded := string(store.last.Ciphertext) + string(store.last.Nonce)
	for _, secret := range []string{update.SMTPServer, update.SMTPUsername, update.SMTPPassword,
		update.FromAddress, update.Recipients} {
		if strings.Contains(encoded, secret) {
			t.Fatal("email credential material was stored in plaintext")
		}
	}
	payload, err := service.decrypt(store.value)
	if err != nil || payload.SMTPServer != update.SMTPServer || payload.SMTPPassword != update.SMTPPassword ||
		payload.Recipients != update.Recipients {
		t.Fatalf("decrypt failed without exposing values: %v", err)
	}
}

func TestClearCreatesExplicitDisabledStateWithoutFallback(t *testing.T) {
	fallback := &recordingSender{}
	store := &fakeCredentialStore{value: storage.AlertChannelCredential{
		OrgID: testOrgID, Kind: storage.AlertChannelTelegram, Version: 1,
	}}
	service, err := New(store, testMasterKey(), map[string]Sender{storage.AlertChannelTelegram: fallback})
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.Update(context.Background(), testOrgID, testActorID,
		storage.AlertChannelTelegram, Update{ExpectedVersion: 1, Clear: true})
	if err != nil || view.Mode != "disabled" || view.HasSavedCredentials {
		t.Fatalf("view=%+v err=%v", view, err)
	}
	err = service.Sender(storage.AlertChannelTelegram).SendForOrg(context.Background(), testOrgID, "test")
	if !errors.Is(err, ErrUnavailable) || fallback.calls != 0 {
		t.Fatalf("err=%v fallback calls=%d", err, fallback.calls)
	}
}

func TestEnvironmentFallbackAndExactVersionFreeze(t *testing.T) {
	fallback := &recordingSender{}
	store := &fakeCredentialStore{value: storage.AlertChannelCredential{
		OrgID: testOrgID, Kind: storage.AlertChannelTelegram, Version: 4,
	}}
	service, err := New(store, testMasterKey(), map[string]Sender{storage.AlertChannelTelegram: fallback})
	if err != nil {
		t.Fatal(err)
	}
	sender := service.Sender(storage.AlertChannelTelegram)
	if err := sender.SendForOrg(context.Background(), testOrgID, "production"); err != nil || fallback.calls != 1 {
		t.Fatalf("fallback send err=%v calls=%d", err, fallback.calls)
	}
	if err := sender.SendForOrgVersion(context.Background(), testOrgID, 3, "stale"); err != ErrUnavailable {
		t.Fatalf("stale exact-version error = %v", err)
	}
	if fallback.calls != 1 {
		t.Fatal("stale exact-version send must not use a newer credential source")
	}
}

func TestRejectsInvalidMasterKeyAndIncompleteCredentials(t *testing.T) {
	store := &fakeCredentialStore{value: storage.AlertChannelCredential{
		OrgID: testOrgID, Kind: storage.AlertChannelTelegram, Version: 1,
	}}
	if _, err := New(store, "not-a-key", nil); err != ErrInvalid {
		t.Fatalf("master key error = %v", err)
	}
	service, _ := New(store, testMasterKey(), nil)
	_, err := service.Update(context.Background(), testOrgID, testActorID,
		storage.AlertChannelTelegram, Update{ExpectedVersion: 1, TelegramToken: "token"})
	if err != ErrInvalid {
		t.Fatalf("incomplete update error = %v", err)
	}
}
