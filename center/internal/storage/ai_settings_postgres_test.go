package storage

import (
	"context"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

const aiSettingsTestOrgID = "a1190000-0000-4000-8000-000000000001"
const aiSettingsTestActorID = "a1190000-0000-4000-8000-000000000002"

func expectAISettingsActor(t *testing.T, mock pgxmock.PgxPoolIface) {
	t.Helper()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").WithArgs(aiSettingsTestOrgID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(aiSettingsTestActorID, aiSettingsTestOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
}

func TestUpsertAISettingsEncodesClearedKeyAsEmptyBytea(t *testing.T) {
	mock, pg := newMock(t)
	updatedAt := time.Date(2026, 8, 22, 4, 5, 6, 0, time.UTC)
	empty := []byte{}
	mock.ExpectBegin()
	expectAISettingsActor(t, mock)
	mock.ExpectQuery("INSERT INTO ai_settings").
		WithArgs(aiSettingsTestOrgID, false, "none", "", "", empty, empty).
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "enabled", "provider", "model", "endpoint",
			"api_key_ciphertext", "api_key_nonce", "version", "updated_at",
		}).AddRow(aiSettingsTestOrgID, false, "none", "", "", empty, empty, int64(1), updatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(aiSettingsTestOrgID, aiSettingsTestActorID, int64(1), false, "none", false).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpsertAISettings(context.Background(), AISettingsWrite{
		Settings:        AISettings{OrgID: aiSettingsTestOrgID, Provider: "none"},
		ReplaceAPIKey:   true,
		ActorUserID:     aiSettingsTestActorID,
		ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("UpsertAISettings: %v", err)
	}
	if got.Enabled || got.Provider != "none" || len(got.EncryptedAPIKey) != 0 || len(got.KeyNonce) != 0 {
		t.Fatalf("settings = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertAISettingsEncodesInitialMissingKeyAsEmptyBytea(t *testing.T) {
	mock, pg := newMock(t)
	updatedAt := time.Date(2026, 8, 22, 4, 5, 6, 0, time.UTC)
	empty := []byte{}
	mock.ExpectBegin()
	expectAISettingsActor(t, mock)
	mock.ExpectQuery("INSERT INTO ai_settings").
		WithArgs(aiSettingsTestOrgID, false, "local", "local-model", "http://127.0.0.1:11434/v1", empty, empty).
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "enabled", "provider", "model", "endpoint",
			"api_key_ciphertext", "api_key_nonce", "version", "updated_at",
		}).AddRow(aiSettingsTestOrgID, false, "local", "local-model", "http://127.0.0.1:11434/v1", empty, empty, int64(1), updatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(aiSettingsTestOrgID, aiSettingsTestActorID, int64(1), false, "local", false).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	_, err := pg.UpsertAISettings(context.Background(), AISettingsWrite{Settings: AISettings{
		OrgID: aiSettingsTestOrgID, Provider: "local", Model: "local-model", Endpoint: "http://127.0.0.1:11434/v1",
	}, ActorUserID: aiSettingsTestActorID})
	if err != nil {
		t.Fatalf("UpsertAISettings: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertAISettingsPreservesKeyAndAuditsVersionedUpdate(t *testing.T) {
	mock, pg := newMock(t)
	updatedAt := time.Date(2026, 8, 24, 4, 5, 6, 0, time.UTC)
	ciphertext, nonce, empty := []byte("ciphertext"), []byte("nonce-value12"), []byte{}
	mock.ExpectBegin()
	expectAISettingsActor(t, mock)
	mock.ExpectQuery("SELECT enabled,provider,octet_length").
		WithArgs(aiSettingsTestOrgID, int64(1)).
		WillReturnRows(pgxmock.NewRows([]string{"enabled", "provider", "has_key"}).
			AddRow(true, "deepseek", true))
	mock.ExpectQuery("UPDATE ai_settings").
		WithArgs(aiSettingsTestOrgID, int64(1), false, "none", "", "", false, empty, empty).
		WillReturnRows(pgxmock.NewRows([]string{
			"org_id", "enabled", "provider", "model", "endpoint",
			"api_key_ciphertext", "api_key_nonce", "version", "updated_at",
		}).AddRow(aiSettingsTestOrgID, false, "none", "", "", ciphertext, nonce, int64(2), updatedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(aiSettingsTestOrgID, aiSettingsTestActorID, int64(1), int64(2), true, false,
			"deepseek", "none", true, true).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpsertAISettings(context.Background(), AISettingsWrite{
		Settings:    AISettings{OrgID: aiSettingsTestOrgID, Provider: "none"},
		ActorUserID: aiSettingsTestActorID, ExpectedVersion: 1,
	})
	if err != nil {
		t.Fatalf("UpsertAISettings: %v", err)
	}
	if got.Version != 2 || string(got.EncryptedAPIKey) != string(ciphertext) ||
		string(got.KeyNonce) != string(nonce) {
		t.Fatalf("settings = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
