package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

func TestGetEyouCMSIntegrityEventEvidence(t *testing.T) {
	mock, store := newMock(t)
	created := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	mockRows := pgxmock.NewRows([]string{"event_id", "created_at", "category", "rule", "attack_type", "site_root", "version", "artifact", "app_trace", "fields_ok"}).
		AddRow("42", created, "config", "ey_debug_enabled", "config_exposure", "/srv/eyou", "1.6.7", "/srv/eyou/application/config.php", "false", true)
	mock.ExpectQuery(`(?s)FROM api_event_eyoucms_integrity_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).WillReturnRows(mockRows)
	item, err := store.GetEyouCMSIntegrityEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
	if err != nil || item.AppTraceEnabled == nil || *item.AppTraceEnabled || item.Rule != "ey_debug_enabled" {
		t.Fatalf("GetEyouCMSIntegrityEventEvidence() item=%+v err=%v", item, err)
	}
}

func TestGetEyouCMSIntegrityEventEvidenceFailsClosed(t *testing.T) {
	created := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	cases := [][]any{
		{"42", created, "core", "ey_core_injection", "backdoor", "/srv/eyou", "1.6.7", "/srv/eyou/core/App.php", "", false},
		{"42", created, "core", "ey_core_injection", "backdoor", "/srv/eyou", "1.6.7", "/srv/eyou/core/App.php", "true", true},
		{"42", created, "config", "ey_debug_enabled", "config_exposure", "/srv/eyou", "1.6.7", "/srv/eyou/application/config.php", "bad", true},
	}
	for _, values := range cases {
		mock, store := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_eyoucms_integrity_evidence`).WithArgs(eventAssetTestOrg, "42", created).
			WillReturnRows(pgxmock.NewRows([]string{"event_id", "created_at", "category", "rule", "attack_type", "site_root", "version", "artifact", "app_trace", "fields_ok"}).AddRow(values...))
		_, err := store.GetEyouCMSIntegrityEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
		if !errors.Is(err, ErrInvalidEyouCMSIntegrityEventEvidence) {
			t.Fatalf("values=%v err=%v", values, err)
		}
	}
}

func TestGetEyouCMSIntegrityEventEvidenceNotFound(t *testing.T) {
	mock, store := newMock(t)
	created := time.Date(2026, 8, 24, 5, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)FROM api_event_eyoucms_integrity_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := store.GetEyouCMSIntegrityEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
