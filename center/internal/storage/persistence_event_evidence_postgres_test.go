package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var persistenceEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule", "attack_type",
	"file_path", "account", "line_number", "signal", "library_count", "fields_ok"}

func TestGetPersistenceEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_persistence_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(persistenceEventEvidenceRowCols).AddRow("42", created,
			"schedule", "cron_command", "cron_persistence", "/etc/cron.d/update", "", "7",
			"download piped into a shell", "", true))
	item, err := pg.GetPersistenceEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.LineNumber == nil || *item.LineNumber != 7 || item.Signal == "" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetPersistenceEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 23, 17, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields": {"43", created, "schedule", "cron_command", "cron_persistence", "/etc/cron.d/x", "", "1", "download piped into a shell", "", false},
		"path":   {"43", created, "schedule", "cron_command", "cron_persistence", "/tmp/x", "", "1", "download piped into a shell", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_persistence_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(persistenceEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetPersistenceEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidPersistenceEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_persistence_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetPersistenceEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
