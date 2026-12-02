package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var wordPressIntegrityEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule",
	"attack_type", "site_root", "wordpress_version", "artifact_path", "basis", "fields_ok"}

func TestGetWordPressIntegrityEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 4, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_wordpress_integrity_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(wordPressIntegrityEventEvidenceRowCols).AddRow("42", created,
			"content", "uploads_php", "webshell", "/srv/wp", "6.8.2",
			"/srv/wp/wp-content/uploads/shell.php", "location", true))
	item, err := pg.GetWordPressIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.Rule != "uploads_php" || item.Basis != "location" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetWordPressIntegrityEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 4, 0, 0, 0, time.UTC)
	base := []any{"43", created, "extension", "dropin_backdoor", "backdoor", "/srv/wp", "6.8.2",
		"/srv/wp/wp-content/object-cache.php", "", true}
	for name, mutate := range map[string]func([]any){
		"fields": func(row []any) { row[9] = false },
		"path":   func(row []any) { row[7] = "/srv/wp/wp-content/RAW_PASSWORD.php" },
		"basis":  func(row []any) { row[8] = "location" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_wordpress_integrity_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(wordPressIntegrityEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetWordPressIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidWordPressIntegrityEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_wordpress_integrity_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetWordPressIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
