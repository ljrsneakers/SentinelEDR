package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var cmsCoreIntegrityEventEvidenceRowCols = []string{"event_id", "created_at", "product", "version", "issue", "rule",
	"category", "attack_type", "checksum_schema", "file_path", "truncated", "fields_ok"}

func TestGetCMSCoreIntegrityEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 2, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_cms_core_integrity_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(cmsCoreIntegrityEventEvidenceRowCols).AddRow("42", created,
			"wordpress", "6.8.1", "modified", "core_checksum_modified", "core", "core_integrity",
			"sentineledr-core-checksum-v1", "/srv/site/wp-includes/version.php", true, true))
	item, err := pg.GetCMSCoreIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.Product != "wordpress" || !item.Truncated {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetCMSCoreIntegrityEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 2, 0, 0, 0, time.UTC)
	base := []any{"43", created, "eyoucms", "1.6.7", "missing", "ey_core_checksum_missing",
		"core", "core_integrity", "sentineledr-core-checksum-v1", "/srv/eyou/core/base.php", false, true}
	for name, mutate := range map[string]func([]any){
		"fields":  func(row []any) { row[11] = false },
		"version": func(row []any) { row[3] = "../RAW_MANIFEST" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_cms_core_integrity_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(cmsCoreIntegrityEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetCMSCoreIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidCMSCoreIntegrityEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_cms_core_integrity_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetCMSCoreIntegrityEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
