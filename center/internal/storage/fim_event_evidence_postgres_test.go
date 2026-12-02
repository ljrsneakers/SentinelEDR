package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var fimEventEvidenceRowCols = []string{
	"event_id", "created_at", "kind", "file_count", "operation", "file_path",
	"file_hash", "previous_hash", "hash_skipped", "sensitive", "size_bytes",
	"file_mode", "uid", "gid", "inode", "mtime_unix", "fields_ok",
}

func TestGetFIMEventEvidenceUsesSafeViewAndPreservesVariantShape(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 123000000, time.UTC)
	t.Run("baseline zero", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_fim_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
			WithArgs(eventAssetTestOrg, "42", created).
			WillReturnRows(pgxmock.NewRows(fimEventEvidenceRowCols).AddRow("42", created,
				FIMEventKindBaseline, "0", "", "", "", "", false, false,
				"", "", "", "", "", "", true))
		item, err := pg.GetFIMEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
		if err != nil || item.FileCount == nil || *item.FileCount != 0 || item.Hash != nil {
			t.Fatalf("GetFIMEventEvidence = %+v, %v", item, err)
		}
	})
	t.Run("modified empty hashes", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_fim_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnRows(pgxmock.NewRows(fimEventEvidenceRowCols).AddRow("43", created,
				FIMEventKindChange, "", FIMOperationModified, "/www/site/index.php", "", "", true, true,
				"0", "420", "1000", "1000", "18446744073709551615", "1775000000", true))
		item, err := pg.GetFIMEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if err != nil || item.Hash == nil || *item.Hash != "" || item.PreviousHash == nil ||
			item.SizeBytes == nil || *item.SizeBytes != 0 || item.Inode != "18446744073709551615" {
			t.Fatalf("GetFIMEventEvidence = %+v, %v", item, err)
		}
	})
}

func TestGetFIMEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields":  {"43", created, FIMEventKindChange, "", FIMOperationAdded, "/www/a.php", "", "", false, true, "1", "420", "0", "0", "1", "1", false},
		"numeric": {"43", created, FIMEventKindChange, "", FIMOperationAdded, "/www/a.php", "", "", false, true, "1e3", "420", "0", "0", "1", "1", true},
		"mixed":   {"43", created, FIMEventKindBaseline, "1", FIMOperationAdded, "/www/a.php", "", "", false, false, "", "", "", "", "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_fim_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(fimEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetFIMEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidFIMEventEvidence) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_fim_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetFIMEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
