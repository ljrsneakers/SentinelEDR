package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var honeypotEventEvidenceRowCols = []string{
	"event_id", "created_at", "kind", "decoy_count", "unreadable_directory_count", "carried_forward",
	"rule", "attack_type", "decoy_kind", "file_path", "old_atime_unix", "new_atime_unix",
	"old_size_bytes", "new_size_bytes", "old_mtime_unix", "new_mtime_unix", "old_ctime_unix",
	"new_ctime_unix", "old_mode", "new_mode", "inode_changed", "last_size_bytes", "last_mtime_unix", "fields_ok",
	"max_entries", "max_decoys",
}

func TestGetHoneypotEventEvidenceUsesSafeViewAndPreservesVariantShape(t *testing.T) {
	created := time.Date(2026, 8, 23, 9, 0, 0, 123000000, time.UTC)
	t.Run("visibility count", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_honeypot_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
			WithArgs(eventAssetTestOrg, "42", created).
			WillReturnRows(pgxmock.NewRows(honeypotEventEvidenceRowCols).AddRow("42", created,
				HoneypotEventKindVisibilityDegraded, "", "2", "7", "", "", "", "", "", "",
				"", "", "", "", "", "", "", "", false, "", "", true, "", ""))
		item, err := pg.GetHoneypotEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
		if err != nil || item.UnreadableDirectoryCount == nil || *item.UnreadableDirectoryCount != 2 ||
			item.CarriedForward == nil || *item.CarriedForward != 7 || item.DecoyCount != nil {
			t.Fatalf("GetHoneypotEventEvidence = %+v, %v", item, err)
		}
	})
	t.Run("modified zero values", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_honeypot_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnRows(pgxmock.NewRows(honeypotEventEvidenceRowCols).AddRow("43", created,
				HoneypotEventKindModified, "", "", "", "hp_decoy_modified", "honeypot_write", "credentials", "/opt/hp/.env", "", "",
				"0", "1", "0", "1", "0", "1", "384", "420", false, "", "", true, "", ""))
		item, err := pg.GetHoneypotEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if err != nil || item.OldSizeBytes == nil || *item.OldSizeBytes != 0 || item.InodeChanged == nil || *item.InodeChanged {
			t.Fatalf("GetHoneypotEventEvidence = %+v, %v", item, err)
		}
	})
}

func TestGetHoneypotEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 23, 9, 0, 0, 0, time.UTC)
	t.Run("fields", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_honeypot_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnRows(pgxmock.NewRows(honeypotEventEvidenceRowCols).AddRow("43", created,
				HoneypotEventKindBaseline, "1", "", "", "", "", "", "", "", "",
				"", "", "", "", "", "", "", "", false, "", "", false, "", ""))
		_, err := pg.GetHoneypotEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrInvalidHoneypotEventEvidence) {
			t.Fatalf("error=%v", err)
		}
	})
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_honeypot_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetHoneypotEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
