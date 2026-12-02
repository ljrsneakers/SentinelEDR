package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var inventorySnapshotEventEvidenceRowCols = []string{"event_id", "created_at", "kind", "ecosystem", "item_count", "complete", "fields_ok"}

func TestGetInventorySnapshotEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_inventory_snapshot_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(inventorySnapshotEventEvidenceRowCols).AddRow("42", created,
			"package", "Ubuntu:24.04:LTS", 842, true, true))
	item, err := store.GetInventorySnapshotEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
	if err != nil || item.Kind != "package" || item.ItemCount != 842 || !item.Complete {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetInventorySnapshotEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	base := []any{"43", created, "cms", "SentinelEDR CMS:wordpress-plugin", 18, false, true}
	for name, mutate := range map[string]func([]any){
		"fields":    func(row []any) { row[6] = false },
		"ecosystem": func(row []any) { row[3] = "RAW_SECRET" },
		"count":     func(row []any) { row[4] = 4097 },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, store := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_inventory_snapshot_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(inventorySnapshotEventEvidenceRowCols).AddRow(row...))
			_, err := store.GetInventorySnapshotEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidInventorySnapshotEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_inventory_snapshot_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := store.GetInventorySnapshotEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
