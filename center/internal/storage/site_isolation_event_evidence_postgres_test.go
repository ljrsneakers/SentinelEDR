package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var siteIsolationEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule", "attack_type", "target_path", "site_domain", "peer_site", "system_user", "mode", "affected_site_count", "fields_ok"}

func TestGetSiteIsolationEventEvidenceUsesSafeViewAndFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)peer_site,"system_user",mode.*FROM api_event_site_isolation_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(siteIsolationEventEvidenceRowCols).AddRow("42", created,
			"permission", "world_writable_docroot", "world_writable_docroot", "/srv/www/a", "a.example.com", "", "www-a", "0777", 0, true))
	item, err := store.GetSiteIsolationEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
	if err != nil || item.Rule != "world_writable_docroot" || item.Mode != "0777" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetSiteIsolationEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC)
	base := []any{"43", created, "isolation", "nested_docroot", "nested_docroot", "/srv/www/a", "a.example.com", "b.example.com", "", "", 0, true}
	for name, mutate := range map[string]func([]any){
		"fields": func(row []any) { row[11] = false },
		"peer":   func(row []any) { row[7] = "a.example.com" },
		"path":   func(row []any) { row[5] = "relative" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, store := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_site_isolation_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(siteIsolationEventEvidenceRowCols).AddRow(row...))
			_, err := store.GetSiteIsolationEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidSiteIsolationEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_site_isolation_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := store.GetSiteIsolationEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
