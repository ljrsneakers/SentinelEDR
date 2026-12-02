package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var cmsDBAuditEventEvidenceRowCols = []string{"event_id", "created_at", "kind", "cms", "classification",
	"attack_type", "site_root", "matches_expected_set", "account", "role", "enabled_text", "plugin", "fields_ok"}

func TestGetCMSDBAuditEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 3, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_cms_db_audit_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(cmsDBAuditEventEvidenceRowCols).AddRow("42", created,
			"account", "wordpress", "observed", "cms_db_account_inventory", "/srv/site", false,
			"owner", "administrator", "true", "", true))
	item, err := pg.GetCMSDBAuditEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.Account != "owner" || item.Enabled == nil || !*item.Enabled || item.MatchesExpectedSet {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetCMSDBAuditEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 3, 0, 0, 0, time.UTC)
	base := []any{"43", created, "active_plugin", "wordpress", "unexpected", "cms_active_plugin_inventory",
		"/srv/site", false, "", "", "", "rogue/rogue.php", true}
	for name, mutate := range map[string]func([]any){
		"fields": func(row []any) { row[12] = false },
		"plugin": func(row []any) { row[11] = "../RAW_OPTION_VALUE" },
		"shape":  func(row []any) { row[10] = "false" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_cms_db_audit_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(cmsDBAuditEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetCMSDBAuditEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidCMSDBAuditEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_cms_db_audit_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetCMSDBAuditEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
