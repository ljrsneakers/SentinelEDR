package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var webShellEventEvidenceRowCols = []string{
	"event_id", "created_at", "kind", "attack_type", "file_path", "rule_ids_json",
	"obfuscated", "decoded_layers", "scanned_bytes", "match_count", "fields_ok",
}

func TestGetWebShellEventEvidenceUsesSafeViewAndDecodesRules(t *testing.T) {
	created := time.Date(2026, 8, 23, 15, 0, 0, 123000000, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_webshell_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(webShellEventEvidenceRowCols).AddRow("42", created,
			WebShellEventKindSignature, "php_webshell", "/var/www/html/shell.php",
			`["eval_user_input","eval_call"]`, true, "2", "4096", "2", true))
	item, err := pg.GetWebShellEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || len(item.RuleIDs) != 2 || item.RuleIDs[0] != "eval_user_input" || item.ScannedBytes != 4096 {
		t.Fatalf("GetWebShellEventEvidence = %+v, %v", item, err)
	}
}

func TestGetWebShellEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 23, 15, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields": {"43", created, WebShellEventKindSignature, "php_webshell", "/a.php", `["eval_call"]`, false, "0", "10", "1", false},
		"rules":  {"43", created, WebShellEventKindSignature, "php_webshell", "/a.php", `["future_rule"]`, false, "0", "10", "1", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_webshell_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(webShellEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetWebShellEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidWebShellEventEvidence) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_webshell_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetWebShellEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
