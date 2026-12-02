package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var webLogEventEvidenceRowCols = []string{"event_id", "created_at", "attack_type", "matched_json",
	"source_ip", "http_method", "http_status", "response_bytes", "log_time", "fields_ok"}

func TestGetWebLogEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_weblog_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(webLogEventEvidenceRowCols).AddRow("42", created, "rce",
			`["rce","lfi"]`, "45.9.148.99", "GET", "200", "512", "2026-08-23T16:00:00Z", true))
	item, err := pg.GetWebLogEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || len(item.Matched) != 2 || item.ResponseBytes != 512 || item.LogTime == nil {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetWebLogEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields": {"43", created, "scan", `["scan"]`, "45.9.148.99", "GET", "200", "12", "", false},
		"order":  {"43", created, "lfi", `["lfi","rce"]`, "45.9.148.99", "GET", "200", "12", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_weblog_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(webLogEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetWebLogEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidWebLogEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_weblog_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetWebLogEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
