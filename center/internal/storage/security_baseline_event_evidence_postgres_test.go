package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var securityBaselineEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule", "attack_type", "service", "target_path", "mode", "fields_ok"}

func TestGetSecurityBaselineEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_security_baseline_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(securityBaselineEventEvidenceRowCols).AddRow("42", created,
			"perms", "shadow_world_accessible", "misconfig", "filesystem", "/etc/shadow", "0644", true))
	item, err := store.GetSecurityBaselineEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
	if err != nil || item.Rule != "shadow_world_accessible" || item.Mode != "0644" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetSecurityBaselineEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)
	base := []any{"43", created, "ssh", "sshd_permit_root_login", "misconfig", "sshd", "/etc/ssh/sshd_config", "", true}
	for name, mutate := range map[string]func([]any){
		"fields": func(row []any) { row[8] = false },
		"path":   func(row []any) { row[6] = "/tmp/sshd_config" },
		"mode":   func(row []any) { row[7] = "0600" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, store := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_security_baseline_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(securityBaselineEventEvidenceRowCols).AddRow(row...))
			_, err := store.GetSecurityBaselineEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidSecurityBaselineEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_security_baseline_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := store.GetSecurityBaselineEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
