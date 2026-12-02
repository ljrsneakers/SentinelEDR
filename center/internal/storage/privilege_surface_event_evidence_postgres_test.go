package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var privilegeSurfaceEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule", "attack_type", "target_path", "mode", "path_class", "capabilities", "subject_class", "command_class", "source_line", "fields_ok"}

func TestGetPrivilegeSurfaceEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_privilege_surface_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(privilegeSurfaceEventEvidenceRowCols).AddRow("42", created,
			"capability", "cap_dangerous", "capability_escalation", "/usr/local/bin/helper", "0755", "",
			[]string{"cap_setuid", "cap_sys_admin"}, "", "", 0, true))
	item, err := store.GetPrivilegeSurfaceEventEvidence(t.Context(), eventAssetTestOrg, "42", created)
	if err != nil || item.Rule != "cap_dangerous" || len(item.Capabilities) != 2 {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetPrivilegeSurfaceEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	base := []any{"43", created, "sudo", "sudo_nopasswd_all", "sudo_privilege_escalation", "/etc/sudoers", "", "", []string{}, "group", "all", 8, true}
	for name, mutate := range map[string]func([]any){
		"fields":  func(row []any) { row[12] = false },
		"subject": func(row []any) { row[9] = "root-user-secret" },
		"command": func(row []any) { row[10] = "shell" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, store := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_privilege_surface_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(privilegeSurfaceEventEvidenceRowCols).AddRow(row...))
			_, err := store.GetPrivilegeSurfaceEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidPrivilegeSurfaceEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_privilege_surface_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := store.GetPrivilegeSurfaceEventEvidence(t.Context(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
