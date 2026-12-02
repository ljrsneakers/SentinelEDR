package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var processEventEvidenceRowCols = []string{
	"event_id", "created_at", "rule_id", "attack_type", "process_name", "pid", "ppid",
	"parent_process_name", "uid", "executable_path", "process_state", "has_cmdline",
	"executable_deleted", "rss_kb", "fields_ok",
}

func TestGetProcessEventEvidenceUsesSafeViewFullIdentityAndDerivedEvidence(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 123000000, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_process_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(processEventEvidenceRowCols).AddRow("42", created,
			ProcessRuleReverseShell, "reverse_shell", "bash", "4242", "7", "sshd", "1000",
			"/usr/bin/bash", "S", "true", "false", "4096", true))
	item, err := pg.GetProcessEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.PID != 4242 || item.PPID != 7 || item.UID != 1000 ||
		!item.HasCmdline || item.Evidence != "reverse-shell command pattern matched" {
		t.Fatalf("GetProcessEventEvidence = %+v, %v", item, err)
	}
}

func TestGetProcessEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields":  {"43", created, ProcessRuleMiner, "cryptominer", "xmrig", "99", "1", "", "0", "/tmp/xmrig", "R", "true", "false", "", false},
		"numeric": {"43", created, ProcessRuleMiner, "cryptominer", "xmrig", "1e3", "1", "", "0", "/tmp/xmrig", "R", "true", "false", "", true},
		"mapping": {"43", created, ProcessRuleMiner, "reverse_shell", "xmrig", "99", "1", "", "0", "/tmp/xmrig", "R", "true", "false", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_process_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(processEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetProcessEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidProcessEventEvidence) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_process_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetProcessEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
