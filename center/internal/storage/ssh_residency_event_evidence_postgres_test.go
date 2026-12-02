package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var sshResidencyEventEvidenceRowCols = []string{"event_id", "created_at", "category", "rule", "attack_type", "technique",
	"file_path", "account", "uid", "key_count", "mode", "key_type", "fingerprint", "service", "directive_fingerprint", "fields_ok"}

func TestGetSSHResidencyEventEvidenceUsesSafeViewFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_ssh_residency_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(sshResidencyEventEvidenceRowCols).AddRow("42", created,
			"sshkey", "ssh_forced_command_shell", "ssh_forced_command", "T1098.004",
			"/root/.ssh/authorized_keys", "root", "", "", "", "ssh-ed25519",
			"SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789", "", "", true))
	item, err := pg.GetSSHResidencyEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.KeyType != "ssh-ed25519" || item.Fingerprint == "" {
		t.Fatalf("item=%+v err=%v", item, err)
	}
}

func TestGetSSHResidencyEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 24, 1, 0, 0, 0, time.UTC)
	base := []any{"43", created, "sshkey", "ssh_forced_command_shell", "ssh_forced_command", "T1098.004",
		"/root/.ssh/authorized_keys", "root", "", "", "", "ssh-ed25519",
		"SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789", "", "", true}
	for name, mutate := range map[string]func([]any){
		"fields": func(row []any) { row[15] = false },
		"secret": func(row []any) { row[12] = "RAW_KEY_BLOB" },
	} {
		t.Run(name, func(t *testing.T) {
			row := append([]any(nil), base...)
			mutate(row)
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_ssh_residency_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(sshResidencyEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetSSHResidencyEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidSSHResidencyEventEvidence) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_ssh_residency_evidence`).WithArgs(eventAssetTestOrg, "43", created).WillReturnError(pgx.ErrNoRows)
	_, err := pg.GetSSHResidencyEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err=%v", err)
	}
}
