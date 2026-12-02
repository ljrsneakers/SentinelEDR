package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var sshEventEvidenceRowCols = []string{
	"event_id", "created_at", "kind", "source_ip", "auth_method", "source_port",
	"fail_count", "window_seconds", "invalid_user", "recommendation", "fields_ok",
}

func TestGetSSHEventEvidenceUsesSafeViewAndFullIdentity(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 123000000, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_ssh_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(sshEventEvidenceRowCols).AddRow("42", created,
			SSHEventKindAcceptedLogin, "45.9.148.99", "publickey", "55222", "", "", "", "", true))
	item, err := pg.GetSSHEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.Method != "publickey" || item.SourcePort != 55222 {
		t.Fatalf("GetSSHEventEvidence = %+v, %v", item, err)
	}
}

func TestGetSSHEventEvidenceParsesBruteUnionAndRejectsBadRows(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	t.Run("brute", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_ssh_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnRows(pgxmock.NewRows(sshEventEvidenceRowCols).AddRow("43", created,
				SSHEventKindBruteForce, "10.0.0.8", "", "", "10", "300", "false", "block_ip", true))
		item, err := pg.GetSSHEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if err != nil || item.InvalidUser == nil || *item.InvalidUser || item.FailCount != 10 {
			t.Fatalf("GetSSHEventEvidence = %+v, %v", item, err)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_ssh_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnRows(pgxmock.NewRows(sshEventEvidenceRowCols).AddRow("43", created,
				SSHEventKindBruteForce, "45.9.148.99", "", "", "999999", "300", "true", "block_ip", true))
		_, err := pg.GetSSHEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrInvalidSSHEventEvidence) {
			t.Fatalf("error=%v", err)
		}
	})
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_ssh_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetSSHEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
