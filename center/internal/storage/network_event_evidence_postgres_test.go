package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var networkEventEvidenceRowCols = []string{
	"event_id", "created_at", "kind", "rule_id", "attack_type", "protocol",
	"local_ip", "local_port", "remote_ip", "remote_port", "connection_state", "uid",
	"pid", "process_name", "executable_path", "fields_ok",
}

func TestGetNetworkEventEvidenceUsesSafeViewFullIdentityAndDerivedEvidence(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 123000000, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_network_evidence WHERE org_id=\$1::uuid AND event_id=\$2::bigint AND created_at=\$3`).
		WithArgs(eventAssetTestOrg, "42", created).
		WillReturnRows(pgxmock.NewRows(networkEventEvidenceRowCols).AddRow("42", created,
			NetworkEventKindOutbound, NetworkRuleReverseShellConn, "reverse_shell", "tcp6",
			"2001:db8::10", "43120", "2001:db8::20", "4444", "ESTABLISHED", "1000",
			"4242", "bash", "/usr/bin/bash", true))
	item, err := pg.GetNetworkEventEvidence(context.Background(), eventAssetTestOrg, "42", created)
	if err != nil || item.PID != 4242 || item.UID != 1000 || item.RemotePort != 4444 ||
		item.Evidence != "shell/interpreter has an established outbound socket" {
		t.Fatalf("GetNetworkEventEvidence = %+v, %v", item, err)
	}
}

func TestGetNetworkEventEvidenceOmitsListenerRemoteEndpoint(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_event_network_evidence`).WithArgs(eventAssetTestOrg, "43", created).
		WillReturnRows(pgxmock.NewRows(networkEventEvidenceRowCols).AddRow("43", created,
			NetworkEventKindListener, NetworkRuleBackdoorListener, "backdoor", "tcp",
			"0.0.0.0", "31337", "", "", "LISTEN", "0", "77", "bash", "/bin/bash", true))
	item, err := pg.GetNetworkEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
	if err != nil || item.RemoteIP != "" || item.RemotePort != 0 {
		t.Fatalf("GetNetworkEventEvidence = %+v, %v", item, err)
	}
}

func TestGetNetworkEventEvidenceRejectsBadRowsAndMapsNotFound(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	for name, row := range map[string][]any{
		"fields":  {"43", created, NetworkEventKindOutbound, NetworkRuleC2Port, "c2", "tcp", "10.0.0.8", "43120", "45.9.148.99", "4444", "ESTABLISHED", "1000", "", "", "", false},
		"numeric": {"43", created, NetworkEventKindOutbound, NetworkRuleC2Port, "c2", "tcp", "10.0.0.8", "1e3", "45.9.148.99", "4444", "ESTABLISHED", "1000", "", "", "", true},
		"mapping": {"43", created, NetworkEventKindOutbound, NetworkRuleC2Port, "backdoor", "tcp", "10.0.0.8", "43120", "45.9.148.99", "4444", "ESTABLISHED", "1000", "", "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_event_network_evidence`).WithArgs(eventAssetTestOrg, "43", created).
				WillReturnRows(pgxmock.NewRows(networkEventEvidenceRowCols).AddRow(row...))
			_, err := pg.GetNetworkEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
			if !errors.Is(err, ErrInvalidNetworkEventEvidence) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_network_evidence`).WithArgs(eventAssetTestOrg, "43", created).
			WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetNetworkEventEvidence(context.Background(), eventAssetTestOrg, "43", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v", err)
		}
	})
}
