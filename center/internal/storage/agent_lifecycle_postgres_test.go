package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

const (
	agentLifecycleActorID  = "20000000-0000-4000-8000-000000000001"
	agentLifecycleAgentID  = "30000000-0000-4000-8000-000000000001"
	agentLifecycleServerID = "40000000-0000-4000-8000-000000000001"
)

func validRevokeAgentInput() RevokeAgentInput {
	return RevokeAgentInput{
		OrgID: testLoginOrgID, ActorUserID: agentLifecycleActorID, AgentID: agentLifecycleAgentID,
		ExpectedLifecycleVersion: 1,
	}
}

func expectAgentLifecycleOwner(mock pgxmock.PgxPoolIface, in RevokeAgentInput) {
	mock.ExpectBegin()
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(in.OrgID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("SELECT true FROM users").WithArgs(in.ActorUserID, in.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
}

func TestRevokeAgentCommitsTombstoneAndAudit(t *testing.T) {
	mock, pg := newMock(t)
	in := validRevokeAgentInput()
	revokedAt := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	expectAgentLifecycleOwner(mock, in)
	mock.ExpectQuery("FROM agents a JOIN servers s.*FOR UPDATE OF a").WithArgs(in.OrgID, in.AgentID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "server_id", "status", "version", "revoked_at"}).
			AddRow(in.AgentID, agentLifecycleServerID, "online", int64(1), nil))
	mock.ExpectQuery("UPDATE agents.*status='revoked'.*RETURNING").
		WithArgs(in.AgentID, in.OrgID, int64(1)).
		WillReturnRows(pgxmock.NewRows([]string{"id", "server_id", "status", "version", "revoked_at"}).
			AddRow(in.AgentID, agentLifecycleServerID, "revoked", int64(2), revokedAt))
	mock.ExpectExec("INSERT INTO audit_logs").
		WithArgs(in.OrgID, in.ActorUserID, in.AgentID, agentLifecycleServerID, int64(2)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.RevokeAgent(context.Background(), in)
	if err != nil || got.ID != in.AgentID || got.ServerID != agentLifecycleServerID ||
		got.Status != "revoked" || got.LifecycleVersion != 2 || !got.RevokedAt.Equal(revokedAt) {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeAgentResponseLossRequiresActorAuditProof(t *testing.T) {
	mock, pg := newMock(t)
	in := validRevokeAgentInput()
	revokedAt := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	expectAgentLifecycleOwner(mock, in)
	mock.ExpectQuery("FROM agents a JOIN servers s.*FOR UPDATE OF a").WithArgs(in.OrgID, in.AgentID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "server_id", "status", "version", "revoked_at"}).
			AddRow(in.AgentID, agentLifecycleServerID, "revoked", int64(2), &revokedAt))
	mock.ExpectQuery("FROM api_audit_activity.*action='agent.revoked'.*lifecycle_version=\\$4::bigint.*fields_ok").
		WithArgs(in.OrgID, in.ActorUserID, in.AgentID, int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
	mock.ExpectCommit()

	got, err := pg.RevokeAgent(context.Background(), in)
	if err != nil || got.LifecycleVersion != 2 || !got.RevokedAt.Equal(revokedAt) {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeAgentReplayRejectsDifferentActorOrMissingAudit(t *testing.T) {
	mock, pg := newMock(t)
	in := validRevokeAgentInput()
	revokedAt := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	expectAgentLifecycleOwner(mock, in)
	mock.ExpectQuery("FROM agents a JOIN servers s.*FOR UPDATE OF a").WithArgs(in.OrgID, in.AgentID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "server_id", "status", "version", "revoked_at"}).
			AddRow(in.AgentID, agentLifecycleServerID, "revoked", int64(2), &revokedAt))
	mock.ExpectQuery("FROM api_audit_activity.*action='agent.revoked'.*lifecycle_version=\\$4::bigint.*fields_ok").
		WithArgs(in.OrgID, in.ActorUserID, in.AgentID, int64(2)).WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	if _, err := pg.RevokeAgent(context.Background(), in); !errors.Is(err, ErrAgentLifecycleVersionConflict) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeAgentCrossTenantOrBrokenLineageIsNotFound(t *testing.T) {
	mock, pg := newMock(t)
	in := validRevokeAgentInput()
	expectAgentLifecycleOwner(mock, in)
	mock.ExpectQuery("FROM agents a JOIN servers s.*FOR UPDATE OF a").WithArgs(in.OrgID, in.AgentID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	if _, err := pg.RevokeAgent(context.Background(), in); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
