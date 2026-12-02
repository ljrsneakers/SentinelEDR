package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

const (
	findingStatusOrgID    = "10000000-0000-4000-8000-000000000001"
	findingStatusUserID   = "20000000-0000-4000-8000-000000000001"
	findingStatusFinding  = "30000000-0000-4000-8000-000000000001"
	findingStatusAssignee = "40000000-0000-4000-8000-000000000001"
)

func findingStatusUpdate() FindingStatusUpdate {
	return FindingStatusUpdate{
		OrgID: findingStatusOrgID, ActorUserID: findingStatusUserID,
		FindingID: findingStatusFinding, Status: "investigating", ExpectedVersion: 1,
	}
}

func TestUpdateFindingStatusCommitsStateAndAuditTogether(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "open", int64(1), update.ActorUserID))
	mock.ExpectQuery("UPDATE findings").WithArgs(update.FindingID, update.OrgID, int64(1), "investigating").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).
			AddRow(update.FindingID, "investigating", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, update.FindingID, "open", "investigating", int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(9)))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingStatus(context.Background(), update)
	if err != nil || got != (FindingStatusResult{ID: update.FindingID, Status: "investigating", Version: 2}) {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusSameStateIsAuditFreeIdempotentSuccess(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	update.ExpectedVersion = 1 // stale version is allowed when the desired state already holds.
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "investigating", int64(4), findingStatusAssignee))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingStatus(context.Background(), update)
	if err != nil || got.Version != 4 || got.Status != "investigating" {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusRejectsConflictAndUnauthorizedActor(t *testing.T) {
	t.Run("actor", func(t *testing.T) {
		mock, pg := newMock(t)
		update := findingStatusUpdate()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
		mock.ExpectRollback()
		if _, err := pg.UpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrFindingStatusActorUnauthorized) {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("version", func(t *testing.T) {
		mock, pg := newMock(t)
		update := findingStatusUpdate()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
		mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
			WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
				AddRow(update.FindingID, "contained", int64(2), ""))
		mock.ExpectRollback()
		if _, err := pg.UpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrFindingStatusVersionConflict) {
			t.Fatalf("error=%v", err)
		}
	})
}

func TestUpdateFindingStatusAuditFailureRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "open", int64(1), ""))
	mock.ExpectQuery("UPDATE findings").WithArgs(update.FindingID, update.OrgID, int64(1), "investigating").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).
			AddRow(update.FindingID, "investigating", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, update.FindingID, "open", "investigating", int64(1), int64(2)).
		WillReturnError(errors.New("secret database error"))
	mock.ExpectRollback()
	if _, err := pg.UpdateFindingStatus(context.Background(), update); err == nil {
		t.Fatal("expected audit failure")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusNotifiesDifferentCurrentAssigneeAtomically(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "open", int64(1), findingStatusAssignee))
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(findingStatusAssignee).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("UPDATE findings").WithArgs(update.FindingID, update.OrgID, int64(1), "investigating").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).
			AddRow(update.FindingID, "investigating", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, update.FindingID, "open", "investigating", int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(10)))
	mock.ExpectQuery("SELECT COALESCE.*user_notification_preferences").
		WithArgs(update.OrgID, findingStatusAssignee, NotificationKindStatusChanged).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec("INSERT INTO user_notifications").
		WithArgs(update.OrgID, findingStatusAssignee, update.FindingID, int64(10)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingStatus(context.Background(), update)
	if err != nil || got.Version != 2 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusNotificationFailureRollsBackStateAndAudit(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "open", int64(1), findingStatusAssignee))
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(findingStatusAssignee).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("UPDATE findings").WithArgs(update.FindingID, update.OrgID, int64(1), "investigating").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).
			AddRow(update.FindingID, "investigating", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, update.FindingID, "open", "investigating", int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(11)))
	mock.ExpectQuery("SELECT COALESCE.*user_notification_preferences").
		WithArgs(update.OrgID, findingStatusAssignee, NotificationKindStatusChanged).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec("INSERT INTO user_notifications").
		WithArgs(update.OrgID, findingStatusAssignee, update.FindingID, int64(11)).
		WillReturnError(errors.New("secret notification failure"))
	mock.ExpectRollback()

	if _, err := pg.UpdateFindingStatus(context.Background(), update); err == nil {
		t.Fatal("expected notification failure")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusCommitsWithoutNotificationWhenMuted(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(update.FindingID, "open", int64(1), findingStatusAssignee))
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(findingStatusAssignee).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery("UPDATE findings").WithArgs(update.FindingID, update.OrgID, int64(1), "investigating").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).
			AddRow(update.FindingID, "investigating", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, update.FindingID, "open", "investigating", int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(12)))
	mock.ExpectQuery("SELECT COALESCE.*user_notification_preferences").
		WithArgs(update.OrgID, findingStatusAssignee, NotificationKindStatusChanged).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(false))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingStatus(context.Background(), update)
	if err != nil || got.Version != 2 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingStatusRejectsBadInputsBeforeBegin(t *testing.T) {
	for name, mutate := range map[string]func(*FindingStatusUpdate){
		"org":     func(u *FindingStatusUpdate) { u.OrgID = "bad" },
		"actor":   func(u *FindingStatusUpdate) { u.ActorUserID = "bad" },
		"finding": func(u *FindingStatusUpdate) { u.FindingID = "bad" },
		"status":  func(u *FindingStatusUpdate) { u.Status = "closed" },
		"version": func(u *FindingStatusUpdate) { u.ExpectedVersion = 0 },
		"version overflow": func(u *FindingStatusUpdate) {
			u.ExpectedVersion = MaxFindingVersion
		},
	} {
		t.Run(name, func(t *testing.T) {
			mock, pg := newMock(t)
			update := findingStatusUpdate()
			mutate(&update)
			if _, err := pg.UpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrInvalidFindingStatusUpdate) {
				t.Fatalf("error=%v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpdateFindingStatusMapsMissingFinding(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	if _, err := pg.UpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error=%v", err)
	}
}
