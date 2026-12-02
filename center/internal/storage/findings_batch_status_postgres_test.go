package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

const findingStatusFindingB = "30000000-0000-4000-8000-000000000002"
const findingStatusAssigneeB = "40000000-0000-4000-8000-000000000002"

func findingStatusBatchUpdate() FindingStatusBatchUpdate {
	return FindingStatusBatchUpdate{OrgID: findingStatusOrgID, ActorUserID: findingStatusUserID,
		Status: "resolved", Items: []FindingStatusBatchItem{
			{FindingID: findingStatusFindingB, ExpectedVersion: 3},
			{FindingID: findingStatusFinding, ExpectedVersion: 1},
		}}
}

func TestBatchUpdateFindingStatusLocksDeterministicallyAndCommitsAudit(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusBatchUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	// Locks are UUID-sorted, independent of the caller's order.
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFinding, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFinding, "open", int64(1), findingStatusAssignee))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFindingB, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFindingB, "investigating", int64(3), findingStatusAssigneeB))
	// Recipient locks are UUID-sorted even though writes retain caller order B then A.
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(findingStatusAssignee).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("pg_advisory_xact_lock").WithArgs(findingStatusAssigneeB).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	// Writes and results retain caller order.
	mock.ExpectQuery("UPDATE findings").WithArgs(findingStatusFindingB, update.OrgID, int64(3), "resolved").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).AddRow(findingStatusFindingB, "resolved", int64(4)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, findingStatusFindingB, "investigating", "resolved", int64(3), int64(4)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(12)))
	mock.ExpectQuery("SELECT COALESCE.*user_notification_preferences").
		WithArgs(update.OrgID, findingStatusAssigneeB, NotificationKindStatusChanged).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec("INSERT INTO user_notifications").
		WithArgs(update.OrgID, findingStatusAssigneeB, findingStatusFindingB, int64(12)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery("UPDATE findings").WithArgs(findingStatusFinding, update.OrgID, int64(1), "resolved").
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version"}).AddRow(findingStatusFinding, "resolved", int64(2)))
	mock.ExpectQuery(findingStatusAuditInsertPattern).
		WithArgs(update.OrgID, update.ActorUserID, findingStatusFinding, "open", "resolved", int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(13)))
	mock.ExpectQuery("SELECT COALESCE.*user_notification_preferences").
		WithArgs(update.OrgID, findingStatusAssignee, NotificationKindStatusChanged).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec("INSERT INTO user_notifications").
		WithArgs(update.OrgID, findingStatusAssignee, findingStatusFinding, int64(13)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.BatchUpdateFindingStatus(context.Background(), update)
	if err != nil || got.Count != 2 || got.Items[0].ID != findingStatusFindingB || got.Items[1].ID != findingStatusFinding {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingStatusConflictRollsBackWholeBatch(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusBatchUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFinding, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFinding, "contained", int64(2), ""))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFindingB, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFindingB, "investigating", int64(3), ""))
	mock.ExpectRollback()
	if _, err := pg.BatchUpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrFindingStatusVersionConflict) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingStatusRejectsDuplicateBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusBatchUpdate()
	update.Items[1].FindingID = update.Items[0].FindingID
	if _, err := pg.BatchUpdateFindingStatus(context.Background(), update); !errors.Is(err, ErrInvalidFindingStatusBatch) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingStatusDesiredStateReplayIsAuditFree(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusBatchUpdate()
	update.Items = update.Items[:1]
	update.Items[0].ExpectedVersion = 1
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFindingB, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFindingB, "resolved", int64(7), findingStatusAssigneeB))
	mock.ExpectCommit()
	got, err := pg.BatchUpdateFindingStatus(context.Background(), update)
	if err != nil || got.Count != 1 || got.Items[0].Version != 7 {
		t.Fatalf("result=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
