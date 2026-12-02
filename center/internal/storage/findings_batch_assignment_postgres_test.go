package storage

import (
	"context"
	"errors"
	"testing"

	pgxmock "github.com/pashagolub/pgxmock/v4"
)

const assignmentFindingID2 = "50000000-0000-4000-8000-000000000002"

func findingAssignmentBatchUpdate() FindingAssignmentBatchUpdate {
	return FindingAssignmentBatchUpdate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, AssigneeUserID: assignmentUserID,
		Items: []FindingAssignmentBatchItem{
			{FindingID: assignmentFindingID2, ExpectedAssignmentVersion: 1},
			{FindingID: assignmentFindingID, ExpectedAssignmentVersion: 1},
		},
	}
}

func assignmentRows(id, assigneeID, username string, active bool, version int64) *pgxmock.Rows {
	return pgxmock.NewRows([]string{"finding_id", "assignee_id", "username", "active", "version", "fields_ok"}).
		AddRow(id, assigneeID, username, active, version, true)
}

func TestFindingAssignmentBatchValidators(t *testing.T) {
	update := findingAssignmentBatchUpdate()
	if err := ValidateFindingAssignmentBatchUpdate(update); err != nil {
		t.Fatal(err)
	}
	duplicate := update
	duplicate.Items = append([]FindingAssignmentBatchItem(nil), update.Items...)
	duplicate.Items[1].FindingID = duplicate.Items[0].FindingID
	if !errors.Is(ValidateFindingAssignmentBatchUpdate(duplicate), ErrInvalidFindingAssignmentBatch) {
		t.Fatal("duplicate finding identity must fail")
	}
	result := FindingAssignmentBatchResult{Count: 2, Items: []FindingAssignment{
		{FindingID: assignmentFindingID2, AssigneeUserID: assignmentUserID, AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 2},
		{FindingID: assignmentFindingID, AssigneeUserID: assignmentUserID, AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 2},
	}}
	if err := ValidateFindingAssignmentBatchResult(result, update.Items, assignmentUserID); err != nil {
		t.Fatal(err)
	}
	result.Items[0], result.Items[1] = result.Items[1], result.Items[0]
	if !errors.Is(ValidateFindingAssignmentBatchResult(result, update.Items, assignmentUserID), ErrInvalidFindingAssignmentBatch) {
		t.Fatal("reordered success value must fail")
	}
}

func TestBatchUpdateFindingAssignmentUsesFixedLockOrderAndKeepsReplayNoOp(t *testing.T) {
	mock, pg := newMock(t)
	update := findingAssignmentBatchUpdate()
	// Request order is finding2 then finding1; lock order must still be finding1 then finding2.
	update.Items[0].ExpectedAssignmentVersion = 1 // stale but same-target replay must converge.

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID, "", "", false, 1))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID2, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID2, assignmentUserID, "alice", false, 5))
	mock.ExpectQuery(`FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid AND is_active`).
		WithArgs(assignmentUserID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "fields_ok"}).AddRow("alice", true))
	mock.ExpectQuery(`UPDATE findings\s+SET assignee_user_id=\$4::uuid`).
		WithArgs(assignmentFindingID, assignmentOrgID, int64(1), assignmentUserID).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "version"}).
			AddRow(assignmentFindingID, assignmentUserID, int64(2)))
	mock.ExpectQuery(findingAssignmentAuditInsertPattern).
		WithArgs(assignmentOrgID, assignmentActorID, assignmentFindingID, nil, assignmentUserID, int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(10)))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, int64(10)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.BatchUpdateFindingAssignment(context.Background(), update)
	if err != nil {
		t.Fatal(err)
	}
	if got.Count != 2 || got.Items[0].FindingID != assignmentFindingID2 || got.Items[0].AssignmentVersion != 5 ||
		got.Items[0].AssigneeActive || got.Items[1].FindingID != assignmentFindingID || got.Items[1].AssignmentVersion != 2 {
		t.Fatalf("unexpected result: %#v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingAssignmentConflictRollsBackBeforeWrites(t *testing.T) {
	mock, pg := newMock(t)
	update := findingAssignmentBatchUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID, "", "", false, 9))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID2, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID2, "", "", false, 1))
	mock.ExpectRollback()

	got, err := pg.BatchUpdateFindingAssignment(context.Background(), update)
	if !errors.Is(err, ErrFindingAssignmentVersionConflict) || got.Count != 0 || got.Items != nil {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingAssignmentNotificationFailureRollsBackBatch(t *testing.T) {
	mock, pg := newMock(t)
	update := findingAssignmentBatchUpdate()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID, "", "", false, 1))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID2, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID2, assignmentUserID, "alice", true, 1))
	mock.ExpectQuery(`FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid AND is_active`).
		WithArgs(assignmentUserID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "fields_ok"}).AddRow("alice", true))
	// Request order first sees finding2 as a no-op, then changes finding1.
	mock.ExpectQuery(`UPDATE findings\s+SET assignee_user_id=\$4::uuid`).
		WithArgs(assignmentFindingID, assignmentOrgID, int64(1), assignmentUserID).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "version"}).
			AddRow(assignmentFindingID, assignmentUserID, int64(2)))
	mock.ExpectQuery(findingAssignmentAuditInsertPattern).
		WithArgs(assignmentOrgID, assignmentActorID, assignmentFindingID, nil, assignmentUserID, int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(11)))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, int64(11)).
		WillReturnError(errors.New("secret notification failure"))
	mock.ExpectRollback()

	got, err := pg.BatchUpdateFindingAssignment(context.Background(), update)
	if err == nil || got.Count != 0 || got.Items != nil {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestBatchUpdateFindingAssignmentRejectsInvalidInputBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	update := findingAssignmentBatchUpdate()
	update.Items[0].FindingID = "bad"
	if _, err := pg.BatchUpdateFindingAssignment(context.Background(), update); !errors.Is(err, ErrInvalidFindingAssignmentBatch) {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
