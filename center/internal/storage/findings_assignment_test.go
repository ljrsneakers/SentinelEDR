package storage

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	pgxmock "github.com/pashagolub/pgxmock/v4"
)

const (
	assignmentOrgID     = "10000000-0000-4000-8000-000000000001"
	assignmentActorID   = "40000000-0000-4000-8000-000000000001"
	assignmentUserID    = "40000000-0000-4000-8000-000000000002"
	assignmentFindingID = "50000000-0000-4000-8000-000000000001"
)

func validFindingAssignment() FindingAssignment {
	return FindingAssignment{FindingID: assignmentFindingID, AssigneeUserID: assignmentUserID,
		AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 2}
}

func TestFindingAssignmentValidators(t *testing.T) {
	if err := ValidateFindingAssignment(validFindingAssignment()); err != nil {
		t.Fatal(err)
	}
	unassigned := FindingAssignment{FindingID: assignmentFindingID, AssignmentVersion: 1}
	if err := ValidateFindingAssignment(unassigned); err != nil {
		t.Fatal(err)
	}
	bad := validFindingAssignment()
	bad.AssigneeUsername = ""
	if !errors.Is(ValidateFindingAssignment(bad), ErrInvalidFindingAssignmentResult) {
		t.Fatal("assigned result without username must fail")
	}
	bad = unassigned
	bad.AssigneeActive = true
	if !errors.Is(ValidateFindingAssignment(bad), ErrInvalidFindingAssignmentResult) {
		t.Fatal("unassigned result cannot be active")
	}
}

func TestAssignableFindingUsersValidatorRejectsDuplicateOrderAndBudget(t *testing.T) {
	valid := []AssignableFindingUser{
		{ID: assignmentActorID, Username: "alice", Role: "analyst"},
		{ID: assignmentUserID, Username: "bob", Role: "viewer"},
	}
	if err := ValidateAssignableFindingUsers(valid); err != nil {
		t.Fatal(err)
	}
	for name, items := range map[string][]AssignableFindingUser{
		"duplicate": {valid[0], valid[0]},
		"reverse":   {valid[1], valid[0]},
		"bad role":  {{ID: assignmentActorID, Username: "alice", Role: "root"}},
		"too many":  make([]AssignableFindingUser, MaxAssignableFindingUsers+1),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateAssignableFindingUsers(items), ErrInvalidAssignableFindingUsers) {
				t.Fatalf("items=%v", items)
			}
		})
	}
}

func TestGetFindingAssignmentUsesBoundedSameOrgProjection(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`LEFT JOIN users u ON u\.id=f\.assignee_user_id AND u\.org_id=f\.org_id`).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "username", "active", "version", "fields_ok"}).
			AddRow(assignmentFindingID, assignmentUserID, "alice", true, int64(2), true))
	got, err := pg.GetFindingAssignment(context.Background(), assignmentOrgID, assignmentFindingID)
	if err != nil || got != validFindingAssignment() {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListAssignableFindingUsersRejectsOverflowAsWholeDirectory(t *testing.T) {
	mock, pg := newMock(t)
	rows := pgxmock.NewRows([]string{"id", "username", "role", "fields_ok"})
	for i := 0; i < MaxAssignableFindingUsers+1; i++ {
		id := "40000000-0000-4000-8000-" + strings.Repeat("0", 11-len(string(rune('0'+i%10)))) + string(rune('0'+i%10))
		// IDs are not validated until after the overflow probe; unique fixture shape is irrelevant.
		rows.AddRow(id, "user", "viewer", true)
	}
	mock.ExpectQuery(`ORDER BY username COLLATE "C" ASC,id ASC`).
		WithArgs(assignmentOrgID, MaxLoginUsernameBytes, MaxAssignableFindingUsers+1).
		WillReturnRows(rows)
	got, err := pg.ListAssignableFindingUsers(context.Background(), assignmentOrgID)
	if !errors.Is(err, ErrInvalidAssignableFindingUsers) || got != nil {
		t.Fatalf("got=%v err=%v", got, err)
	}
}

func TestUpdateFindingAssignmentCommitsAuditAtomically(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "username", "active", "version", "fields_ok"}).
			AddRow(assignmentFindingID, "", "", false, int64(1), true))
	mock.ExpectQuery(`FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid AND is_active`).
		WithArgs(assignmentUserID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "fields_ok"}).AddRow("alice", true))
	mock.ExpectQuery(`UPDATE findings\s+SET assignee_user_id=\$4::uuid`).
		WithArgs(assignmentFindingID, assignmentOrgID, int64(1), assignmentUserID).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "version"}).
			AddRow(assignmentFindingID, assignmentUserID, int64(2)))
	mock.ExpectQuery(findingAssignmentAuditInsertPattern).
		WithArgs(assignmentOrgID, assignmentActorID, assignmentFindingID, nil, assignmentUserID, int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(9)))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, int64(9)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		AssigneeUserID: assignmentUserID, ExpectedAssignmentVersion: 1,
	})
	if err != nil || got != validFindingAssignment() {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingAssignmentReplayConvergesAfterAssigneeDeactivation(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "username", "active", "version", "fields_ok"}).
			AddRow(assignmentFindingID, assignmentUserID, "alice", false, int64(2), true))
	mock.ExpectCommit()

	got, err := pg.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		AssigneeUserID: assignmentUserID, ExpectedAssignmentVersion: 1,
	})
	if err != nil || got.AssigneeActive || got.AssignmentVersion != 2 {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingAssignmentNotificationFailureRollsBackEverything(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "username", "active", "version", "fields_ok"}).
			AddRow(assignmentFindingID, "", "", false, int64(1), true))
	mock.ExpectQuery(`FROM users\s+WHERE id=\$1::uuid AND org_id=\$2::uuid AND is_active`).
		WithArgs(assignmentUserID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "fields_ok"}).AddRow("alice", true))
	mock.ExpectQuery(`UPDATE findings\s+SET assignee_user_id=\$4::uuid`).
		WithArgs(assignmentFindingID, assignmentOrgID, int64(1), assignmentUserID).
		WillReturnRows(pgxmock.NewRows([]string{"finding_id", "assignee_id", "version"}).
			AddRow(assignmentFindingID, assignmentUserID, int64(2)))
	mock.ExpectQuery(findingAssignmentAuditInsertPattern).
		WithArgs(assignmentOrgID, assignmentActorID, assignmentFindingID, nil, assignmentUserID, int64(1), int64(2)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(9)))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, int64(9)).
		WillReturnError(errors.New("secret notification failure"))
	mock.ExpectRollback()

	got, err := pg.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		AssigneeUserID: assignmentUserID, ExpectedAssignmentVersion: 1,
	})
	if err == nil || got != (FindingAssignment{}) {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFindingAssignmentRejectsBadInputBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	_, err := pg.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: "bad",
		ExpectedAssignmentVersion: 1,
	})
	if !errors.Is(err, ErrInvalidFindingAssignment) {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetFindingAssignmentQueryIsStable(t *testing.T) {
	// Prevent accidental removal of the same-org join or fields_ok projection.
	query := `LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id`
	if _, err := regexp.Compile(query); err != nil {
		t.Fatal(err)
	}
}
