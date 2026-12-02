package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	pgxmock "github.com/pashagolub/pgxmock/v4"
)

const commentRequestID = "60000000-0000-4000-8000-000000000001"

func validFindingComment(id string) FindingComment {
	return FindingComment{CommentID: id, RequestID: commentRequestID,
		FindingID: assignmentFindingID, ActorUserID: assignmentActorID,
		ActorUsername: "alice", Body: "正在核查\n请保留现场", CreatedAt: time.Date(2026, 8, 21, 8, 0, 0, 0, time.UTC)}
}

func TestValidateFindingCommentsRejectsBadPage(t *testing.T) {
	if err := ValidateFindingComments([]FindingComment{validFindingComment("2"), validFindingComment("1")}, 2); err != nil {
		t.Fatal(err)
	}
	for name, items := range map[string][]FindingComment{
		"bad identity": {func() FindingComment { v := validFindingComment("01"); return v }()},
		"bad request":  {func() FindingComment { v := validFindingComment("1"); v.RequestID = "bad"; return v }()},
		"control":      {func() FindingComment { v := validFindingComment("1"); v.Body = "bad\rtext"; return v }()},
		"reverse":      {validFindingComment("1"), validFindingComment("2")},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateFindingComments(items, 2), ErrInvalidFindingComment) {
				t.Fatalf("items=%#v", items)
			}
		})
	}
}

func TestListFindingCommentsUsesBoundedSameOrgProjection(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`SELECT EXISTS`).WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	comment := validFindingComment("7")
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, assignmentFindingID, MaxLoginUsernameBytes,
			MaxFindingCommentBodyBytes, int64(0), DefaultFindingCommentLimit).
		WillReturnRows(pgxmock.NewRows([]string{"id", "request", "finding", "user", "username", "body", "created", "ok"}).
			AddRow(comment.CommentID, comment.RequestID, comment.FindingID, comment.ActorUserID,
				comment.ActorUsername, comment.Body, comment.CreatedAt, true))
	items, err := pg.ListFindingComments(context.Background(), FindingCommentQuery{
		OrgID: assignmentOrgID, FindingID: assignmentFindingID,
	})
	if err != nil || len(items) != 1 || items[0] != comment {
		t.Fatalf("items=%#v err=%v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentAppendsAndReturnsBoundedFact(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`FROM users WHERE id=\$1::uuid AND org_id=\$2::uuid`).
		WithArgs(assignmentActorID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "ok"}).AddRow("alice", true))
	mock.ExpectQuery(`SELECT COALESCE\(assignee_user_id::text,''\)`).
		WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"assignee"}).AddRow(assignmentActorID))
	mock.ExpectQuery(`INSERT INTO finding_comments`).
		WithArgs(commentRequestID, assignmentOrgID, assignmentActorID, assignmentFindingID, comment.Body).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created"}).AddRow("7", comment.CreatedAt))
	mock.ExpectCommit()
	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err != nil || !result.Inserted || result.Comment != comment {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentNotifiesDifferentCurrentAssigneeAtomically(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`FROM users WHERE id=\$1::uuid AND org_id=\$2::uuid`).
		WithArgs(assignmentActorID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "ok"}).AddRow("alice", true))
	mock.ExpectQuery(`SELECT COALESCE\(assignee_user_id::text,''\)`).
		WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"assignee"}).AddRow(assignmentUserID))
	mock.ExpectQuery(`INSERT INTO finding_comments`).
		WithArgs(commentRequestID, assignmentOrgID, assignmentActorID, assignmentFindingID, comment.Body).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created"}).AddRow("7", comment.CreatedAt))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT COALESCE.*user_notification_preferences`).
		WithArgs(assignmentOrgID, assignmentUserID, NotificationKindCommentAdded).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, "7").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err != nil || !result.Inserted || result.Comment != comment {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentDoesNotNotifyUnassignedFinding(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`FROM users WHERE id=\$1::uuid AND org_id=\$2::uuid`).
		WithArgs(assignmentActorID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "ok"}).AddRow("alice", true))
	mock.ExpectQuery(`SELECT COALESCE\(assignee_user_id::text,''\)`).
		WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"assignee"}).AddRow(""))
	mock.ExpectQuery(`INSERT INTO finding_comments`).
		WithArgs(commentRequestID, assignmentOrgID, assignmentActorID, assignmentFindingID, comment.Body).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created"}).AddRow("7", comment.CreatedAt))
	mock.ExpectCommit()

	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err != nil || !result.Inserted || result.Comment != comment {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentNotificationFailureRollsBackComment(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`FROM users WHERE id=\$1::uuid AND org_id=\$2::uuid`).
		WithArgs(assignmentActorID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "ok"}).AddRow("alice", true))
	mock.ExpectQuery(`SELECT COALESCE\(assignee_user_id::text,''\)`).
		WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"assignee"}).AddRow(assignmentUserID))
	mock.ExpectQuery(`INSERT INTO finding_comments`).
		WithArgs(commentRequestID, assignmentOrgID, assignmentActorID, assignmentFindingID, comment.Body).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created"}).AddRow("7", comment.CreatedAt))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT COALESCE.*user_notification_preferences`).
		WithArgs(assignmentOrgID, assignmentUserID, NotificationKindCommentAdded).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(true))
	mock.ExpectExec(`INSERT INTO user_notifications`).
		WithArgs(assignmentOrgID, assignmentUserID, assignmentFindingID, "7").
		WillReturnError(errors.New("notification unavailable"))
	mock.ExpectRollback()

	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err == nil || result != (FindingCommentWriteResult{}) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentCommitsWithoutNotificationWhenMuted(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`FROM users WHERE id=\$1::uuid AND org_id=\$2::uuid`).
		WithArgs(assignmentActorID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"username", "ok"}).AddRow("alice", true))
	mock.ExpectQuery(`SELECT COALESCE\(assignee_user_id::text,''\)`).
		WithArgs(assignmentFindingID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"assignee"}).AddRow(assignmentUserID))
	mock.ExpectQuery(`INSERT INTO finding_comments`).
		WithArgs(commentRequestID, assignmentOrgID, assignmentActorID, assignmentFindingID, comment.Body).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created"}).AddRow("7", comment.CreatedAt))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(assignmentUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT COALESCE.*user_notification_preferences`).
		WithArgs(assignmentOrgID, assignmentUserID, NotificationKindCommentAdded).
		WillReturnRows(pgxmock.NewRows([]string{"enabled"}).AddRow(false))
	mock.ExpectCommit()

	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err != nil || !result.Inserted || result.Comment != comment {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFindingCommentReplayConvergesBeforeActorReauthorization(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "request", "finding", "user", "username", "body", "created", "ok"}).
			AddRow(comment.CommentID, comment.RequestID, comment.FindingID, comment.ActorUserID,
				comment.ActorUsername, comment.Body, comment.CreatedAt, true))
	mock.ExpectCommit()
	result, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: comment.Body,
	})
	if err != nil || result.Inserted || result.Comment != comment {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestCreateFindingCommentRejectsRequestReuseForDifferentBody(t *testing.T) {
	mock, pg := newMock(t)
	comment := validFindingComment("7")
	mock.ExpectBegin()
	mock.ExpectQuery(`FROM finding_comments fc`).
		WithArgs(assignmentOrgID, commentRequestID, MaxLoginUsernameBytes, MaxFindingCommentBodyBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "request", "finding", "user", "username", "body", "created", "ok"}).
			AddRow(comment.CommentID, comment.RequestID, comment.FindingID, comment.ActorUserID,
				comment.ActorUsername, comment.Body, comment.CreatedAt, true))
	mock.ExpectRollback()
	_, err := pg.CreateFindingComment(context.Background(), FindingCommentCreate{
		OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
		RequestID: commentRequestID, Body: "different",
	})
	if !errors.Is(err, ErrFindingCommentRequestConflict) {
		t.Fatal(err)
	}
}
