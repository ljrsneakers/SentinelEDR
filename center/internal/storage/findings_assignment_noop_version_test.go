package storage

import (
	"context"
	"errors"
	"testing"

	pgxmock "github.com/pashagolub/pgxmock/v4"
)

// M4.506a / D-45：负责人已是目标值时，expected_assignment_version 只能小于等于当前版本；
// 更大的 expected 必须在任何提交前按版本冲突拒绝，否则 API 复验会把它误报为 500。

func TestUpdateFindingAssignmentNoOpRejectsForgedFutureVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expected int64
		conflict bool
	}{
		{name: "stale replay", expected: 1},
		{name: "same version", expected: 2},
		{name: "forged future", expected: 3, conflict: true},
		{name: "forged far future", expected: MaxFindingVersion - 1, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT EXISTS \(`).
				WithArgs(assignmentActorID, assignmentOrgID).
				WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
			mock.ExpectQuery(findingAssignmentLockPattern).
				WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
				WillReturnRows(assignmentRows(assignmentFindingID, assignmentUserID, "alice", true, 2))
			if tc.conflict {
				mock.ExpectRollback()
			} else {
				mock.ExpectCommit()
			}

			got, err := pg.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
				OrgID: assignmentOrgID, ActorUserID: assignmentActorID, FindingID: assignmentFindingID,
				AssigneeUserID: assignmentUserID, ExpectedAssignmentVersion: tc.expected,
			})
			if tc.conflict {
				if !errors.Is(err, ErrFindingAssignmentVersionConflict) || got != (FindingAssignment{}) {
					t.Fatalf("got=%#v err=%v, want version conflict", got, err)
				}
			} else if err != nil || got != validFindingAssignment() {
				t.Fatalf("got=%#v err=%v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBatchUpdateFindingAssignmentForgedNoOpVersionRollsBackBeforeWrites(t *testing.T) {
	mock, pg := newMock(t)
	update := findingAssignmentBatchUpdate()
	// 请求顺序为 finding2（已分配给目标，伪造 expected 6 > 当前 5）然后 finding1（真实变更）。
	update.Items[0].ExpectedAssignmentVersion = 6
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT EXISTS \(`).
		WithArgs(assignmentActorID, assignmentOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID, "", "", false, 1))
	mock.ExpectQuery(findingAssignmentLockPattern).
		WithArgs(assignmentFindingID2, assignmentOrgID, MaxLoginUsernameBytes).
		WillReturnRows(assignmentRows(assignmentFindingID2, assignmentUserID, "alice", true, 5))
	// 没有目标用户查询、UPDATE、审计或通知：整批在第一次写入前回滚。
	mock.ExpectRollback()

	got, err := pg.BatchUpdateFindingAssignment(context.Background(), update)
	if !errors.Is(err, ErrFindingAssignmentVersionConflict) || got.Count != 0 || got.Items != nil {
		t.Fatalf("got=%#v err=%v, want whole-batch version conflict", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
