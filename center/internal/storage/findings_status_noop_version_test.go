package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

// M4.506a / D-45：目标状态已成立时，expected 只能小于等于当前版本（响应丢失重放或同值
// 重试）；更大的 expected 不可能来自真实观察，必须在任何提交前按版本冲突拒绝。修复前该
// 分支直接提交并返回当前版本，API 复验“结果版本不得小于 expected”后得 500。

func TestUpdateFindingStatusDesiredStateRejectsForgedFutureVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expected int64
		conflict bool
	}{
		{name: "stale replay", expected: 1},
		{name: "same version", expected: 4},
		{name: "forged future", expected: 5, conflict: true},
		{name: "forged far future", expected: MaxFindingVersion - 1, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			update := findingStatusUpdate()
			update.ExpectedVersion = tc.expected
			mock.ExpectBegin()
			mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
				WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
			mock.ExpectQuery("FROM findings").WithArgs(update.FindingID, update.OrgID).
				WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
					AddRow(update.FindingID, "investigating", int64(4), findingStatusAssignee))
			if tc.conflict {
				mock.ExpectRollback()
			} else {
				mock.ExpectCommit()
			}

			got, err := pg.UpdateFindingStatus(context.Background(), update)
			if tc.conflict {
				if !errors.Is(err, ErrFindingStatusVersionConflict) || got != (FindingStatusResult{}) {
					t.Fatalf("got=%#v err=%v, want version conflict", got, err)
				}
			} else if err != nil || got != (FindingStatusResult{ID: update.FindingID, Status: "investigating", Version: 4}) {
				t.Fatalf("got=%#v err=%v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBatchUpdateFindingStatusForgedNoOpVersionRollsBackBeforeWrites(t *testing.T) {
	mock, pg := newMock(t)
	update := findingStatusBatchUpdate()
	// 请求顺序为 B（已是 resolved，伪造 expected 8 > 当前 7）然后 A（真实变更）。
	update.Items[0].ExpectedVersion = 8
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT EXISTS").WithArgs(update.ActorUserID, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFinding, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFinding, "open", int64(1), findingStatusAssignee))
	mock.ExpectQuery("FROM findings").WithArgs(findingStatusFindingB, update.OrgID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "status", "version", "assignee"}).
			AddRow(findingStatusFindingB, "resolved", int64(7), findingStatusAssigneeB))
	// 没有收件人锁、UPDATE、审计或通知：整批在第一次写入前回滚。
	mock.ExpectRollback()

	got, err := pg.BatchUpdateFindingStatus(context.Background(), update)
	if !errors.Is(err, ErrFindingStatusVersionConflict) || got.Count != 0 || got.Items != nil {
		t.Fatalf("got=%#v err=%v, want whole-batch version conflict", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
