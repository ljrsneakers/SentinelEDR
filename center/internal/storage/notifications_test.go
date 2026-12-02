package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

const notificationFindingID = "33333333-3333-4333-8333-333333333333"

func validNotification(id string) Notification {
	return Notification{ID: id, Kind: NotificationKindAssigned, FindingID: notificationFindingID,
		CreatedAt: time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)}
}

func TestValidateNotifications(t *testing.T) {
	items := []Notification{validNotification("2"), validNotification("1")}
	items[0].Kind = NotificationKindCommentAdded
	if err := ValidateNotifications(items, 2); err != nil {
		t.Fatalf("valid page: %v", err)
	}
	for _, mutate := range []func([]Notification){
		func(v []Notification) { v[1].ID = "2" },
		func(v []Notification) { v[0].Kind = "other" },
		func(v []Notification) { v[0].FindingID = "bad" },
		func(v []Notification) { v[0].CreatedAt = time.Time{} },
		func(v []Notification) { before := v[0].CreatedAt.Add(-time.Second); v[0].ReadAt = &before },
	} {
		bad := append([]Notification(nil), items...)
		mutate(bad)
		if !errors.Is(ValidateNotifications(bad, 2), ErrInvalidNotificationResult) {
			t.Fatalf("bad page accepted: %#v", bad)
		}
	}
}

func TestValidateNotificationUnreadCount(t *testing.T) {
	for _, value := range []NotificationUnreadCount{{Unread: 0}, {Unread: 99}, {Unread: 100}, {Unread: MaxNotificationUnread}} {
		if err := ValidateNotificationUnreadCount(value); err != nil {
			t.Fatalf("ValidateNotificationUnreadCount(%d) = %v", value.Unread, err)
		}
	}
	for _, value := range []NotificationUnreadCount{{Unread: -1}, {Unread: MaxNotificationUnread + 1}} {
		if !errors.Is(ValidateNotificationUnreadCount(value), ErrInvalidNotificationUnreadCount) {
			t.Fatalf("invalid unread count accepted: %d", value.Unread)
		}
	}
}

func TestValidateNotificationReadThroughResult(t *testing.T) {
	for _, value := range []NotificationReadThroughResult{
		{ThroughID: "1", Marked: "0"},
		{ThroughID: "9223372036854775807", Marked: "9007199254740991"},
	} {
		if err := ValidateNotificationReadThroughResult(value); err != nil {
			t.Fatalf("valid result %#v: %v", value, err)
		}
	}
	for _, value := range []NotificationReadThroughResult{
		{ThroughID: "01", Marked: "0"},
		{ThroughID: "1", Marked: "-1"},
		{ThroughID: "1", Marked: "9007199254740992"},
	} {
		if !errors.Is(ValidateNotificationReadThroughResult(value), ErrInvalidNotificationResult) {
			t.Fatalf("invalid result accepted: %#v", value)
		}
	}
}

func TestListAndMarkNotifications(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery("SELECT id::text.*FROM user_notifications.*recipient_user_id=\\$2::uuid.*ORDER BY id DESC").
		WithArgs(workloadOrgID, workloadUserID, int64(0), 3).
		WillReturnRows(pgxmock.NewRows([]string{"id", "kind", "finding_id", "created_at", "read_at", "fields_ok"}).
			AddRow("2", "assigned", notificationFindingID, created, nil, true).
			AddRow("1", "assigned", notificationFindingID, created.Add(-time.Minute), created, true))
	items, err := pg.ListNotifications(context.Background(), NotificationQuery{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID, Limit: 2,
	})
	if err != nil || len(items) != 2 || items[0].ID != "2" {
		t.Fatalf("ListNotifications() = %#v, %v", items, err)
	}
	mock.ExpectQuery("UPDATE user_notifications.*read_at=COALESCE.*recipient_user_id=\\$3::uuid.*RETURNING").
		WithArgs(int64(2), workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "kind", "finding_id", "created_at", "read_at", "fields_ok"}).
			AddRow("2", "assigned", notificationFindingID, created, created.Add(time.Minute), true))
	item, err := pg.MarkNotificationRead(context.Background(), NotificationRead{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID, NotificationID: 2,
	})
	if err != nil || item.ReadAt == nil || item.ID != "2" {
		t.Fatalf("MarkNotificationRead() = %#v, %v", item, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestListNotificationsHasMoreReturnsTrimmedPageNotError(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	// Limit 2 => SQL LIMIT 3 (limit+1)。DB 满额返回 3 行,证明还有下一页。
	// store 必须裁剪到 2 行并成功返回,而非把多出的合法哨兵行误判成"超出上限"而 500。
	mock.ExpectQuery("SELECT id::text.*FROM user_notifications.*recipient_user_id=\\$2::uuid.*ORDER BY id DESC").
		WithArgs(workloadOrgID, workloadUserID, int64(0), 3).
		WillReturnRows(pgxmock.NewRows([]string{"id", "kind", "finding_id", "created_at", "read_at", "fields_ok"}).
			AddRow("3", "assigned", notificationFindingID, created, nil, true).
			AddRow("2", "assigned", notificationFindingID, created.Add(-time.Minute), nil, true).
			AddRow("1", "assigned", notificationFindingID, created.Add(-2*time.Minute), created, true))
	items, err := pg.ListNotifications(context.Background(), NotificationQuery{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID, Limit: 2,
	})
	if err != nil {
		t.Fatalf("ListNotifications() error = %v, want nil (超过一页不得 500)", err)
	}
	if len(items) != 2 || items[0].ID != "3" || items[1].ID != "2" {
		t.Fatalf("ListNotifications() = %#v, want first two rows [3,2]", items)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestGetNotificationUnreadCount(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT COUNT\\(id\\).*FROM user_notifications.*read_at IS NULL").
		WithArgs(workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(int64(17)))
	value, err := pg.GetNotificationUnreadCount(context.Background(), workloadOrgID, workloadUserID)
	if err != nil || value.Unread != 17 {
		t.Fatalf("GetNotificationUnreadCount() = %#v, %v", value, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestMarkNotificationsReadThroughLocksVerifiesAndCommits(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(workloadUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT EXISTS \(.*FROM user_notifications`).
		WithArgs(int64(17), workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectExec(`UPDATE user_notifications.*statement_timestamp\(\).*id<=\$3::bigint.*read_at IS NULL`).
		WithArgs(workloadOrgID, workloadUserID, int64(17)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 9))
	mock.ExpectCommit()

	result, err := pg.MarkNotificationsReadThrough(context.Background(), NotificationReadThrough{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID, ThroughID: 17,
	})
	if err != nil || result != (NotificationReadThroughResult{ThroughID: "17", Marked: "9"}) {
		t.Fatalf("MarkNotificationsReadThrough() = %#v, %v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestMarkNotificationsReadThroughHidesForeignWatermark(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(workloadUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT EXISTS \(.*FROM user_notifications`).
		WithArgs(int64(17), workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectRollback()

	result, err := pg.MarkNotificationsReadThrough(context.Background(), NotificationReadThrough{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID, ThroughID: 17,
	})
	if !errors.Is(err, ErrNotFound) || result != (NotificationReadThroughResult{}) {
		t.Fatalf("MarkNotificationsReadThrough() = %#v, %v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestLockNotificationRecipientsSortsAndDeduplicates(t *testing.T) {
	mock, pg := newMock(t)
	const recipientA = "40000000-0000-4000-8000-000000000001"
	const recipientB = "40000000-0000-4000-8000-000000000002"
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(recipientA).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(recipientB).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectRollback()

	tx, err := pg.pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := lockNotificationRecipients(context.Background(), tx,
		[]string{recipientB, recipientA, recipientB}); err != nil {
		t.Fatalf("lockNotificationRecipients() = %v", err)
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestNotificationsRejectInvalidIdentityBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	if got, err := pg.ListNotifications(context.Background(), NotificationQuery{OrgID: "bad", RecipientUserID: workloadUserID}); got != nil || !errors.Is(err, ErrInvalidNotificationResult) {
		t.Fatalf("list = %#v, %v", got, err)
	}
	if got, err := pg.MarkNotificationRead(context.Background(), NotificationRead{OrgID: workloadOrgID, RecipientUserID: "bad", NotificationID: 1}); got != (Notification{}) || !errors.Is(err, ErrInvalidNotificationResult) {
		t.Fatalf("mark = %#v, %v", got, err)
	}
	if got, err := pg.MarkNotificationsReadThrough(context.Background(), NotificationReadThrough{OrgID: workloadOrgID, RecipientUserID: "bad", ThroughID: 1}); got != (NotificationReadThroughResult{}) || !errors.Is(err, ErrInvalidNotificationResult) {
		t.Fatalf("mark through = %#v, %v", got, err)
	}
	if got, err := pg.GetNotificationUnreadCount(context.Background(), workloadOrgID, "bad"); got != (NotificationUnreadCount{}) || !errors.Is(err, ErrInvalidNotificationUnreadCount) {
		t.Fatalf("count = %#v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected SQL: %v", err)
	}
}

func TestGetNotificationPreferencesDefaultsWhenMissing(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`SELECT status_changed_enabled,comment_added_enabled,version`).
		WithArgs(workloadOrgID, workloadUserID).WillReturnError(pgx.ErrNoRows)
	got, err := pg.GetNotificationPreferences(context.Background(), workloadOrgID, workloadUserID)
	if err != nil || got != DefaultNotificationPreferences() {
		t.Fatalf("GetNotificationPreferences() = %#v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateNotificationPreferencesInsertsAndCommits(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(workloadUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT status_changed_enabled,comment_added_enabled,version`).
		WithArgs(workloadOrgID, workloadUserID).WillReturnError(pgx.ErrNoRows)
	mock.ExpectExec(`INSERT INTO user_notification_preferences`).
		WithArgs(workloadOrgID, workloadUserID, false, true, int64(1)).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	got, err := pg.UpdateNotificationPreferences(context.Background(), NotificationPreferencesUpdate{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID,
		StatusChanged: false, CommentAdded: true, ExpectedVersion: 0,
	})
	if err != nil || got != (NotificationPreferences{Assigned: true, CommentAdded: true, Version: 1}) {
		t.Fatalf("UpdateNotificationPreferences() = %#v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateNotificationPreferencesResponseLossReplayIsNoOp(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(workloadUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT status_changed_enabled,comment_added_enabled,version`).
		WithArgs(workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"status", "comment", "version"}).AddRow(false, true, int64(1)))
	mock.ExpectCommit()

	got, err := pg.UpdateNotificationPreferences(context.Background(), NotificationPreferencesUpdate{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID,
		StatusChanged: false, CommentAdded: true, ExpectedVersion: 0,
	})
	if err != nil || got.Version != 1 || got.StatusChanged || !got.CommentAdded {
		t.Fatalf("UpdateNotificationPreferences() = %#v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateNotificationPreferencesRejectsStaleDifferentTarget(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec(`pg_advisory_xact_lock`).WithArgs(workloadUserID).
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectQuery(`SELECT status_changed_enabled,comment_added_enabled,version`).
		WithArgs(workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"status", "comment", "version"}).AddRow(false, true, int64(2)))
	mock.ExpectRollback()

	_, err := pg.UpdateNotificationPreferences(context.Background(), NotificationPreferencesUpdate{
		OrgID: workloadOrgID, RecipientUserID: workloadUserID,
		StatusChanged: true, CommentAdded: true, ExpectedVersion: 1,
	})
	if !errors.Is(err, ErrNotificationPreferencesConflict) {
		t.Fatalf("error = %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
