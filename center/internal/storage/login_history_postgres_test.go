package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

func TestRecordSuccessfulLoginValidatesBeforeTransaction(t *testing.T) {
	mock, pg := newMock(t)
	_, err := pg.RecordSuccessfulLogin(context.Background(), LoginHistoryInput{
		OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 1,
		Method: "totp", SessionKind: LoginSessionFull,
	})
	if !errors.Is(err, ErrInvalidLoginHistory) {
		t.Fatalf("error=%v, want ErrInvalidLoginHistory", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRecordSuccessfulLoginAdvancesRingAndReturnsFrozenFact(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)
	in := LoginHistoryInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 7,
		Method: LoginMethodPasswordTOTP, SessionKind: LoginSessionFull}
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users.*login_history_generation=login_history_generation\+1`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, MaxLoginGeneration).
		WillReturnRows(pgxmock.NewRows([]string{"login_history_generation", "last_login_at"}).
			AddRow(int64(101), now))
	mock.ExpectQuery(`INSERT INTO user_login_history.*ON CONFLICT \(user_id,slot\) DO UPDATE`).
		WithArgs(in.UserID, in.OrgID, int64(101), in.Method, in.SessionKind, LoginHistoryCapacity, now).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "generation", "method", "session_kind", "occurred_at"}).
			AddRow(in.OrgID, in.UserID, int64(101), in.Method, in.SessionKind, now))
	mock.ExpectCommit()
	got, err := pg.RecordSuccessfulLogin(context.Background(), in)
	if err != nil || got.Generation != 101 || got.Method != in.Method || got.OccurredAt != now {
		t.Fatalf("entry=%#v error=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRecordSuccessfulLoginRejectsStaleAccount(t *testing.T) {
	mock, pg := newMock(t)
	in := LoginHistoryInput{OrgID: testLoginOrgID, UserID: testLoginUserID, ExpectedAuthVersion: 7,
		Method: LoginMethodPassword, SessionKind: LoginSessionFull}
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users.*login_history_generation`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, MaxLoginGeneration).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()
	if _, err := pg.RecordSuccessfulLogin(context.Background(), in); !errors.Is(err, ErrLoginHistoryConflict) {
		t.Fatalf("error=%v, want ErrLoginHistoryConflict", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListOwnLoginHistoryValidatesOrderAndLimitProbe(t *testing.T) {
	now := time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)
	for _, tt := range []struct {
		name    string
		rows    *pgxmock.Rows
		wantErr bool
	}{
		{name: "ordered", rows: pgxmock.NewRows([]string{"org_id", "user_id", "generation", "method", "session_kind", "occurred_at", "fields_ok"}).
			AddRow(testLoginOrgID, testLoginUserID, int64(9), LoginMethodPasswordRecovery, LoginSessionFull, now, true).
			AddRow(testLoginOrgID, testLoginUserID, int64(8), LoginMethodPassword, LoginSessionPasswordChange, now.Add(-time.Minute), true)},
		{name: "duplicate", wantErr: true, rows: pgxmock.NewRows([]string{"org_id", "user_id", "generation", "method", "session_kind", "occurred_at", "fields_ok"}).
			AddRow(testLoginOrgID, testLoginUserID, int64(9), LoginMethodPassword, LoginSessionFull, now, true).
			AddRow(testLoginOrgID, testLoginUserID, int64(9), LoginMethodPassword, LoginSessionFull, now, true)},
		{name: "limit probe", wantErr: true, rows: pgxmock.NewRows([]string{"org_id", "user_id", "generation", "method", "session_kind", "occurred_at", "fields_ok"}).
			AddRow(testLoginOrgID, testLoginUserID, int64(9), LoginMethodPassword, LoginSessionFull, now, true).
			AddRow(testLoginOrgID, testLoginUserID, int64(8), LoginMethodPassword, LoginSessionFull, now, true).
			AddRow(testLoginOrgID, testLoginUserID, int64(7), LoginMethodPassword, LoginSessionFull, now, true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`FROM user_login_history.*ORDER BY generation DESC`).
				WithArgs(testLoginOrgID, testLoginUserID, int64(0), 2).WillReturnRows(tt.rows)
			got, err := pg.ListOwnLoginHistory(context.Background(), testLoginOrgID, testLoginUserID, 0, 2)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidLoginHistory) || got != nil {
					t.Fatalf("entries=%#v error=%v", got, err)
				}
			} else if err != nil || len(got) != 2 {
				t.Fatalf("entries=%#v error=%v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
