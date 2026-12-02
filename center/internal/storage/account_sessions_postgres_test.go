package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

func TestCreateLoginSessionCommitsSessionAndHistoryTogether(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 21, 3, 0, 0, 0, time.UTC)
	in := LoginSessionInput{LoginHistoryInput: LoginHistoryInput{OrgID: testLoginOrgID,
		UserID: testLoginUserID, ExpectedAuthVersion: 7, Method: LoginMethodPassword,
		SessionKind: LoginSessionFull}, SessionID: "33333333-3333-4333-8333-333333333333",
		AccessTTL: time.Hour}
	mock.ExpectBegin()
	mock.ExpectQuery(`UPDATE users SET.*access_session_generation=access_session_generation\+1`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, MaxLoginGeneration).
		WillReturnRows(pgxmock.NewRows([]string{"access_session_generation", "login_history_generation"}).
			AddRow(int64(3), int64(9)))
	mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(now.Add(987 * time.Millisecond)))
	mock.ExpectQuery(`UPDATE users SET last_login_at=\$4`).
		WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, now, int64(3), int64(9)).
		WillReturnRows(pgxmock.NewRows([]string{"last_login_at"}).AddRow(now))
	mock.ExpectQuery(`INSERT INTO user_sessions.*ON CONFLICT \(user_id,slot\) DO UPDATE.*display_name=''`).
		WithArgs(in.UserID, in.OrgID, in.SessionID, int64(3), in.ExpectedAuthVersion,
			in.SessionKind, now, now.Add(in.AccessTTL), AccountSessionCapacity, pgxmock.AnyArg(),
			pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), in.Method).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "user_id", "generation", "session_kind", "auth_method", "display_name", "created_at", "expires_at", "revoked_at", "refresh_ok"}).
			AddRow(in.SessionID, in.OrgID, in.UserID, int64(3), in.SessionKind, in.Method, "", now, now.Add(in.AccessTTL), nil, true))
	mock.ExpectQuery(`INSERT INTO user_login_history`).
		WithArgs(in.UserID, in.OrgID, int64(9), in.Method, in.SessionKind, LoginHistoryCapacity, now).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "generation", "method", "session_kind", "occurred_at"}).
			AddRow(in.OrgID, in.UserID, int64(9), in.Method, in.SessionKind, now))
	mock.ExpectCommit()
	result, err := pg.CreateLoginSession(context.Background(), in)
	if err != nil || result.Session.ID != in.SessionID || result.Session.AuthMethod != in.Method ||
		result.History.Generation != 9 || !result.Session.CreatedAt.Equal(now) {
		t.Fatalf("result=%#v error=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateLoginSessionRejectsInvalidAuthorityBeforeSessionWrites(t *testing.T) {
	for _, authority := range []time.Time{{}, time.Unix(-1, 0).UTC(), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(authority.String(), func(t *testing.T) {
			mock, pg := newMock(t)
			in := LoginSessionInput{LoginHistoryInput: LoginHistoryInput{OrgID: testLoginOrgID,
				UserID: testLoginUserID, ExpectedAuthVersion: 7, Method: LoginMethodPassword,
				SessionKind: LoginSessionFull}, SessionID: "33333333-3333-4333-8333-333333333333",
				AccessTTL: time.Hour}
			mock.ExpectBegin()
			mock.ExpectQuery(`UPDATE users SET.*access_session_generation=access_session_generation\+1`).
				WithArgs(in.OrgID, in.UserID, in.ExpectedAuthVersion, MaxLoginGeneration).
				WillReturnRows(pgxmock.NewRows([]string{"access_session_generation", "login_history_generation"}).
					AddRow(int64(3), int64(9)))
			mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
				WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(authority))
			mock.ExpectRollback()
			result, err := pg.CreateLoginSession(context.Background(), in)
			if !errors.Is(err, ErrInvalidAccountSession) || result != (LoginSessionResult{}) {
				t.Fatalf("result=%#v error=%v", result, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSetOwnSessionDisplayNameIsScopedAndBounded(t *testing.T) {
	mock, pg := newMock(t)
	id := "33333333-3333-4333-8333-333333333333"
	mock.ExpectQuery(`UPDATE user_sessions SET display_name=\$4`).
		WithArgs(testLoginOrgID, testLoginUserID, id, "值班终端").
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(id))
	if err := pg.SetOwnSessionDisplayName(context.Background(), testLoginOrgID, testLoginUserID,
		id, "值班终端"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{" leading", "bad\nname", string([]byte{0xff}), "\u202eright"} {
		if err := pg.SetOwnSessionDisplayName(context.Background(), testLoginOrgID, testLoginUserID,
			id, name); !errors.Is(err, ErrInvalidAccountSession) {
			t.Fatalf("name=%q error=%v", name, err)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListOwnSessionsBoundsDisplayNameBeforeReturningPage(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 21, 8, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`CASE WHEN auth_method IN .*password_recovery.* THEN auth_method ELSE '' END`).
		WithArgs(testLoginOrgID, testLoginUserID, 2, MaxAccountSessionDisplayNameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "user_id", "generation",
			"session_kind", "auth_method", "display_name", "created_at", "expires_at", "revoked_at", "fields_ok"}).
			AddRow("33333333-3333-4333-8333-333333333333", testLoginOrgID, testLoginUserID,
				int64(2), LoginSessionFull, LoginMethodPasswordTOTP, "", now, now.Add(time.Hour), nil, true).
			AddRow("44444444-4444-4444-8444-444444444444", testLoginOrgID, testLoginUserID,
				int64(1), LoginSessionFull, "", "", now.Add(-time.Minute), now.Add(time.Hour), nil, false))
	values, err := pg.ListOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, 2)
	if !errors.Is(err, ErrInvalidAccountSession) || values != nil {
		t.Fatalf("values=%#v error=%v", values, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// TestListOwnSessionsFiltersStaleAuthorizationVersion 锁定 M4.487a 的 SQL 契约：
// 清单除未撤销/未过期外，还须要求槽位 auth_version 等于用户当前 auth_version，
// 与 VerifySession/refresh 轮换的版本条件一致。真实语义由 postgresintegration 证明。
func TestListOwnSessionsFiltersStaleAuthorizationVersion(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 10, 12, 8, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`FROM user_sessions WHERE org_id=\$1::uuid AND user_id=\$2::uuid\s+`+
		`AND revoked_at IS NULL AND COALESCE\(refresh_expires_at,expires_at\)>now\(\)\s+`+
		`AND EXISTS \(SELECT 1 FROM users u WHERE u\.id=user_sessions\.user_id\s+`+
		`AND u\.org_id=user_sessions\.org_id AND u\.auth_version=user_sessions\.auth_version\)\s+`+
		`ORDER BY generation DESC LIMIT \$3`).
		WithArgs(testLoginOrgID, testLoginUserID, MaxAccountSessionLimit, MaxAccountSessionDisplayNameBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "user_id", "generation",
			"session_kind", "auth_method", "display_name", "created_at", "expires_at", "revoked_at", "fields_ok"}).
			AddRow("33333333-3333-4333-8333-333333333333", testLoginOrgID, testLoginUserID,
				int64(5), LoginSessionFull, LoginMethodPassword, "", now, now.Add(time.Hour), nil, true))
	values, err := pg.ListOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, MaxAccountSessionLimit)
	if err != nil || len(values) != 1 || values[0].Generation != 5 {
		t.Fatalf("values=%#v error=%v", values, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeOwnSessionIsScopedAndIdempotent(t *testing.T) {
	mock, pg := newMock(t)
	id := "33333333-3333-4333-8333-333333333333"
	mock.ExpectQuery(`UPDATE user_sessions SET revoked_at=COALESCE`).
		WithArgs(testLoginOrgID, testLoginUserID, id).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(id))
	if err := pg.RevokeOwnSession(context.Background(), testLoginOrgID, testLoginUserID, id); err != nil {
		t.Fatal(err)
	}
	if err := pg.RevokeOwnSession(context.Background(), testLoginOrgID, testLoginUserID, "bad"); !errors.Is(err, ErrInvalidAccountSession) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeOtherOwnSessionsPreservesCurrentAndIsIdempotent(t *testing.T) {
	mock, pg := newMock(t)
	current := "33333333-3333-4333-8333-333333333333"
	mock.ExpectQuery(`WITH current_session AS \(.*id<>\$3::uuid.*SELECT EXISTS`).
		WithArgs(testLoginOrgID, testLoginUserID, current).
		WillReturnRows(pgxmock.NewRows([]string{"current_ok", "revoked_count"}).AddRow(true, int64(2)))
	if err := pg.RevokeOtherOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, current); err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery(`WITH current_session AS \(.*id<>\$3::uuid.*SELECT EXISTS`).
		WithArgs(testLoginOrgID, testLoginUserID, current).
		WillReturnRows(pgxmock.NewRows([]string{"current_ok", "revoked_count"}).AddRow(true, int64(0)))
	if err := pg.RevokeOtherOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, current); err != nil {
		t.Fatal(err)
	}
	if err := pg.RevokeOtherOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, "bad"); !errors.Is(err, ErrInvalidAccountSession) {
		t.Fatalf("invalid error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeOtherOwnSessionsRejectsMissingCurrentAndImpossibleCount(t *testing.T) {
	current := "33333333-3333-4333-8333-333333333333"
	for _, test := range []struct {
		name  string
		ok    bool
		count int64
		want  error
	}{
		{name: "missing current", ok: false, count: 0, want: ErrNotFound},
		{name: "impossible count", ok: true, count: AccountSessionCapacity, want: ErrInvalidAccountSession},
	} {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`WITH current_session AS \(.*id<>\$3::uuid.*SELECT EXISTS`).
				WithArgs(testLoginOrgID, testLoginUserID, current).
				WillReturnRows(pgxmock.NewRows([]string{"current_ok", "revoked_count"}).AddRow(test.ok, test.count))
			if err := pg.RevokeOtherOwnSessions(context.Background(), testLoginOrgID, testLoginUserID, current); !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRotateRefreshSessionAdvancesExactlyOneGeneration(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 21, 5, 0, 0, 0, time.UTC)
	current := bytes.Repeat([]byte{0x11}, 32)
	successor := bytes.Repeat([]byte{0x22}, 32)
	csrf := bytes.Repeat([]byte{0x33}, 32)
	identity := bytes.Repeat([]byte{0x66}, 32)
	in := RefreshRotationInput{SessionID: "33333333-3333-4333-8333-333333333333",
		PresentedGeneration: 1, PresentedHash: current, SuccessorHash: successor,
		CSRFHash: csrf, KeyIdentity: identity, AccessTTL: 15 * time.Minute}
	refreshExpires := now.Add(24 * time.Hour)
	mock.ExpectBegin()
	mock.ExpectQuery(`sentineledr_refresh_key_identity_is_configured`).WithArgs(identity).
		WillReturnRows(pgxmock.NewRows([]string{"configured"}).AddRow(true))
	mock.ExpectQuery(`FROM user_sessions us JOIN users u.*FOR UPDATE OF us`).WithArgs(in.SessionID).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "role", "auth_version",
			"must_change_password", "is_active", "deleted_at", "session_kind", "session_auth_version", "refresh_generation",
			"refresh_current_hash", "refresh_previous_hash", "refresh_previous_valid_until",
			"refresh_expires_at", "refresh_csrf_hash", "refresh_key_identity", "revoked_at"}).
			AddRow(testLoginOrgID, testLoginUserID, "viewer", int64(7), false, true, nil,
				LoginSessionFull, int64(7), int64(1), current, nil, nil, &refreshExpires, csrf, identity, nil))
	mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(now))
	mock.ExpectExec(`UPDATE user_sessions SET.*refresh_previous_hash=refresh_current_hash`).
		WithArgs(in.SessionID, now.Add(30*time.Second), successor, int64(2),
			now.Add(in.AccessTTL), int64(1), identity).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()
	result, err := pg.RotateRefreshSession(context.Background(), in, 30*time.Second)
	if err != nil || result.Generation != 2 || result.Disposition != RefreshDispositionRotated ||
		!result.IssuedAt.Equal(now) || !result.AccessExpiresAt.Equal(now.Add(in.AccessTTL)) ||
		!result.RefreshExpiresAt.Equal(refreshExpires) {
		t.Fatalf("result=%#v error=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRotateRefreshSessionReplayBoundaryUsesLockedDatabaseTime(t *testing.T) {
	boundary := time.Date(2026, 8, 21, 5, 30, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		authority time.Time
		wantReuse bool
	}{
		{name: "exact boundary replays same successor", authority: boundary},
		{name: "after boundary revokes reused family", authority: boundary.Add(time.Nanosecond), wantReuse: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			presented := bytes.Repeat([]byte{0x44}, 32)
			current := bytes.Repeat([]byte{0x11}, 32)
			csrf := bytes.Repeat([]byte{0x33}, 32)
			identity := bytes.Repeat([]byte{0x66}, 32)
			in := RefreshRotationInput{SessionID: "33333333-3333-4333-8333-333333333333",
				PresentedGeneration: 1, PresentedHash: presented, SuccessorHash: bytes.Repeat([]byte{0x22}, 32),
				CSRFHash: csrf, KeyIdentity: identity, AccessTTL: 15 * time.Minute}
			refreshExpires := boundary.Add(time.Hour)
			mock.ExpectBegin()
			mock.ExpectQuery(`sentineledr_refresh_key_identity_is_configured`).WithArgs(identity).
				WillReturnRows(pgxmock.NewRows([]string{"configured"}).AddRow(true))
			mock.ExpectQuery(`FROM user_sessions us JOIN users u.*FOR UPDATE OF us`).WithArgs(in.SessionID).
				WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "role", "auth_version",
					"must_change_password", "is_active", "deleted_at", "session_kind", "session_auth_version", "refresh_generation",
					"refresh_current_hash", "refresh_previous_hash", "refresh_previous_valid_until",
					"refresh_expires_at", "refresh_csrf_hash", "refresh_key_identity", "revoked_at"}).
					AddRow(testLoginOrgID, testLoginUserID, "viewer", int64(7), false, true, nil,
						LoginSessionFull, int64(7), int64(2), current, presented, &boundary,
						&refreshExpires, csrf, identity, nil))
			mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
				WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(test.authority))
			if test.wantReuse {
				mock.ExpectExec(`UPDATE user_sessions SET revoked_at=COALESCE`).
					WithArgs(in.SessionID, test.authority).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			} else {
				mock.ExpectExec(`UPDATE user_sessions SET expires_at=\$2`).
					WithArgs(in.SessionID, test.authority.Add(in.AccessTTL), int64(2), identity).
					WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			}
			mock.ExpectCommit()
			result, err := pg.RotateRefreshSession(context.Background(), in, 30*time.Second)
			if test.wantReuse {
				if !errors.Is(err, ErrRefreshSessionReuse) || result != (RefreshRotationResult{}) {
					t.Fatalf("result=%#v error=%v", result, err)
				}
			} else if err != nil || result.Disposition != RefreshDispositionReplayed ||
				!result.IssuedAt.Equal(test.authority) || result.Generation != 2 {
				t.Fatalf("result=%#v error=%v", result, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRotateRefreshSessionValidStaleGenerationRevokesFamily(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 21, 6, 0, 0, 0, time.UTC)
	presented := bytes.Repeat([]byte{0x11}, 32)
	current := bytes.Repeat([]byte{0x22}, 32)
	previous := bytes.Repeat([]byte{0x44}, 32)
	csrf := bytes.Repeat([]byte{0x33}, 32)
	identity := bytes.Repeat([]byte{0x66}, 32)
	in := RefreshRotationInput{SessionID: "33333333-3333-4333-8333-333333333333",
		PresentedGeneration: 1, PresentedHash: presented,
		SuccessorHash: bytes.Repeat([]byte{0x55}, 32), CSRFHash: csrf,
		KeyIdentity: identity, AccessTTL: 15 * time.Minute}
	mock.ExpectBegin()
	mock.ExpectQuery(`sentineledr_refresh_key_identity_is_configured`).WithArgs(identity).
		WillReturnRows(pgxmock.NewRows([]string{"configured"}).AddRow(true))
	mock.ExpectQuery(`FROM user_sessions us JOIN users u.*FOR UPDATE OF us`).WithArgs(in.SessionID).
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "role", "auth_version",
			"must_change_password", "is_active", "deleted_at", "session_kind", "session_auth_version", "refresh_generation",
			"refresh_current_hash", "refresh_previous_hash", "refresh_previous_valid_until",
			"refresh_expires_at", "refresh_csrf_hash", "refresh_key_identity", "revoked_at"}).
			AddRow(testLoginOrgID, testLoginUserID, "viewer", int64(7), false, true, nil,
				LoginSessionFull, int64(7), int64(3), current, previous, timePointer(now.Add(time.Second)),
				timePointer(now.Add(time.Hour)), csrf, identity, nil))
	mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(now))
	mock.ExpectExec(`UPDATE user_sessions SET revoked_at=COALESCE`).WithArgs(in.SessionID, now).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()
	_, err := pg.RotateRefreshSession(context.Background(), in, 30*time.Second)
	if !errors.Is(err, ErrRefreshSessionReuse) {
		t.Fatalf("error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestRotateRefreshSessionRejectsInvalidOrExpiredDatabaseTime(t *testing.T) {
	for _, test := range []struct {
		name           string
		authority      time.Time
		refreshExpires time.Time
	}{
		{name: "zero authority", authority: time.Time{}, refreshExpires: time.Date(2026, 8, 22, 0, 0, 0, 0, time.UTC)},
		{name: "expired family", authority: time.Date(2026, 8, 22, 0, 0, 0, 0, time.UTC),
			refreshExpires: time.Date(2026, 8, 21, 23, 59, 59, 0, time.UTC)},
	} {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			current := bytes.Repeat([]byte{0x11}, 32)
			csrf := bytes.Repeat([]byte{0x33}, 32)
			identity := bytes.Repeat([]byte{0x66}, 32)
			in := RefreshRotationInput{SessionID: "33333333-3333-4333-8333-333333333333",
				PresentedGeneration: 1, PresentedHash: current, SuccessorHash: bytes.Repeat([]byte{0x22}, 32),
				CSRFHash: csrf, KeyIdentity: identity, AccessTTL: 15 * time.Minute}
			mock.ExpectBegin()
			mock.ExpectQuery(`sentineledr_refresh_key_identity_is_configured`).WithArgs(identity).
				WillReturnRows(pgxmock.NewRows([]string{"configured"}).AddRow(true))
			mock.ExpectQuery(`FROM user_sessions us JOIN users u.*FOR UPDATE OF us`).WithArgs(in.SessionID).
				WillReturnRows(pgxmock.NewRows([]string{"org_id", "user_id", "role", "auth_version",
					"must_change_password", "is_active", "deleted_at", "session_kind", "session_auth_version", "refresh_generation",
					"refresh_current_hash", "refresh_previous_hash", "refresh_previous_valid_until",
					"refresh_expires_at", "refresh_csrf_hash", "refresh_key_identity", "revoked_at"}).
					AddRow(testLoginOrgID, testLoginUserID, "viewer", int64(7), false, true, nil,
						LoginSessionFull, int64(7), int64(1), current, nil, nil,
						&test.refreshExpires, csrf, identity, nil))
			mock.ExpectQuery(`SELECT statement_timestamp\(\)`).
				WillReturnRows(pgxmock.NewRows([]string{"statement_timestamp"}).AddRow(test.authority))
			mock.ExpectRollback()
			result, err := pg.RotateRefreshSession(context.Background(), in, 30*time.Second)
			if !errors.Is(err, ErrInvalidRefreshSession) || result != (RefreshRotationResult{}) {
				t.Fatalf("result=%#v error=%v", result, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func timePointer(value time.Time) *time.Time { return &value }
