package storage

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

func TestAlertDeliveryHistoryPostgresStateTransitions(t *testing.T) {
	mock, store := newMock(t)
	attempt := validAlertDeliveryAttempt()
	mock.ExpectQuery("INSERT INTO alert_delivery_attempts").
		WithArgs(attempt.ID, attempt.OrgID, attempt.FindingID, attempt.Kind).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(attempt.ID))
	if err := store.StartAlertDelivery(context.Background(), attempt); err != nil {
		t.Fatalf("StartAlertDelivery: %v", err)
	}

	mock.ExpectQuery("INSERT INTO alert_delivery_attempts").
		WithArgs(attempt.ID, attempt.OrgID, attempt.FindingID, attempt.Kind, AlertDeliveryAccepted).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(attempt.ID))
	if err := store.CompleteAlertDelivery(context.Background(), AlertDeliveryCompletion{
		AlertDeliveryAttempt: attempt, Status: AlertDeliveryAccepted,
	}); err != nil {
		t.Fatalf("CompleteAlertDelivery: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAlertDeliveryHistoryPostgresRejectsMissingLineageOrConflict(t *testing.T) {
	for _, complete := range []bool{false, true} {
		mock, store := newMock(t)
		attempt := validAlertDeliveryAttempt()
		args := []any{attempt.ID, attempt.OrgID, attempt.FindingID, attempt.Kind}
		if complete {
			args = append(args, AlertDeliveryUnknown)
		}
		mock.ExpectQuery("INSERT INTO alert_delivery_attempts").WithArgs(args...).
			WillReturnError(pgx.ErrNoRows)
		// M4.495a：首写零行后由本组织内的重放判定确认；谱系不成立或身份冲突时同样零行。
		mock.ExpectQuery(alertDeliveryReplayQuery(complete)).WithArgs(args...).
			WillReturnError(pgx.ErrNoRows)
		var err error
		if complete {
			err = store.CompleteAlertDelivery(context.Background(), AlertDeliveryCompletion{
				AlertDeliveryAttempt: attempt, Status: AlertDeliveryUnknown,
			})
		} else {
			err = store.StartAlertDelivery(context.Background(), attempt)
		}
		if !errors.Is(err, ErrInvalidAlertDeliveryHistory) {
			t.Fatalf("complete=%v error=%v", complete, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	}
}

func TestListAlertDeliveryHistoryPostgresUsesStableTenantCursor(t *testing.T) {
	mock, store := newMock(t)
	attempted := time.Date(2026, 8, 26, 9, 0, 0, 0, time.UTC)
	before := attempted.Add(time.Minute)
	mock.ExpectQuery("SELECT a.id::text,a.finding_id::text,a.kind,").
		WithArgs(DefaultOrgID, AlertChannelTelegram, AlertDeliveryUnknown, before,
			testAlertDeliveryID2, 1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "finding_id", "kind", "status", "attempted_at", "completed_at",
			"source_attempt_id", "retry_available", "retry_payload_until",
		}).AddRow(testAlertDeliveryID1, testAlertFindingID, AlertChannelTelegram,
			AlertDeliveryUnknown, attempted, nil, "", false, nil))
	items, err := store.ListAlertDeliveryHistory(context.Background(), AlertDeliveryHistoryQuery{
		OrgID: DefaultOrgID, Kind: AlertChannelTelegram, Status: AlertDeliveryUnknown,
		Limit: 1, Before: before, BeforeID: testAlertDeliveryID2,
	})
	if err != nil {
		t.Fatalf("ListAlertDeliveryHistory: %v", err)
	}
	if len(items) != 1 || items[0].ID != testAlertDeliveryID1 || items[0].CompletedAt != nil ||
		items[0].RetryAvailable || items[0].RetryPayloadUntil != nil {
		t.Fatalf("items=%+v", items)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAlertDeliveryHistoryPostgresRejectsInvalidInputBeforeSQL(t *testing.T) {
	mock, store := newMock(t)
	attempt := validAlertDeliveryAttempt()
	attempt.Kind = "sms"
	if err := store.StartAlertDelivery(context.Background(), attempt); !errors.Is(err, ErrInvalidAlertDeliveryHistory) {
		t.Fatalf("StartAlertDelivery error=%v", err)
	}
	if _, err := store.ListAlertDeliveryHistory(context.Background(), AlertDeliveryHistoryQuery{
		OrgID: DefaultOrgID, BeforeID: testAlertDeliveryID1,
	}); !errors.Is(err, ErrInvalidAlertDeliveryHistory) {
		t.Fatalf("ListAlertDeliveryHistory error=%v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected SQL: %v", err)
	}
}

// alertDeliveryReplayQuery 返回首写零行后第二条语句的 pgxmock 匹配式。
func alertDeliveryReplayQuery(complete bool) string {
	if complete {
		return `UPDATE alert_delivery_attempts AS a SET`
	}
	return `SELECT a\.id::text FROM alert_delivery_attempts a`
}

// TestAlertDeliveryHistoryPostgresReplayOutcomes 锁定 M4.495a 的两段式语义：首写零行后
// 只有本组织内同一身份的重放判定返回自己的 id 才算成功；零行或错位 id 失败关闭，
// 数据库错误保持可诊断包装而不冒充 ErrInvalidAlertDeliveryHistory；首写本身报错时
// 绝不继续执行第二条语句。
func TestAlertDeliveryHistoryPostgresReplayOutcomes(t *testing.T) {
	timeout := &pgconn.PgError{Code: "57014"}
	cases := []struct {
		name      string
		insertErr error
		replayRow string // 非空表示重放语句返回该 id
		replayErr error
		check     func(error) bool
	}{
		{name: "exact-replay", insertErr: pgx.ErrNoRows, replayRow: testAlertDeliveryID1,
			check: func(err error) bool { return err == nil }},
		{name: "foreign-identity", insertErr: pgx.ErrNoRows, replayRow: testAlertDeliveryID2,
			check: func(err error) bool { return errors.Is(err, ErrInvalidAlertDeliveryHistory) }},
		{name: "replay-db-error", insertErr: pgx.ErrNoRows, replayErr: timeout,
			check: func(err error) bool {
				var pgErr *pgconn.PgError
				return errors.As(err, &pgErr) && pgErr.Code == "57014" &&
					!errors.Is(err, ErrInvalidAlertDeliveryHistory)
			}},
		{name: "insert-db-error", insertErr: timeout,
			check: func(err error) bool {
				var pgErr *pgconn.PgError
				return errors.As(err, &pgErr) && pgErr.Code == "57014" &&
					!errors.Is(err, ErrInvalidAlertDeliveryHistory)
			}},
	}
	for _, tc := range cases {
		for _, complete := range []bool{false, true} {
			mock, store := newMock(t)
			attempt := validAlertDeliveryAttempt()
			args := []any{attempt.ID, attempt.OrgID, attempt.FindingID, attempt.Kind}
			if complete {
				args = append(args, AlertDeliveryAccepted)
			}
			mock.ExpectQuery("INSERT INTO alert_delivery_attempts").WithArgs(args...).WillReturnError(tc.insertErr)
			if errors.Is(tc.insertErr, pgx.ErrNoRows) {
				replay := mock.ExpectQuery(alertDeliveryReplayQuery(complete)).WithArgs(args...)
				if tc.replayRow != "" {
					replay.WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(tc.replayRow))
				} else {
					replay.WillReturnError(tc.replayErr)
				}
			}
			var err error
			if complete {
				err = store.CompleteAlertDelivery(context.Background(), AlertDeliveryCompletion{
					AlertDeliveryAttempt: attempt, Status: AlertDeliveryAccepted,
				})
			} else {
				err = store.StartAlertDelivery(context.Background(), attempt)
			}
			if !tc.check(err) {
				t.Fatalf("%s complete=%v error=%v", tc.name, complete, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("%s complete=%v unmet expectations: %v", tc.name, complete, err)
			}
		}
	}
}

// TestAlertDeliveryHistoryWriteSQLArbitratesEveryUniqueConstraint 锁定 M4.495a 的冲突仲裁：
// alert_delivery_attempts 同时有主键与 (id,org_id) 唯一约束，首写必须使用不带冲突目标的
// ON CONFLICT DO NOTHING 让二者都成为仲裁者，禁止退回只仲裁其一的 (id)/ON CONSTRAINT 形态
// 或会写空版本的 DO UPDATE；重放判定必须同时绑定 id、组织、Finding、kind 与谱系。
func TestAlertDeliveryHistoryWriteSQLArbitratesEveryUniqueConstraint(t *testing.T) {
	compact := func(sql string) string { return strings.Join(strings.Fields(sql), " ") }
	targeted := regexp.MustCompile(`(?i)ON\s+CONFLICT\s*(\(|ON\s+CONSTRAINT)|DO\s+UPDATE`)
	for name, sql := range map[string]string{
		"start":    alertDeliveryStartInsertSQL,
		"complete": alertDeliveryCompleteInsertSQL,
	} {
		got := compact(sql)
		if !strings.HasSuffix(got, " FROM findings f WHERE f.id=$3::uuid AND f.org_id=$2::uuid ON CONFLICT DO NOTHING RETURNING id::text") {
			t.Fatalf("%s insert must arbitrate every unique constraint: %s", name, got)
		}
		if targeted.MatchString(got) {
			t.Fatalf("%s insert regained a partial conflict target or DO UPDATE: %s", name, got)
		}
	}
	scope := "a.id=$1::uuid AND a.org_id=$2::uuid AND a.finding_id=$3::uuid AND a.kind=$4"
	for name, sql := range map[string]string{
		"start":    alertDeliveryStartReplaySQL,
		"complete": alertDeliveryCompleteTransitionSQL,
	} {
		got := compact(sql)
		if !strings.Contains(got, scope) || !strings.Contains(got, "f.id=a.finding_id") ||
			!strings.Contains(got, "f.org_id=a.org_id") {
			t.Fatalf("%s replay must stay scoped to the caller identity and lineage: %s", name, got)
		}
	}
	if got := compact(alertDeliveryStartReplaySQL); !strings.HasPrefix(got, "SELECT a.id::text FROM alert_delivery_attempts a ") ||
		strings.Contains(strings.ToUpper(got), "FOR UPDATE") {
		t.Fatalf("start replay must be a plain identity read: %s", got)
	}
	if got := compact(alertDeliveryCompleteTransitionSQL); !strings.Contains(got, "AND (a.status='running' OR a.status=$5)") ||
		!strings.HasSuffix(got, " RETURNING a.id::text") {
		t.Fatalf("complete transition lost the running-or-same-terminal guard: %s", got)
	}
}
