package storage

// M4.515a：补齐 M4.514a D-44⑦ 的 Store 单元测试。来源事件时间只从 API 已可读的
// api_event_assets 安全屏障视图读取，按组织 + 账本 Server + 事件 ID 精确限定并以 LIMIT 2
// 证明恰好一行；零行是 ErrNotFound，多行或不可作为事件详情 at 的时间失败关闭。
// 真实 PostgreSQL 的租户/谱系/重复 ID 语义由 postgresintegration 标签的集成用例证明。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	m4515aSourceOrg    = "51500000-0000-4000-8000-0000000000a1"
	m4515aSourceServer = "51500000-0000-4000-8000-0000000000a2"
	m4515aSourceQuery  = `(?s)SELECT created_at FROM api_event_assets\s+WHERE org_id=\$1::uuid AND server_id=\$2::uuid AND id=\$3::bigint\s+LIMIT 2`
)

func TestValidHostResponseSourceEventTimeBoundaries(t *testing.T) {
	base := time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		value time.Time
		want  bool
	}{
		{name: "zero", value: time.Time{}, want: false},
		{name: "whole-second", value: base, want: true},
		{name: "one-microsecond", value: base.Add(time.Microsecond), want: true},
		{name: "max-microseconds", value: base.Add(999999 * time.Microsecond), want: true},
		{name: "one-nanosecond", value: base.Add(time.Nanosecond), want: false},
		{name: "microsecond-plus-one-nanosecond", value: base.Add(time.Microsecond + time.Nanosecond), want: false},
		{name: "999-nanoseconds", value: base.Add(999 * time.Nanosecond), want: false},
		{name: "unix-epoch", value: time.Unix(0, 0).UTC(), want: true},
		{name: "non-utc-zone", value: base.In(time.FixedZone("UTC+8", 8*3600)).Add(5 * time.Microsecond), want: true},
		{name: "year-9999-last-microsecond", value: time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC), want: true},
		{name: "year-10000", value: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), want: false},
		{name: "negative-year", value: time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidHostResponseSourceEventTime(tc.value); got != tc.want {
				t.Fatalf("ValidHostResponseSourceEventTime(%v)=%v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestGetHostResponseSourceEventTimeRejectsInvalidSelectorsBeforeSQL(t *testing.T) {
	for _, tc := range []struct {
		name, org, server string
		event             int64
	}{
		{name: "org", org: "not-a-uuid", server: m4515aSourceServer, event: 1},
		{name: "server", org: m4515aSourceOrg, server: "", event: 1},
		{name: "zero-event", org: m4515aSourceOrg, server: m4515aSourceServer, event: 0},
		{name: "negative-event", org: m4515aSourceOrg, server: m4515aSourceServer, event: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			_, err := pg.GetHostResponseSourceEventTime(context.Background(), tc.org, tc.server, tc.event)
			if !errors.Is(err, ErrInvalidHostResponse) {
				t.Fatalf("error=%v, want ErrInvalidHostResponse", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected SQL: %v", err)
			}
		})
	}
}

func TestGetHostResponseSourceEventTimeProvesExactlyOneRow(t *testing.T) {
	created := time.Date(2026, 10, 13, 17, 0, 0, 123456000, time.FixedZone("UTC+8", 8*3600))
	t.Run("one-row", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(m4515aSourceQuery).WithArgs(m4515aSourceOrg, m4515aSourceServer, int64(95)).
			WillReturnRows(pgxmock.NewRows([]string{"created_at"}).AddRow(created))
		got, err := pg.GetHostResponseSourceEventTime(context.Background(), m4515aSourceOrg, m4515aSourceServer, 95)
		if err != nil || !got.Equal(created) || got.Location() != time.UTC {
			t.Fatalf("got=%v (%v) err=%v, want UTC %v", got, got.Location(), err, created.UTC())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("zero-rows", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(m4515aSourceQuery).WithArgs(m4515aSourceOrg, m4515aSourceServer, int64(95)).
			WillReturnRows(pgxmock.NewRows([]string{"created_at"}))
		if _, err := pg.GetHostResponseSourceEventTime(context.Background(), m4515aSourceOrg, m4515aSourceServer, 95); !errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v, want ErrNotFound", err)
		}
	})
	t.Run("two-rows", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(m4515aSourceQuery).WithArgs(m4515aSourceOrg, m4515aSourceServer, int64(95)).
			WillReturnRows(pgxmock.NewRows([]string{"created_at"}).AddRow(created).AddRow(created.Add(time.Hour)))
		_, err := pg.GetHostResponseSourceEventTime(context.Background(), m4515aSourceOrg, m4515aSourceServer, 95)
		if !errors.Is(err, ErrInvalidHostResponse) || errors.Is(err, ErrNotFound) {
			t.Fatalf("error=%v, want fail-closed ErrInvalidHostResponse", err)
		}
	})
	t.Run("sub-microsecond-row", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(m4515aSourceQuery).WithArgs(m4515aSourceOrg, m4515aSourceServer, int64(95)).
			WillReturnRows(pgxmock.NewRows([]string{"created_at"}).AddRow(created.Add(time.Nanosecond)))
		if _, err := pg.GetHostResponseSourceEventTime(context.Background(), m4515aSourceOrg, m4515aSourceServer, 95); !errors.Is(err, ErrInvalidHostResponse) {
			t.Fatalf("error=%v, want ErrInvalidHostResponse", err)
		}
	})
	t.Run("query-error", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(m4515aSourceQuery).WithArgs(m4515aSourceOrg, m4515aSourceServer, int64(95)).
			WillReturnError(errors.New("connection reset"))
		_, err := pg.GetHostResponseSourceEventTime(context.Background(), m4515aSourceOrg, m4515aSourceServer, 95)
		if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidHostResponse) {
			t.Fatalf("error=%v, want ordinary dependency error", err)
		}
	})
}
