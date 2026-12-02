package storage

// SweepExpiredReputation 的单元测试:用 pgxmock 断言 DELETE 的 SQL 形状与返回的删除行数,
// 无需真实库。复用 postgres_test.go 的 newMock(同包)。约定同 threatintel_postgres_test.go:
// Exec 用 ExpectExec + NewResult 断言命令标签的行数,库错误必须被包装上抛。

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestSweepExpiredReputation(t *testing.T) {
	mock, pg := newMock(t)

	// 单条 DELETE 命中 3 行已过期信誉;返回值取 CommandTag.RowsAffected()。
	mock.ExpectExec(`DELETE FROM threat_intel WHERE expires_at <= now\(\)`).
		WillReturnResult(pgxmock.NewResult("DELETE", 3))

	n, err := pg.SweepExpiredReputation(context.Background())
	if err != nil {
		t.Fatalf("SweepExpiredReputation: %v", err)
	}
	if n != 3 {
		t.Fatalf("rows affected = %d, want 3", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepExpiredReputationNothingExpired(t *testing.T) {
	mock, pg := newMock(t)

	// 无过期行:DELETE 命中 0 行,返回 0、无错误(幂等清扫的常态)。
	mock.ExpectExec(`DELETE FROM threat_intel WHERE expires_at <= now\(\)`).
		WillReturnResult(pgxmock.NewResult("DELETE", 0))

	n, err := pg.SweepExpiredReputation(context.Background())
	if err != nil {
		t.Fatalf("SweepExpiredReputation: %v", err)
	}
	if n != 0 {
		t.Fatalf("rows affected = %d, want 0", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepExpiredReputationError(t *testing.T) {
	mock, pg := newMock(t)

	// 库报错必须被包装后上抛,行数返回 0。
	mock.ExpectExec(`DELETE FROM threat_intel`).
		WillReturnError(errors.New("boom"))

	if _, err := pg.SweepExpiredReputation(context.Background()); err == nil {
		t.Fatal("SweepExpiredReputation err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
