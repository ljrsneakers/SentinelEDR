package storage

// SweepOffline 的单元测试:用 pgxmock 断言事务形状(Begin→UPDATE agents→
// UPDATE servers→Commit)、阈值参数(秒)与失败回滚,无需真实数据库。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

func TestSweepOffline(t *testing.T) {
	mock, pg := newMock(t)

	// 阈值 90s -> make_interval(secs => $1) 的 $1 为 float64(90)。
	mock.ExpectBegin()
	mock.ExpectExec(`(?s)UPDATE agents SET status='offline'.*EXISTS \(.*s.id=agents.server_id AND s.org_id=agents.org_id.*\).*COALESCE`).
		WithArgs(float64(90)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 3))
	// servers 的 UPDATE 不带参数,故不断言 WithArgs。
	mock.ExpectExec(`(?s)UPDATE servers s SET status='offline'.*NOT EXISTS \(.*anomaly.server_id=s.id AND anomaly.org_id<>s.org_id.*\).*NOT EXISTS \(.*a.server_id=s.id AND a.org_id=s.org_id AND a.status='online'`).
		WillReturnResult(pgxmock.NewResult("UPDATE", 2))
	mock.ExpectCommit()

	res, err := pg.SweepOffline(context.Background(), 90*time.Second)
	if err != nil {
		t.Fatalf("SweepOffline: %v", err)
	}
	if res.AgentsMarked != 3 || res.ServersMarked != 2 {
		t.Fatalf("result = %+v, want {AgentsMarked:3 ServersMarked:2}", res)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepOfflineNothingStale(t *testing.T) {
	mock, pg := newMock(t)

	// 无过期资产:两条 UPDATE 均命中 0 行,结果计数为零,仍走正常提交。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE agents SET status='offline'`).
		WithArgs(float64(120)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectExec(`UPDATE servers s SET status='offline'`).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectCommit()

	res, err := pg.SweepOffline(context.Background(), 2*time.Minute)
	if err != nil {
		t.Fatalf("SweepOffline: %v", err)
	}
	if res.AgentsMarked != 0 || res.ServersMarked != 0 {
		t.Fatalf("result = %+v, want zero counts", res)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepOfflineRejectsNonPositive(t *testing.T) {
	mock, pg := newMock(t)

	// 非正阈值必须在触库前被拒(否则 now()-0 会瞬间判死全部在线主机);
	// 未设置任何 mock 期望 => 一旦发起事务/查询即会因"意外调用"失败。
	if _, err := pg.SweepOffline(context.Background(), 0); err == nil {
		t.Fatal("SweepOffline(0) err = nil, want error")
	}
	if _, err := pg.SweepOffline(context.Background(), -5*time.Second); err == nil {
		t.Fatal("SweepOffline(-5s) err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepOfflineAgentErrorRollsBack(t *testing.T) {
	mock, pg := newMock(t)

	// 第一条 UPDATE 失败 => 不提交,defer 的 Rollback 兜底,错误上抛。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE agents SET status='offline'`).
		WithArgs(float64(90)).
		WillReturnError(errors.New("boom"))
	mock.ExpectRollback()

	if _, err := pg.SweepOffline(context.Background(), 90*time.Second); err == nil {
		t.Fatal("SweepOffline err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSweepOfflineServerErrorRollsBack(t *testing.T) {
	mock, pg := newMock(t)

	// Agent UPDATE 即使先命中，Server lineage 推导失败也必须回滚整个事务，不能提交
	// 只有 Agent 熄灭的半拍状态。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE agents SET status='offline'`).
		WithArgs(float64(90)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec(`UPDATE servers s SET status='offline'`).
		WillReturnError(errors.New("boom"))
	mock.ExpectRollback()

	if _, err := pg.SweepOffline(context.Background(), 90*time.Second); err == nil {
		t.Fatal("SweepOffline err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
