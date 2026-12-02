package storage

// chain_merge.go 的单元测试。复用 postgres_test.go 的 newMock(同包),用 pgxmock 断言事务
// 内的"再挂靠 -> 重排 -> 删除 -> 点算"四步 SQL 形状与参数映射,以及空并链快路径与失败回滚,
// 无需真实数据库。ANY($n::uuid[]) 的入参用 []string 精确匹配;count 结果用单列行返回。

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestMergeChains(t *testing.T) {
	mock, pg := newMock(t)

	absorbed := []string{"abs-1", "abs-2"}

	// 事务内四步:再挂靠(迁事件)-> 重排 seq -> 删空壳链 -> 点算合并后事件数。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE attack_chain_events SET chain_id=\$1::uuid WHERE chain_id = ANY\(\$2::uuid\[\]\)`).
		WithArgs("surv-1", absorbed).
		WillReturnResult(pgxmock.NewResult("UPDATE", 3))
	mock.ExpectExec(`(?s)UPDATE attack_chain_events e SET seq = r.rn.*row_number\(\) OVER \(ORDER BY occurred_at`).
		WithArgs("surv-1").
		WillReturnResult(pgxmock.NewResult("UPDATE", 5))
	mock.ExpectExec(`DELETE FROM attack_chains WHERE id = ANY\(\$2::uuid\[\]\) AND org_id=\$1`).
		WithArgs("org-1", absorbed).
		WillReturnResult(pgxmock.NewResult("DELETE", 2))
	mock.ExpectQuery(`SELECT count\(\*\) FROM attack_chain_events WHERE chain_id=\$1::uuid`).
		WithArgs("surv-1").
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(int64(5)))
	mock.ExpectCommit()

	n, err := pg.MergeChains(context.Background(), "org-1", "surv-1", absorbed)
	if err != nil {
		t.Fatalf("MergeChains: %v", err)
	}
	if n != 5 {
		t.Fatalf("event count = %d, want 5", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestMergeChainsNoAbsorbed(t *testing.T) {
	mock, pg := newMock(t)

	// 空并链:快路径,不开事务,直接点算 survivor 现有事件数。
	mock.ExpectQuery(`SELECT count\(\*\) FROM attack_chain_events WHERE chain_id=\$1::uuid`).
		WithArgs("surv-1").
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(int64(3)))

	n, err := pg.MergeChains(context.Background(), "org-1", "surv-1", nil)
	if err != nil {
		t.Fatalf("MergeChains: %v", err)
	}
	if n != 3 {
		t.Fatalf("event count = %d, want 3", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestMergeChainsReparentErrorRollsBack(t *testing.T) {
	mock, pg := newMock(t)

	// 第一步再挂靠失败 => 不提交,defer 的 Rollback 兜底,错误上抛,后续步骤不执行。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE attack_chain_events SET chain_id=\$1::uuid`).
		WithArgs("surv-1", []string{"abs-1"}).
		WillReturnError(errors.New("boom"))
	mock.ExpectRollback()

	if _, err := pg.MergeChains(context.Background(), "org-1", "surv-1", []string{"abs-1"}); err == nil {
		t.Fatal("MergeChains err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestMergeChainsDeleteErrorRollsBack(t *testing.T) {
	mock, pg := newMock(t)

	absorbed := []string{"abs-1"}

	// 前两步成功,删除空壳链失败 => 回滚,整批"迁移+重排"一并撤销,错误上抛。
	mock.ExpectBegin()
	mock.ExpectExec(`UPDATE attack_chain_events SET chain_id=\$1::uuid`).
		WithArgs("surv-1", absorbed).
		WillReturnResult(pgxmock.NewResult("UPDATE", 2))
	mock.ExpectExec(`(?s)UPDATE attack_chain_events e SET seq = r.rn`).
		WithArgs("surv-1").
		WillReturnResult(pgxmock.NewResult("UPDATE", 4))
	mock.ExpectExec(`DELETE FROM attack_chains`).
		WithArgs("org-1", absorbed).
		WillReturnError(errors.New("fk violation"))
	mock.ExpectRollback()

	if _, err := pg.MergeChains(context.Background(), "org-1", "surv-1", absorbed); err == nil {
		t.Fatal("MergeChains err = nil, want error")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
