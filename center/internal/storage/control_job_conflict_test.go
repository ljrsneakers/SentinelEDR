package storage

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

// M4.510a 的无数据库契约测试：三轨活动任务冲突只来自 0101/0103 插入触发器（无约束名的固定正文
// 23505）或本轨活动部分唯一索引；任务表/审计主键等其它 23505 不得冒充 409。真实谓词、两种计划
// 模式与并发语义由 control_job_conflict_integration_test.go 经 API LOGIN 槽证明。

const (
	m4510UnitOrgID   = "45100000-0000-4000-8000-000000000001"
	m4510UnitAgentID = "45100000-0000-4000-8000-000000000002"
	m4510UnitActorID = "45100000-0000-4000-8000-000000000003"
)

func TestIsAgentControlJobConflictClassifiesOnlyActiveJobExclusion(t *testing.T) {
	trigger := &pgconn.PgError{Code: "23505", Message: agentControlJobConflictMessage}
	for _, tc := range []struct {
		name  string
		err   error
		index string
		want  bool
	}{
		{"nil", nil, agentUpgradeActiveIndex, false},
		{"no rows", pgx.ErrNoRows, agentUpgradeActiveIndex, false},
		{"plain error", errors.New(agentControlJobConflictMessage), agentUpgradeActiveIndex, false},
		{"trigger cross-track exclusion", trigger, agentUpgradeActiveIndex, true},
		{"trigger cross-track exclusion on config", trigger, agentConfigActiveIndex, true},
		{"wrapped trigger exclusion", fmt.Errorf("enqueue: %w", trigger), agentConfigActiveIndex, true},
		{"own upgrade active index", &pgconn.PgError{Code: "23505", ConstraintName: agentUpgradeActiveIndex},
			agentUpgradeActiveIndex, true},
		{"own config active index", &pgconn.PgError{Code: "23505", ConstraintName: agentConfigActiveIndex},
			agentConfigActiveIndex, true},
		{"other track index name", &pgconn.PgError{Code: "23505", ConstraintName: agentConfigActiveIndex},
			agentUpgradeActiveIndex, false},
		{"job primary key", &pgconn.PgError{Code: "23505", ConstraintName: "agent_upgrade_jobs_pkey"},
			agentUpgradeActiveIndex, false},
		{"audit primary key", &pgconn.PgError{Code: "23505", ConstraintName: "audit_logs_pkey"},
			agentConfigActiveIndex, false},
		{"unnamed 23505 with other message", &pgconn.PgError{Code: "23505", Message: "duplicate key value"},
			agentUpgradeActiveIndex, false},
		{"trigger message under other sqlstate", &pgconn.PgError{Code: "23503", Message: agentControlJobConflictMessage},
			agentUpgradeActiveIndex, false},
		{"active index under other sqlstate", &pgconn.PgError{Code: "40P01", ConstraintName: agentUpgradeActiveIndex},
			agentUpgradeActiveIndex, false},
	} {
		if got := isAgentControlJobConflict(tc.err, tc.index); got != tc.want {
			t.Errorf("%s: isAgentControlJobConflict=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestEnqueueControlJobErrorMapping 锁定两个入队方法对数据库错误的映射：互斥冲突为各自的
// Conflict 哨兵，零行仍为 ErrNotFound，主键等其它唯一冲突包装为普通错误（API 500），任何分支都
// 不提交事务。
func TestEnqueueControlJobErrorMapping(t *testing.T) {
	type enqueue struct {
		name     string
		index    string
		ref      string
		conflict error
		call     func(*Postgres) error
	}
	tracks := []enqueue{
		{name: "upgrade", index: agentUpgradeActiveIndex, ref: "m4510a-release", conflict: ErrAgentUpgradeConflict,
			call: func(pg *Postgres) error {
				_, err := pg.EnqueueAgentUpgrade(context.Background(), AgentUpgradeRequest{
					OrgID: m4510UnitOrgID, AgentID: m4510UnitAgentID, ReleaseID: "m4510a-release",
					ActorUserID: m4510UnitActorID,
				})
				return err
			}},
		{name: "config", index: agentConfigActiveIndex, ref: "m4510a-config", conflict: ErrAgentConfigConflict,
			call: func(pg *Postgres) error {
				_, err := pg.EnqueueAgentConfig(context.Background(), AgentConfigRequest{
					OrgID: m4510UnitOrgID, AgentID: m4510UnitAgentID, ConfigID: "m4510a-config",
					ActorUserID: m4510UnitActorID,
				})
				return err
			}},
	}
	for _, track := range tracks {
		for _, tc := range []struct {
			name         string
			dbErr        error
			wantConflict bool
			wantNotFound bool
		}{
			{"trigger cross-track exclusion", &pgconn.PgError{Code: "23505", Message: agentControlJobConflictMessage}, true, false},
			{"own active index", &pgconn.PgError{Code: "23505", ConstraintName: track.index}, true, false},
			{"job primary key", &pgconn.PgError{Code: "23505", ConstraintName: "agent_upgrade_jobs_pkey"}, false, false},
			{"audit primary key", &pgconn.PgError{Code: "23505", ConstraintName: "audit_logs_pkey"}, false, false},
			{"zero rows", pgx.ErrNoRows, false, true},
		} {
			t.Run(track.name+"/"+tc.name, func(t *testing.T) {
				mock, pg := newMock(t)
				mock.ExpectBegin()
				mock.ExpectExec(`SELECT pg_advisory_xact_lock\(hashtextextended\(\$1::text,329\)\)`).
					WithArgs(m4510UnitAgentID).WillReturnResult(pgxmock.NewResult("SELECT", 1))
				mock.ExpectQuery(`WITH target AS`).
					WithArgs(m4510UnitOrgID, m4510UnitAgentID, track.ref, m4510UnitActorID).WillReturnError(tc.dbErr)
				mock.ExpectRollback()
				err := track.call(pg)
				switch {
				case tc.wantConflict:
					if !errors.Is(err, track.conflict) {
						t.Fatalf("err=%v, want %v", err, track.conflict)
					}
				case tc.wantNotFound:
					if !errors.Is(err, ErrNotFound) {
						t.Fatalf("err=%v, want ErrNotFound", err)
					}
				default:
					if err == nil || errors.Is(err, track.conflict) || errors.Is(err, ErrNotFound) ||
						errors.Is(err, ErrAgentUpgradeConflict) || errors.Is(err, ErrAgentConfigConflict) {
						t.Fatalf("err=%v, want a plain dependency error that is neither Conflict nor NotFound", err)
					}
				}
				if err := mock.ExpectationsWereMet(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
