package storage

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// postgresOperationTimeout 包围一次连接池操作或一整个事务。服务端普通角色的
	// statement_timeout 为 30 秒，这里再留 15 秒给连接池等待、协议与结果收尾，
	// 同时严格低于管理 API 的 90 秒响应写预算。
	postgresOperationTimeout = 45 * time.Second
	postgresRollbackTimeout  = 5 * time.Second
)

var (
	_ storePool = (*postgresDeadlinePool)(nil)
	_ storeTx   = (*postgresDeadlineTx)(nil)
	_ pgx.Rows  = (*postgresDeadlineRows)(nil)
	_ pgx.Row   = (*postgresDeadlineRow)(nil)
)

// postgresDeadlinePool 在唯一的 Postgres 构造边界集中施加客户端期限。公开 PgxPool
// 继续供 pgxpool/pgxmock 注入；生产存储方法只能看到收窄后的 storePool。
type postgresDeadlinePool struct {
	inner           PgxPool
	operationWindow time.Duration
	rollbackWindow  time.Duration
}

func newPostgresDeadlinePool(inner PgxPool) storePool {
	return newPostgresDeadlinePoolWithWindows(inner, postgresOperationTimeout, postgresRollbackTimeout)
}

func newPostgresDeadlinePoolWithWindows(inner PgxPool, operationWindow, rollbackWindow time.Duration) storePool {
	return &postgresDeadlinePool{
		inner:           inner,
		operationWindow: operationWindow,
		rollbackWindow:  rollbackWindow,
	}
}

func (p *postgresDeadlinePool) operationContext(parent context.Context) (context.Context, context.CancelFunc, error) {
	if p == nil || p.inner == nil || parent == nil || p.operationWindow <= 0 || p.rollbackWindow <= 0 {
		return nil, nil, errPostgresUnavailable
	}
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent, p.operationWindow)
	return ctx, cancel, nil
}

func (p *postgresDeadlinePool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	opCtx, cancel, err := p.operationContext(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer cancel()
	return p.inner.Exec(opCtx, sql, args...)
}

func (p *postgresDeadlinePool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	opCtx, cancel, err := p.operationContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.inner.Query(opCtx, sql, args...)
	if err != nil || rows == nil {
		cancel()
		if err == nil {
			err = errPostgresUnavailable
		}
		return nil, err
	}
	return &postgresDeadlineRows{Rows: rows, cancel: cancel}, nil
}

func (p *postgresDeadlinePool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	opCtx, cancel, err := p.operationContext(ctx)
	if err != nil {
		return postgresDeadlineRow{err: err}
	}
	row := p.inner.QueryRow(opCtx, sql, args...)
	if row == nil {
		cancel()
		return postgresDeadlineRow{err: errPostgresUnavailable}
	}
	return &postgresDeadlineRow{Row: row, cancel: cancel}
}

func (p *postgresDeadlinePool) Begin(ctx context.Context) (storeTx, error) {
	opCtx, cancel, err := p.operationContext(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := p.inner.Begin(opCtx)
	if err != nil || tx == nil {
		cancel()
		if err == nil {
			err = errPostgresUnavailable
		}
		return nil, err
	}
	return &postgresDeadlineTx{
		inner:          tx,
		ctx:            opCtx,
		cancel:         cancel,
		rollbackWindow: p.rollbackWindow,
	}, nil
}

func (p *postgresDeadlinePool) Ping(ctx context.Context) error {
	opCtx, cancel, err := p.operationContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	return p.inner.Ping(opCtx)
}

func (p *postgresDeadlinePool) Close() {
	if p != nil && p.inner != nil {
		p.inner.Close()
	}
}

// postgresDeadlineRows 必须把 cancel 保持到结果集真正结束；若在 Query 返回时 defer
// cancel，会让所有正常 rows.Next 立即看到 context canceled。
type postgresDeadlineRows struct {
	pgx.Rows
	cancel context.CancelFunc
	once   sync.Once
}

func (r *postgresDeadlineRows) finish() {
	if r != nil {
		r.once.Do(func() {
			if r.cancel != nil {
				r.cancel()
			}
		})
	}
}

func (r *postgresDeadlineRows) Close() {
	defer r.finish()
	r.Rows.Close()
}

func (r *postgresDeadlineRows) Next() (ok bool) {
	defer func() {
		if !ok {
			r.finish()
		}
	}()
	return r.Rows.Next()
}

func (r *postgresDeadlineRows) Scan(dest ...any) (err error) {
	defer func() {
		if err != nil {
			r.finish()
		}
	}()
	return r.Rows.Scan(dest...)
}

func (r *postgresDeadlineRows) Values() (values []any, err error) {
	defer func() {
		if err != nil {
			r.finish()
		}
	}()
	return r.Rows.Values()
}

type postgresDeadlineRow struct {
	pgx.Row
	err    error
	cancel context.CancelFunc
}

func (r postgresDeadlineRow) Scan(dest ...any) error {
	if r.cancel != nil {
		defer r.cancel()
	}
	if r.err != nil {
		return r.err
	}
	if r.Row == nil {
		return errPostgresUnavailable
	}
	return r.Row.Scan(dest...)
}

// postgresDeadlineTx 从 Begin 起只创建一次绝对期限；事务内每条 SQL 与 Commit 共用
// 同一 ctx，禁止把 45 秒按语句刷新成可累加的无界预算。
type postgresDeadlineTx struct {
	inner          pgx.Tx
	ctx            context.Context
	cancel         context.CancelFunc
	rollbackWindow time.Duration
	once           sync.Once
}

func (t *postgresDeadlineTx) operationContext(caller context.Context) (context.Context, error) {
	if t == nil || t.inner == nil || t.ctx == nil || caller == nil {
		return nil, errPostgresUnavailable
	}
	if err := caller.Err(); err != nil {
		return nil, err
	}
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	return t.ctx, nil
}

func (t *postgresDeadlineTx) finish() {
	if t != nil {
		t.once.Do(func() {
			if t.cancel != nil {
				t.cancel()
			}
		})
	}
}

func (t *postgresDeadlineTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	opCtx, err := t.operationContext(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return t.inner.Exec(opCtx, sql, args...)
}

func (t *postgresDeadlineTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	opCtx, err := t.operationContext(ctx)
	if err != nil {
		return nil, err
	}
	return t.inner.Query(opCtx, sql, args...)
}

func (t *postgresDeadlineTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	opCtx, err := t.operationContext(ctx)
	if err != nil {
		return postgresDeadlineRow{err: err}
	}
	row := t.inner.QueryRow(opCtx, sql, args...)
	if row == nil {
		return postgresDeadlineRow{err: errPostgresUnavailable}
	}
	return row
}

func (t *postgresDeadlineTx) Commit(ctx context.Context) error {
	opCtx, err := t.operationContext(ctx)
	if err != nil {
		return err
	}
	defer t.finish()
	return t.inner.Commit(opCtx)
}

func (t *postgresDeadlineTx) Rollback(context.Context) error {
	if t == nil || t.inner == nil || t.ctx == nil || t.rollbackWindow <= 0 {
		return errPostgresUnavailable
	}
	defer t.finish()
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), t.rollbackWindow)
	defer cancel()
	return t.inner.Rollback(cleanupCtx)
}
