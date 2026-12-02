package storage

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type runtimeTestPool struct {
	execFn     func(context.Context, string, ...any) (pgconn.CommandTag, error)
	queryFn    func(context.Context, string, ...any) (pgx.Rows, error)
	queryRowFn func(context.Context, string, ...any) pgx.Row
	beginFn    func(context.Context) (pgx.Tx, error)
	pingFn     func(context.Context) error
	calls      atomic.Int32
	closed     atomic.Bool
}

func (p *runtimeTestPool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	p.calls.Add(1)
	if p.execFn == nil {
		return pgconn.CommandTag{}, nil
	}
	return p.execFn(ctx, sql, args...)
}

func (p *runtimeTestPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	p.calls.Add(1)
	if p.queryFn == nil {
		return nil, errPostgresUnavailable
	}
	return p.queryFn(ctx, sql, args...)
}

func (p *runtimeTestPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	p.calls.Add(1)
	if p.queryRowFn == nil {
		return runtimeTestRow{scanFn: func(...any) error { return errPostgresUnavailable }}
	}
	return p.queryRowFn(ctx, sql, args...)
}

func (p *runtimeTestPool) Begin(ctx context.Context) (pgx.Tx, error) {
	p.calls.Add(1)
	if p.beginFn == nil {
		return nil, errPostgresUnavailable
	}
	return p.beginFn(ctx)
}

func (p *runtimeTestPool) Ping(ctx context.Context) error {
	p.calls.Add(1)
	if p.pingFn == nil {
		return nil
	}
	return p.pingFn(ctx)
}

func (p *runtimeTestPool) Close() { p.closed.Store(true) }

type runtimeTestRow struct {
	scanFn func(...any) error
}

func (r runtimeTestRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type runtimeTestRows struct {
	pgx.Rows
	closeFn  func()
	nextFn   func() bool
	errFn    func() error
	scanFn   func(...any) error
	valuesFn func() ([]any, error)
}

func (r *runtimeTestRows) Close() {
	if r.closeFn != nil {
		r.closeFn()
	}
}

func (r *runtimeTestRows) Next() bool {
	if r.nextFn == nil {
		return false
	}
	return r.nextFn()
}

func (r *runtimeTestRows) Err() error {
	if r.errFn == nil {
		return nil
	}
	return r.errFn()
}

func (r *runtimeTestRows) Scan(dest ...any) error {
	if r.scanFn == nil {
		return nil
	}
	return r.scanFn(dest...)
}

func (r *runtimeTestRows) Values() ([]any, error) {
	if r.valuesFn == nil {
		return nil, nil
	}
	return r.valuesFn()
}

type runtimeTestTx struct {
	pgx.Tx
	execFn     func(context.Context, string, ...any) (pgconn.CommandTag, error)
	queryFn    func(context.Context, string, ...any) (pgx.Rows, error)
	queryRowFn func(context.Context, string, ...any) pgx.Row
	commitFn   func(context.Context) error
	rollbackFn func(context.Context) error
}

func (t *runtimeTestTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return t.execFn(ctx, sql, args...)
}

func (t *runtimeTestTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return t.queryFn(ctx, sql, args...)
}

func (t *runtimeTestTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return t.queryRowFn(ctx, sql, args...)
}

func (t *runtimeTestTx) Commit(ctx context.Context) error { return t.commitFn(ctx) }

func (t *runtimeTestTx) Rollback(ctx context.Context) error { return t.rollbackFn(ctx) }

func TestPostgresConstructorsInstallRuntimeDeadlinePool(t *testing.T) {
	pool := &runtimeTestPool{}
	store := NewWithPool(pool, nil)
	if _, ok := store.pool.(*postgresDeadlinePool); !ok {
		t.Fatalf("pool type=%T, want *postgresDeadlinePool", store.pool)
	}
	store.Close()
	if !pool.closed.Load() {
		t.Fatal("wrapped pool Close did not reach raw pool")
	}
}

func TestPostgresDeadlinePoolRejectsInvalidContextBeforeRawPool(t *testing.T) {
	raw := &runtimeTestPool{}
	pool := newPostgresDeadlinePoolWithWindows(raw, time.Second, time.Second)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	//nolint:staticcheck // 对抗测试必须证明 nil context 在调用原始池前失败关闭。
	if _, err := pool.Exec(nil, "SELECT 1"); !errors.Is(err, errPostgresUnavailable) {
		t.Fatalf("nil Exec error=%v", err)
	}
	if _, err := pool.Query(cancelled, "SELECT 1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Query error=%v", err)
	}
	//nolint:staticcheck // 对抗测试必须覆盖无 error 返回位的 QueryRow nil 边界。
	if err := pool.QueryRow(nil, "SELECT 1").Scan(); !errors.Is(err, errPostgresUnavailable) {
		t.Fatalf("nil QueryRow error=%v", err)
	}
	if _, err := pool.Begin(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Begin error=%v", err)
	}
	//nolint:staticcheck // 对抗测试锁定 Ping 不向 pgx 传播 nil context。
	if err := pool.Ping(nil); !errors.Is(err, errPostgresUnavailable) {
		t.Fatalf("nil Ping error=%v", err)
	}
	if raw.calls.Load() != 0 {
		t.Fatalf("raw pool calls=%d, want 0", raw.calls.Load())
	}
}

func TestPostgresDeadlinePoolOperationAndParentDeadline(t *testing.T) {
	tests := []struct {
		name       string
		window     time.Duration
		parentWait time.Duration
	}{
		{name: "fixed operation window", window: 40 * time.Millisecond},
		{name: "earlier parent", window: time.Second, parentWait: 25 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deadlineSeen := make(chan time.Time, 1)
			raw := &runtimeTestPool{execFn: func(ctx context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("raw Exec context has no deadline")
				}
				deadlineSeen <- deadline
				<-ctx.Done()
				return pgconn.CommandTag{}, ctx.Err()
			}}
			pool := newPostgresDeadlinePoolWithWindows(raw, tt.window, time.Second)
			parent := context.Background()
			if tt.parentWait > 0 {
				var cancel context.CancelFunc
				parent, cancel = context.WithTimeout(parent, tt.parentWait)
				defer cancel()
			}
			started := time.Now()
			_, err := pool.Exec(parent, "SELECT pg_sleep(10)")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Exec error=%v, want deadline", err)
			}
			elapsed := time.Since(started)
			want := tt.window
			if tt.parentWait > 0 {
				want = tt.parentWait
			}
			if elapsed < want/2 || elapsed > 500*time.Millisecond {
				t.Fatalf("elapsed=%s, want bounded near %s", elapsed, want)
			}
			deadline := <-deadlineSeen
			if delta := deadline.Sub(started); delta < want/2 || delta > want+100*time.Millisecond {
				t.Fatalf("deadline delta=%s, want near %s", delta, want)
			}
		})
	}
}

func TestPostgresDeadlineRowsHoldContextThroughIteration(t *testing.T) {
	var queryCtx context.Context
	raw := &runtimeTestPool{queryFn: func(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
		queryCtx = ctx
		return &runtimeTestRows{
			nextFn: func() bool {
				<-ctx.Done()
				return false
			},
			errFn: ctx.Err,
		}, nil
	}}
	pool := newPostgresDeadlinePoolWithWindows(raw, 35*time.Millisecond, time.Second)
	rows, err := pool.Query(context.Background(), "SELECT slow_rows")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if queryCtx.Err() != nil {
		t.Fatalf("query context canceled before rows iteration: %v", queryCtx.Err())
	}
	started := time.Now()
	if rows.Next() {
		t.Fatal("Next unexpectedly succeeded")
	}
	if !errors.Is(rows.Err(), context.DeadlineExceeded) {
		t.Fatalf("rows error=%v, want deadline", rows.Err())
	}
	if elapsed := time.Since(started); elapsed < 15*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("rows iteration elapsed=%s", elapsed)
	}
}

func TestPostgresDeadlineRowsAndRowCancelAfterCompletion(t *testing.T) {
	contexts := make(chan context.Context, 2)
	raw := &runtimeTestPool{
		queryFn: func(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
			contexts <- ctx
			return &runtimeTestRows{}, nil
		},
		queryRowFn: func(ctx context.Context, _ string, _ ...any) pgx.Row {
			contexts <- ctx
			return runtimeTestRow{scanFn: func(...any) error { return nil }}
		},
	}
	pool := newPostgresDeadlinePoolWithWindows(raw, time.Second, time.Second)
	rows, err := pool.Query(context.Background(), "SELECT rows")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	rowsCtx := <-contexts
	rows.Close()
	assertContextDone(t, rowsCtx, "rows Close")

	row := pool.QueryRow(context.Background(), "SELECT row")
	rowCtx := <-contexts
	if err := row.Scan(); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	assertContextDone(t, rowCtx, "row Scan")
}

func TestPostgresDeadlineTransactionSharesOneWindowAndRollbackDetaches(t *testing.T) {
	const (
		operationWindow = 70 * time.Millisecond
		rollbackWindow  = 40 * time.Millisecond
	)
	var beginDeadline, execDeadline, commitDeadline time.Time
	type contextSnapshot struct {
		err      error
		deadline time.Time
		bounded  bool
	}
	rollbackCtx := make(chan contextSnapshot, 1)
	rawTx := &runtimeTestTx{}
	rawTx.execFn = func(ctx context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
		execDeadline, _ = ctx.Deadline()
		return pgconn.CommandTag{}, nil
	}
	rawTx.queryFn = func(context.Context, string, ...any) (pgx.Rows, error) {
		return &runtimeTestRows{}, nil
	}
	rawTx.queryRowFn = func(context.Context, string, ...any) pgx.Row {
		return runtimeTestRow{scanFn: func(...any) error { return nil }}
	}
	rawTx.commitFn = func(ctx context.Context) error {
		commitDeadline, _ = ctx.Deadline()
		<-ctx.Done()
		return ctx.Err()
	}
	rawTx.rollbackFn = func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		rollbackCtx <- contextSnapshot{err: ctx.Err(), deadline: deadline, bounded: ok}
		return nil
	}
	raw := &runtimeTestPool{beginFn: func(ctx context.Context) (pgx.Tx, error) {
		beginDeadline, _ = ctx.Deadline()
		return rawTx, nil
	}}
	pool := newPostgresDeadlinePoolWithWindows(raw, operationWindow, rollbackWindow)
	started := time.Now()
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	time.Sleep(45 * time.Millisecond)
	if _, err := tx.Exec(context.Background(), "UPDATE bounded"); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if err := tx.Commit(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Commit error=%v, want deadline", err)
	}
	if elapsed := time.Since(started); elapsed < operationWindow/2 || elapsed > 500*time.Millisecond {
		t.Fatalf("transaction elapsed=%s, want one %s window", elapsed, operationWindow)
	}
	if !beginDeadline.Equal(execDeadline) || !beginDeadline.Equal(commitDeadline) {
		t.Fatalf("transaction deadline refreshed: begin=%s exec=%s commit=%s", beginDeadline, execDeadline, commitDeadline)
	}

	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatalf("detached Rollback: %v", err)
	}
	cleanup := <-rollbackCtx
	if cleanup.err != nil {
		t.Fatalf("cleanup context inherited expired transaction: %v", cleanup.err)
	}
	if !cleanup.bounded || time.Until(cleanup.deadline) <= 0 || time.Until(cleanup.deadline) > rollbackWindow+50*time.Millisecond {
		t.Fatalf("cleanup deadline=%s, want fresh %s window", cleanup.deadline, rollbackWindow)
	}
}

func TestPostgresDeadlineRollbackHasIndependentHardWindow(t *testing.T) {
	const rollbackWindow = 30 * time.Millisecond
	rawTx := &runtimeTestTx{}
	rawTx.execFn = func(context.Context, string, ...any) (pgconn.CommandTag, error) {
		return pgconn.CommandTag{}, nil
	}
	rawTx.queryFn = func(context.Context, string, ...any) (pgx.Rows, error) { return nil, nil }
	rawTx.queryRowFn = func(context.Context, string, ...any) pgx.Row { return runtimeTestRow{} }
	rawTx.commitFn = func(context.Context) error { return nil }
	rawTx.rollbackFn = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	raw := &runtimeTestPool{beginFn: func(context.Context) (pgx.Tx, error) { return rawTx, nil }}
	pool := newPostgresDeadlinePoolWithWindows(raw, 15*time.Millisecond, rollbackWindow)
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	started := time.Now()
	if err := tx.Rollback(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Rollback error=%v, want cleanup deadline", err)
	}
	if elapsed := time.Since(started); elapsed < rollbackWindow/2 || elapsed > 500*time.Millisecond {
		t.Fatalf("Rollback elapsed=%s, want bounded near %s", elapsed, rollbackWindow)
	}
}

func assertContextDone(t *testing.T, ctx context.Context, operation string) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("context not canceled after %s", operation)
	}
}
