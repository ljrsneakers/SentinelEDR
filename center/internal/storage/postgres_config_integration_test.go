//go:build postgresintegration

package storage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/rules"
)

// bindMFAKeyringFixture gives an isolated integration case a current database
// key identity before it writes MFA material. M4.292a deliberately rejects
// key-bearing production writes that are not bound to this singleton.
func bindMFAKeyringFixture(t *testing.T, ctx context.Context, raw *pgxpool.Pool,
	store *Postgres, fill byte,
) []byte {
	t.Helper()
	if _, err := raw.Exec(ctx, `DELETE FROM public.mfa_key_identity`); err != nil {
		t.Fatalf("clear MFA keyring fixture: %v", err)
	}
	identity := bytes.Repeat([]byte{fill}, mfaKeyIdentityBytes)
	status, err := store.CheckMFAKeyring(ctx, identity, nil, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("bind MFA keyring fixture=(%d,%v)", status, err)
	}
	return identity
}

// TestPostgresDialIntegration 只连接调用方显式提供的一次性测试库。默认门禁不带该
// build tag，因此绝不会误连生产；M4.110a 的隔离容器验收以此锁定真实 pgx pool。
func TestPostgresDialIntegration(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := OpenPool(ctx, raw, PostgresDialConfig{
		AllowPlaintext: os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		t.Fatalf("OpenPool: %v", err)
	}
	defer ClosePool(pool)
	var one int
	if err := pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("query = (%d,%v)", one, err)
	}
	var tlsActive bool
	if err := pool.QueryRow(ctx, "SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").Scan(&tlsActive); err != nil {
		t.Fatalf("pg_stat_ssl: %v", err)
	}
	wantTLS := os.Getenv("TEST_POSTGRES_EXPECT_TLS") == "1"
	if tlsActive != wantTLS {
		t.Fatalf("pg_stat_ssl ssl=%v, want %v", tlsActive, wantTLS)
	}
	cfg := pool.Config()
	if cfg.MaxConns != postgresMaxConns || cfg.MinConns != postgresMinConns ||
		cfg.MinIdleConns != postgresMinIdle {
		t.Fatalf("unexpected live pool bounds: %+v", cfg)
	}
}

func TestAlertChannelConnectionTestIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if ownerURL == "" || apiURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL, TEST_API_DATABASE_URL and TEST_WORKER_DATABASE_URL are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	open := func(raw string) *pgxpool.Pool {
		pool, err := OpenPool(ctx, raw, PostgresDialConfig{AllowPlaintext: true})
		if err != nil {
			t.Fatalf("OpenPool: %v", err)
		}
		return pool
	}
	owner := open(ownerURL)
	t.Cleanup(func() { ClosePool(owner) })
	apiPool := open(apiURL)
	defer ClosePool(apiPool)
	workerA := open(workerURL)
	defer ClosePool(workerA)
	workerB := open(workerURL)
	defer ClosePool(workerB)

	const (
		orgID     = "18366000-0000-4000-8000-000000000001"
		otherOrg  = "18366000-0000-4000-8000-000000000002"
		actorID   = "28366000-0000-4000-8000-000000000001"
		analystID = "28366000-0000-4000-8000-000000000002"
		request1  = "38366000-0000-4000-8000-000000000001"
		request2  = "38366000-0000-4000-8000-000000000002"
		request3  = "38366000-0000-4000-8000-000000000003"
	)
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES
      ($1::uuid,'M4.366a integration'),($2::uuid,'M4.366a other')`, orgID, otherOrg); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE target_type='alert_channel_test'
        AND target_id IN ($1,$2,$3)`, request1, request2, request3)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM alert_channel_tests WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM alert_channels WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgID, otherOrg)
	})
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role)
      VALUES ($1::uuid,$2::uuid,'m4366-admin','integration-placeholder','admin'),
             ($3::uuid,$2::uuid,'m4366-analyst','integration-placeholder','analyst')`,
		actorID, orgID, analystID); err != nil {
		t.Fatalf("insert actors: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO alert_channels
      (org_id,name,kind,config,min_severity,enabled,managed_by_console,version)
      VALUES ($1::uuid,'M4.366 Telegram','telegram','{}','high',true,true,1)`, orgID); err != nil {
		t.Fatalf("insert policy: %v", err)
	}

	apiStore := NewWithPool(apiPool, nil)
	workerStoreA := NewWithPool(workerA, nil)
	workerStoreB := NewWithPool(workerB, nil)
	firstInput := AlertChannelTestInput{RequestID: request1, Kind: AlertChannelTelegram, ExpectedVersion: 1}
	first, err := apiStore.CreateAlertChannelTest(ctx, orgID, actorID, firstInput)
	if err != nil || first.Status != AlertChannelTestQueued {
		t.Fatalf("create first=(%+v,%v)", first, err)
	}
	replay, err := apiStore.CreateAlertChannelTest(ctx, orgID, actorID, firstInput)
	if err != nil || replay.RequestID != first.RequestID || replay.Status != AlertChannelTestQueued {
		t.Fatalf("replay=(%+v,%v)", replay, err)
	}
	if _, err := apiStore.CreateAlertChannelTest(ctx, orgID, actorID, AlertChannelTestInput{
		RequestID: request1, Kind: AlertChannelWebhook, ExpectedVersion: 1,
	}); !errors.Is(err, ErrAlertChannelTestConflict) {
		t.Fatalf("conflicting replay error=%v", err)
	}
	if _, err := apiStore.CreateAlertChannelTest(ctx, orgID, analystID, AlertChannelTestInput{
		RequestID: "38366000-0000-4000-8000-000000000099", Kind: AlertChannelTelegram, ExpectedVersion: 1,
	}); !errors.Is(err, ErrAlertChannelTestActorUnauthorized) {
		t.Fatalf("analyst create error=%v", err)
	}

	type claimResult struct {
		test    AlertChannelTest
		claimed bool
		err     error
	}
	results := make(chan claimResult, 2)
	var claims sync.WaitGroup
	for _, worker := range []*Postgres{workerStoreA, workerStoreB} {
		worker := worker
		claims.Add(1)
		go func() {
			defer claims.Done()
			test, claimed, err := worker.ClaimAlertChannelTest(ctx)
			results <- claimResult{test: test, claimed: claimed, err: err}
		}()
	}
	claims.Wait()
	close(results)
	claimedCount := 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent claim: %v", result.err)
		}
		if result.claimed {
			claimedCount++
			if result.test.RequestID != request1 || result.test.Status != AlertChannelTestRunning {
				t.Fatalf("claimed test=%+v", result.test)
			}
		}
	}
	if claimedCount != 1 {
		t.Fatalf("claimed count=%d, want 1", claimedCount)
	}
	if err := workerStoreA.CompleteAlertChannelTest(ctx, request1, AlertChannelTestSucceeded); err != nil {
		t.Fatalf("complete first: %v", err)
	}
	done, err := apiStore.GetAlertChannelTestForKind(ctx, orgID, actorID, AlertChannelTelegram, request1)
	if err != nil || done.Status != AlertChannelTestSucceeded {
		t.Fatalf("get completed=(%+v,%v)", done, err)
	}
	if _, err := apiStore.GetAlertChannelTestForKind(ctx, otherOrg, actorID, AlertChannelTelegram, request1); !errors.Is(err, ErrAlertChannelTestActorUnauthorized) {
		t.Fatalf("cross-org get error=%v", err)
	}

	secondInput := AlertChannelTestInput{RequestID: request2, Kind: AlertChannelTelegram, ExpectedVersion: 1}
	if _, err := apiStore.CreateAlertChannelTest(ctx, orgID, actorID, secondInput); err != nil {
		t.Fatalf("create stale candidate: %v", err)
	}
	if _, err := owner.Exec(ctx, `UPDATE alert_channels SET version=2 WHERE org_id=$1::uuid AND kind='telegram'`, orgID); err != nil {
		t.Fatalf("advance policy: %v", err)
	}
	if _, claimed, err := workerStoreA.ClaimAlertChannelTest(ctx); err != nil || claimed {
		t.Fatalf("stale claim=(%v,%v)", claimed, err)
	}
	stale, err := apiStore.GetAlertChannelTestForKind(ctx, orgID, actorID, AlertChannelTelegram, request2)
	if err != nil || stale.Status != AlertChannelTestStale {
		t.Fatalf("stale result=(%+v,%v)", stale, err)
	}

	thirdInput := AlertChannelTestInput{RequestID: request3, Kind: AlertChannelTelegram, ExpectedVersion: 2}
	if _, err := apiStore.CreateAlertChannelTest(ctx, orgID, actorID, thirdInput); err != nil {
		t.Fatalf("create crash candidate: %v", err)
	}
	if claimed, ok, err := workerStoreA.ClaimAlertChannelTest(ctx); err != nil || !ok || claimed.RequestID != request3 {
		t.Fatalf("claim crash candidate=(%+v,%v,%v)", claimed, ok, err)
	}
	if _, err := owner.Exec(ctx, `UPDATE alert_channel_tests
      SET requested_at=now()-interval '32 seconds',claimed_at=now()-interval '31 seconds'
      WHERE request_id=$1::uuid`, request3); err != nil {
		t.Fatalf("age running request: %v", err)
	}
	if _, claimed, err := workerStoreB.ClaimAlertChannelTest(ctx); err != nil || claimed {
		t.Fatalf("expiry sweep claim=(%v,%v)", claimed, err)
	}
	unknown, err := apiStore.GetAlertChannelTestForKind(ctx, orgID, actorID, AlertChannelTelegram, request3)
	if err != nil || unknown.Status != AlertChannelTestUnknown {
		t.Fatalf("unknown result=(%+v,%v)", unknown, err)
	}
	if err := workerStoreA.CompleteAlertChannelTest(ctx, request3, AlertChannelTestSucceeded); !errors.Is(err, ErrAlertChannelTestConflict) {
		t.Fatalf("late completion error=%v", err)
	}
}

func TestAlertDeliveryHistoryIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if ownerURL == "" || apiURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL, TEST_API_DATABASE_URL and TEST_WORKER_DATABASE_URL are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	workerA := openRuntimeIntegrationPool(t, ctx, workerURL)
	workerB := openRuntimeIntegrationPool(t, ctx, workerURL)
	defer ClosePool(apiPool)
	defer ClosePool(workerA)
	defer ClosePool(workerB)
	defer ClosePool(owner)

	const (
		orgID       = "18367000-0000-4000-8000-000000000001"
		otherOrg    = "18367000-0000-4000-8000-000000000002"
		serverID    = "28367000-0000-4000-8000-000000000001"
		otherServer = "28367000-0000-4000-8000-000000000002"
		finding1    = "38367000-0000-4000-8000-000000000001"
		finding2    = "38367000-0000-4000-8000-000000000002"
		finding3    = "38367000-0000-4000-8000-000000000003"
		attempt1    = "48367000-0000-4000-8000-000000000001"
		attempt2    = "48367000-0000-4000-8000-000000000002"
		attempt3    = "48367000-0000-4000-8000-000000000003"
	)
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES
      ($1::uuid,'M4.367a integration'),($2::uuid,'M4.367a other')`, orgID, otherOrg); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM alert_delivery_attempts WHERE org_id IN ($1::uuid,$2::uuid)`, orgID, otherOrg)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgID, otherOrg)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverID, otherServer)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgID, otherOrg)
	}
	defer cleanup()
	if _, err := owner.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status) VALUES
      ($1::uuid,$2::uuid,'m4367','online'),($3::uuid,$4::uuid,'m4367-other','online')`,
		serverID, orgID, otherServer, otherOrg); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO findings(id,org_id,server_id,type,title) VALUES
      ($1::uuid,$2::uuid,$3::uuid,'process','M4.367 first'),
      ($4::uuid,$2::uuid,$3::uuid,'process','M4.367 second'),
      ($5::uuid,$2::uuid,$3::uuid,'process','M4.367 stale running')`,
		finding1, orgID, serverID, finding2, finding3); err != nil {
		t.Fatalf("insert findings: %v", err)
	}

	apiStore := NewWithPool(apiPool, nil)
	workerStoreA := NewWithPool(workerA, nil)
	workerStoreB := NewWithPool(workerB, nil)
	first := AlertDeliveryAttempt{ID: attempt1, OrgID: orgID, FindingID: finding1, Kind: AlertChannelTelegram}
	results := make(chan error, 2)
	for _, worker := range []*Postgres{workerStoreA, workerStoreB} {
		worker := worker
		go func() { results <- worker.StartAlertDelivery(ctx, first) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent start: %v", err)
		}
	}
	if err := workerStoreA.CompleteAlertDelivery(ctx, AlertDeliveryCompletion{
		AlertDeliveryAttempt: first, Status: AlertDeliveryAccepted,
	}); err != nil {
		t.Fatalf("complete succeeded: %v", err)
	}
	if err := workerStoreB.CompleteAlertDelivery(ctx, AlertDeliveryCompletion{
		AlertDeliveryAttempt: first, Status: AlertDeliveryUnknown,
	}); !errors.Is(err, ErrInvalidAlertDeliveryHistory) {
		t.Fatalf("conflicting terminal completion=%v", err)
	}

	second := AlertDeliveryAttempt{ID: attempt2, OrgID: orgID, FindingID: finding2, Kind: AlertChannelWebhook}
	if err := workerStoreA.CompleteAlertDelivery(ctx, AlertDeliveryCompletion{
		AlertDeliveryAttempt: second, Status: AlertDeliveryUnknown,
	}); err != nil {
		t.Fatalf("complete without observed start: %v", err)
	}
	third := AlertDeliveryAttempt{ID: attempt3, OrgID: orgID, FindingID: finding3, Kind: AlertChannelTelegram}
	if err := workerStoreA.StartAlertDelivery(ctx, third); err != nil {
		t.Fatalf("start stale running: %v", err)
	}
	if _, err := owner.Exec(ctx, `UPDATE alert_delivery_attempts
      SET attempted_at=statement_timestamp()-interval '3 minutes' WHERE id=$1::uuid`, attempt3); err != nil {
		t.Fatalf("age running attempt: %v", err)
	}

	items, err := apiStore.ListAlertDeliveryHistory(ctx, AlertDeliveryHistoryQuery{OrgID: orgID, Limit: 10})
	if err != nil || len(items) != 3 {
		t.Fatalf("list tenant history=(%+v,%v)", items, err)
	}
	statuses := map[string]string{}
	for _, item := range items {
		statuses[item.ID] = item.Status
	}
	if statuses[attempt1] != AlertDeliveryAccepted || statuses[attempt2] != AlertDeliveryUnknown ||
		statuses[attempt3] != AlertDeliveryUnknown {
		t.Fatalf("projected statuses=%v", statuses)
	}
	other, err := apiStore.ListAlertDeliveryHistory(ctx, AlertDeliveryHistoryQuery{OrgID: otherOrg, Limit: 10})
	if err != nil || len(other) != 0 {
		t.Fatalf("cross-tenant history=(%+v,%v)", other, err)
	}
}

// TestMFAVerificationTimeIntegration proves the production Store returns a
// database clock value rather than an API process clock. The comparison itself
// is performed by PostgreSQL so a skewed test host clock is not an authority.
func TestMFAVerificationTimeIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	got, err := openServiceIntegrationStore(t, ctx, apiIntegrationService).CurrentMFAVerificationTime(ctx)
	if err != nil {
		t.Fatalf("CurrentMFAVerificationTime: %v", err)
	}
	var closeToDatabaseNow bool
	if err := raw.QueryRow(ctx, `SELECT abs(extract(epoch FROM ($1::timestamptz-statement_timestamp()))) < 5`, got).
		Scan(&closeToDatabaseNow); err != nil {
		t.Fatalf("compare database time: %v", err)
	}
	if !closeToDatabaseNow {
		t.Fatal("MFA verification time did not originate from the current database clock")
	}
}

// TestPostgresRuntimeDeadlineIntegration 在调用方显式提供的一次性数据库上验证运行期
// adapter，而非只验证受控 fake：连接池等待、流式 rows 与整个事务共享客户端期限，
// 到期事务仍可用脱离取消的清理窗口回滚并释放连接。
func TestPostgresRuntimeDeadlineIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	baseCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, baseCtx, rawURL)
	defer ClosePool(raw)

	// 单连接被占用时，调用方更早 deadline 必须先于生产 45 秒预算停止 Acquire 等待。
	held, err := raw.Acquire(baseCtx)
	if err != nil {
		t.Fatalf("Acquire held connection: %v", err)
	}
	poolWaitBoundary := newPostgresDeadlinePoolWithWindows(raw, time.Second, 200*time.Millisecond)
	waitCtx, stopWait := context.WithTimeout(context.Background(), 120*time.Millisecond)
	var one int
	err = poolWaitBoundary.QueryRow(waitCtx, "SELECT 1").Scan(&one)
	stopWait()
	held.Release()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pool wait error=%v, want caller deadline", err)
	}
	assertRuntimePoolHealthy(t, poolWaitBoundary)

	// Query 返回后 deadline 必须继续覆盖 rows.Next；不能在 Query 返回时提前 cancel，
	// 也不能因逐行读取而刷新完整预算。
	rowsBoundary := newPostgresDeadlinePoolWithWindows(raw, 180*time.Millisecond, 100*time.Millisecond)
	rows, err := rowsBoundary.Query(context.Background(),
		"SELECT i, pg_sleep(0.05) FROM generate_series(1,20) AS i")
	if err != nil {
		t.Fatalf("slow rows Query: %v", err)
	}
	seen := 0
	for rows.Next() {
		var i int
		var slept any
		if err := rows.Scan(&i, &slept); err != nil {
			break
		}
		seen++
	}
	if seen >= 20 || !errors.Is(rows.Err(), context.DeadlineExceeded) {
		t.Fatalf("slow rows seen=%d error=%v, want partial deadline", seen, rows.Err())
	}
	rows.Close()
	assertRuntimePoolHealthy(t, rowsBoundary)

	// 两条语句共享 Begin 时建立的一次期限；第二条不得获得新的 180ms。
	txBoundary := newPostgresDeadlinePoolWithWindows(raw, 180*time.Millisecond, 100*time.Millisecond)
	tx, err := txBoundary.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin shared deadline: %v", err)
	}
	if _, err := tx.Exec(context.Background(), "SELECT pg_sleep(0.11)"); err != nil {
		t.Fatalf("first tx statement: %v", err)
	}
	if _, err := tx.Exec(context.Background(), "SELECT pg_sleep(0.11)"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second tx statement error=%v, want shared deadline", err)
	}
	_ = tx.Rollback(context.Background())
	assertRuntimePoolHealthy(t, txBoundary)

	// 在事务空闲时让总期限自然到期；Commit 必须拒绝完成不明操作，而 Rollback
	// 使用 fresh cleanup context，不能复用已经 deadline exceeded 的事务 context。
	cleanupBoundary := newPostgresDeadlinePoolWithWindows(raw, 120*time.Millisecond, 500*time.Millisecond)
	tx, err = cleanupBoundary.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin cleanup transaction: %v", err)
	}
	if _, err := tx.Exec(context.Background(), "SELECT 1"); err != nil {
		t.Fatalf("cleanup transaction statement: %v", err)
	}
	time.Sleep(160 * time.Millisecond)
	if err := tx.Commit(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired Commit error=%v, want deadline", err)
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatalf("detached Rollback: %v", err)
	}
	assertRuntimePoolHealthy(t, cleanupBoundary)

	var idleTransactions int
	if err := raw.QueryRow(baseCtx,
		`SELECT count(*) FROM pg_stat_activity
		  WHERE datname=current_database() AND state='idle in transaction'`,
	).Scan(&idleTransactions); err != nil {
		t.Fatalf("query idle transactions: %v", err)
	}
	if idleTransactions != 0 {
		t.Fatalf("idle transactions=%d, want 0", idleTransactions)
	}
}

// TestListFindingsBoundaryIntegration 用真实 PostgreSQL 证明读边界依据 JSON 文本成本，
// 而不是可被 TOAST/JSONB 压缩掩盖的磁盘尺寸；坏行只返回固定整页失败。
func TestListFindingsBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1320000-0000-0000-0000-000000000001"
		serverID = "f1320000-0000-0000-0000-000000000002"
	)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.132 boundary') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert test organization: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	insert := func(title string, entitiesBytes int) {
		t.Helper()
		if _, err := raw.Exec(ctx,
			`INSERT INTO findings
			 (org_id,server_id,type,title,description,score,confidence,severity,status,entities,ai_summary)
			 VALUES ($1::uuid,$2::uuid,'process',$3,'ok',80,0.8,'high','open',
			         jsonb_build_object('blob',repeat('x',$4)),'ok')`,
			orgID, serverID, title, entitiesBytes,
		); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
	}
	clear := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear findings: %v", err)
		}
	}

	insert(strings.Repeat("t", MaxFindingTitleBytes), 1024)
	if got, err := store.ListFindings(ctx, FindingQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact boundary list=(%d,%v)", len(got), err)
	}
	clear()

	insert(strings.Repeat("t", MaxFindingTitleBytes+1), 1024)
	if got, err := store.ListFindings(ctx, FindingQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidFindingList) || got != nil {
		t.Fatalf("oversized title list=(%v,%v), want fixed whole-page failure", got, err)
	}
	clear()

	insert("compressed-json", MaxFindingEntitiesJSONBytes+1)
	var diskBytes, textBytes int
	if err := raw.QueryRow(ctx,
		`SELECT pg_column_size(entities),octet_length(entities::text)
		   FROM findings WHERE org_id=$1::uuid`, orgID,
	).Scan(&diskBytes, &textBytes); err != nil {
		t.Fatalf("measure compressed JSONB: %v", err)
	}
	if diskBytes >= textBytes || textBytes <= MaxFindingEntitiesJSONBytes {
		t.Fatalf("compression precondition disk=%d text=%d", diskBytes, textBytes)
	}
	if got, err := store.ListFindings(ctx, FindingQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidFindingList) || got != nil {
		t.Fatalf("compressed oversized JSON list=(%v,%v), want fixed whole-page failure", got, err)
	}
}

// TestFindingStatusConcurrencyIntegration 用两个独立调用证明同一版本只能完成一项
// 状态变更；胜者的状态、版本与审计在同一事务可见，败者固定为版本冲突。
func TestFindingStatusConcurrencyIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID      = "f2460000-0000-4000-8000-000000000001"
		userID     = "f2460000-0000-4000-8000-000000000002"
		serverID   = "f2460000-0000-4000-8000-000000000003"
		findingID  = "f2460000-0000-4000-8000-000000000004"
		assigneeID = "f2460000-0000-4000-8000-000000000005"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM user_notifications WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4246')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'m4246-analyst','$argon2id$bounded','analyst',true)`, userID, orgID); err != nil {
		t.Fatalf("seed actor: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'m4363-assignee','$argon2id$bounded','analyst',true)`, assigneeID, orgID); err != nil {
		t.Fatalf("seed assignee: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status,assignee_user_id)
		VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4246',80,0.8,'high','open',$4::uuid)`,
		findingID, orgID, serverID, assigneeID); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	type outcome struct {
		result FindingStatusResult
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	for _, status := range []string{"contained", "resolved"} {
		status := status
		go func() {
			<-start
			result, err := store.UpdateFindingStatus(context.Background(), FindingStatusUpdate{
				OrgID: orgID, ActorUserID: userID, FindingID: findingID,
				Status: status, ExpectedVersion: 1,
			})
			outcomes <- outcome{result: result, err: err}
		}()
	}
	close(start)
	successes, conflicts := 0, 0
	var winner FindingStatusResult
	for range 2 {
		out := <-outcomes
		switch {
		case out.err == nil:
			successes++
			winner = out.result
		case errors.Is(out.err, ErrFindingStatusVersionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent outcome: result=%+v err=%v", out.result, out.err)
		}
	}
	if successes != 1 || conflicts != 1 || winner.Version != 2 {
		t.Fatalf("successes=%d conflicts=%d winner=%+v", successes, conflicts, winner)
	}
	var status string
	var version, audits, notifications, sourceMatches int64
	if err := raw.QueryRow(ctx, `SELECT status::text,version FROM findings WHERE id=$1::uuid`, findingID).
		Scan(&status, &version); err != nil {
		t.Fatalf("read finding: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
		WHERE org_id=$1::uuid AND target_id=$2 AND action='finding.status_changed'`, orgID, findingID).
		Scan(&audits); err != nil {
		t.Fatalf("count audits: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*),count(a.id)
		FROM user_notifications n
		LEFT JOIN audit_logs a ON a.id=n.source_audit_id
		 AND a.org_id=n.org_id AND a.action='finding.status_changed'
		WHERE n.org_id=$1::uuid AND n.recipient_user_id=$2::uuid
		 AND n.finding_id=$3::uuid AND n.kind='status_changed'`, orgID, assigneeID, findingID).
		Scan(&notifications, &sourceMatches); err != nil {
		t.Fatalf("count notifications: %v", err)
	}
	if status != winner.Status || version != winner.Version || audits != 1 ||
		notifications != 1 || sourceMatches != 1 {
		t.Fatalf("persisted=(%s,%d,audits=%d,notifications=%d,sources=%d) winner=%+v",
			status, version, audits, notifications, sourceMatches, winner)
	}
	history, err := store.ListFindingStatusHistory(ctx, FindingStatusHistoryQuery{
		OrgID: orgID, FindingID: findingID, Limit: 1,
	})
	if err != nil || len(history) != 1 || history[0].ActorUserID != userID ||
		history[0].ActorUsername != "m4246-analyst" || history[0].FromStatus != "open" ||
		history[0].ToStatus != winner.Status || history[0].FromVersion != 1 ||
		history[0].ToVersion != 2 {
		t.Fatalf("history=%+v err=%v", history, err)
	}
}

// TestFindingAssignmentConcurrencyIntegration 用真实 PostgreSQL 证明负责人候选仅来自
// 同组织有效用户、独立 assignment_version 只允许一个并发胜者，且审计与写入同事务。
func TestFindingAssignmentConcurrencyIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := NewWithPool(raw, nil)

	const (
		orgID     = "f2480000-0000-4000-8000-000000000001"
		actorID   = "f2480000-0000-4000-8000-000000000002"
		userAID   = "f2480000-0000-4000-8000-000000000003"
		userBID   = "f2480000-0000-4000-8000-000000000004"
		serverID  = "f2480000-0000-4000-8000-000000000005"
		findingID = "f2480000-0000-4000-8000-000000000006"
	)
	// M4.491a：M4.260a 起分配通知以 source_audit_id 引用审计，并引用 Finding 与收件人；
	// 必须先删通知，否则整条清理链被外键阻断并残留组织行，重跑时组织主键冲突。
	// 建夹具前先清一次，使旧版清理留下的残留不会让首次重跑失败。
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupFindingCollaborationOrg(cleanupCtx, raw, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4248')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$4::uuid,'actor','$argon2id$bounded','analyst',true),
		($2::uuid,$4::uuid,'alice','$argon2id$bounded','analyst',true),
		($3::uuid,$4::uuid,'bob','$argon2id$bounded','viewer',true)`, actorID, userAID, userBID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status)
		VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4248',80,0.8,'high','open')`,
		findingID, orgID, serverID); err != nil {
		t.Fatal(err)
	}
	users, err := store.ListAssignableFindingUsers(ctx, orgID)
	if err != nil || len(users) != 3 || users[0].Username != "actor" || users[1].Username != "alice" || users[2].Username != "bob" {
		t.Fatalf("users=%+v err=%v", users, err)
	}

	type outcome struct {
		result FindingAssignment
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	for _, assigneeID := range []string{userAID, userBID} {
		assigneeID := assigneeID
		go func() {
			<-start
			result, err := store.UpdateFindingAssignment(context.Background(), FindingAssignmentUpdate{
				OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
				AssigneeUserID: assigneeID, ExpectedAssignmentVersion: 1,
			})
			outcomes <- outcome{result: result, err: err}
		}()
	}
	close(start)
	var winner FindingAssignment
	successes, conflicts := 0, 0
	for range 2 {
		out := <-outcomes
		if out.err == nil {
			successes++
			winner = out.result
		} else if errors.Is(out.err, ErrFindingAssignmentVersionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected outcome: result=%+v err=%v", out.result, out.err)
		}
	}
	if successes != 1 || conflicts != 1 || winner.AssignmentVersion != 2 {
		t.Fatalf("successes=%d conflicts=%d winner=%+v", successes, conflicts, winner)
	}
	current, err := store.GetFindingAssignment(ctx, orgID, findingID)
	if err != nil || current != winner {
		t.Fatalf("current=%+v winner=%+v err=%v", current, winner, err)
	}
	var audits int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
		WHERE org_id=$1::uuid AND target_id=$2 AND action='finding.assignee_changed'`, orgID, findingID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
	// 写侧事实：唯一审计精确记录未分配→胜者与 1→2 版本链，且 M4.260a 分配通知恰以该
	// 审计为来源。负责人历史读面另由 TestFindingAssignmentHistoryReadIntegration 复现。
	var fromAssignee, toAssignee, fromVersion, toVersion string
	var auditActor string
	var boundNotifications int
	if err := raw.QueryRow(ctx, `SELECT COALESCE(a.detail->>'from_assignee_user_id',''),
		       COALESCE(a.detail->>'to_assignee_user_id',''),
		       COALESCE(a.detail->>'from_assignment_version',''),
		       COALESCE(a.detail->>'to_assignment_version',''),
		       a.user_id::text,
		       (SELECT count(*) FROM user_notifications n
		         WHERE n.source_audit_id=a.id AND n.org_id=a.org_id AND n.kind='assigned'
		           AND n.recipient_user_id::text=a.detail->>'to_assignee_user_id')
		  FROM audit_logs a
		 WHERE a.org_id=$1::uuid AND a.target_id=$2 AND a.action='finding.assignee_changed'`,
		orgID, findingID).Scan(&fromAssignee, &toAssignee, &fromVersion, &toVersion,
		&auditActor, &boundNotifications); err != nil {
		t.Fatalf("read assignment audit: %v", err)
	}
	if fromAssignee != "" || toAssignee != winner.AssigneeUserID || fromVersion != "1" ||
		toVersion != "2" || auditActor != actorID || boundNotifications != 1 {
		t.Fatalf("assignment audit=(%q,%q,%s,%s,%s,notifications=%d) winner=%+v",
			fromAssignee, toAssignee, fromVersion, toVersion, auditActor, boundNotifications, winner)
	}
}

// TestFindingAssignmentHistoryReadIntegration 以生产写函数产生“分配→转交→解除”三条
// 负责人审计，再经真实 API LOGIN 槽读取负责人历史与组织审计目录。
//
// 回归 M4.491a 坐实、M4.493a 修复的读侧缺陷：0069 安全 View 的 finding.assignee_changed
// 分支曾要求 detail 恰有 6 个键且前后负责人均为 JSON string，而写侧自 M4.248a 起只写 4 个
// 键并以 JSON null 表示“未分配”，使负责人历史与组织审计目录整页失败。0105 只让 View 接受
// 既有写入形态，写入格式不变。M4.501a 起三次写入也经同一 API 槽（不再走 owner 池）；
// UpdateFindingAssignment 含 `$4::uuid IS NULL OR EXISTS(users)` 可选分支，故整例在 auto 与
// force_generic_plan 两种会话下各跑一遍。
func TestFindingAssignmentHistoryReadIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runFindingAssignmentHistoryReadIntegration(t, mode) })
	}
}

func runFindingAssignmentHistoryReadIntegration(t *testing.T, planMode string) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	if ownerURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(raw)
	store := openServicePlanModeStore(t, ctx, apiIntegrationService, planMode)

	const (
		orgID     = "f4910000-0000-4000-8000-000000000001"
		actorID   = "f4910000-0000-4000-8000-000000000002"
		aliceID   = "f4910000-0000-4000-8000-000000000003"
		bobID     = "f4910000-0000-4000-8000-000000000004"
		serverID  = "f4910000-0000-4000-8000-000000000005"
		findingID = "f4910000-0000-4000-8000-000000000006"
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupFindingCollaborationOrg(cleanupCtx, raw, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4491')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$4::uuid,'actor','$argon2id$bounded','analyst',true),
		($2::uuid,$4::uuid,'alice','$argon2id$bounded','analyst',true),
		($3::uuid,$4::uuid,'bob','$argon2id$bounded','viewer',true)`, actorID, aliceID, bobID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status)
		VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4491',80,0.8,'high','open')`,
		findingID, orgID, serverID); err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		assignee string
		expected int64
	}{{aliceID, 1}, {bobID, 2}, {"", 3}}
	for _, step := range steps {
		result, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{
			OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
			AssigneeUserID: step.assignee, ExpectedAssignmentVersion: step.expected,
		})
		if err != nil || result.AssigneeUserID != step.assignee || result.AssignmentVersion != step.expected+1 {
			t.Fatalf("assign %q at v%d=(%+v,%v)", step.assignee, step.expected, result, err)
		}
	}

	history, err := store.ListFindingAssignmentHistory(ctx, FindingAssignmentHistoryQuery{
		OrgID: orgID, FindingID: findingID,
	})
	if err != nil || len(history) != 3 {
		t.Fatalf("assignment history=%+v err=%v", history, err)
	}
	want := []struct {
		from, to string
		version  int64
	}{{bobID, "", 3}, {aliceID, bobID, 2}, {"", aliceID, 1}}
	for i, item := range history {
		if item.ActorUserID != actorID || item.FromAssigneeUserID != want[i].from ||
			item.ToAssigneeUserID != want[i].to || item.FromVersion != want[i].version ||
			item.ToVersion != want[i].version+1 {
			t.Fatalf("assignment history[%d]=%+v", i, item)
		}
	}

	activities, err := store.ListAuditActivities(ctx, AuditActivityQuery{OrgID: orgID, Limit: 25})
	if err != nil || len(activities) != 3 {
		t.Fatalf("audit activities=%+v err=%v", activities, err)
	}
	for i, item := range activities {
		if item.Action != "finding.assignee_changed" || item.TargetID != findingID ||
			item.FromAssigneeUserID != want[i].from || item.ToAssigneeUserID != want[i].to {
			t.Fatalf("audit activity[%d]=%+v", i, item)
		}
	}
}

// TestFindingAuditWritesAPIRoleIntegration 经生产 API LOGIN 槽（认证后 SET ROLE 到
// sentineledr-api）依次执行单条负责人、单条状态、批量负责人与批量状态四条写路径，证明
// 状态/负责人、审计与通知真实提交，通知 source_audit_id 精确指向同 Finding 同类审计，并
// 再经同一 API 槽读回负责人历史与组织审计目录。
//
// 回归 M4.491a 坐实、M4.493a 修复的写侧缺陷：四条路径曾以 `INSERT INTO audit_logs ...
// RETURNING id` 取得通知来源，而 0069 已撤销 API capability 对 audit_logs 全部原始列
// （含 id）的 SELECT，PostgreSQL 要求 RETURNING 列具备 SELECT 权限，故固定 42501、整事务
// 回滚。现改为预分配审计 identity，不放宽任何读权限；既有并发用例以 owner 池写入，覆盖
// 不到该 ACL。
func TestFindingAuditWritesAPIRoleIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(raw)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)
	store := NewWithPool(apiPool, nil)

	const (
		orgID     = "f4911000-0000-4000-8000-000000000001"
		actorID   = "f4911000-0000-4000-8000-000000000002"
		aliceID   = "f4911000-0000-4000-8000-000000000003"
		serverID  = "f4911000-0000-4000-8000-000000000004"
		findingID = "f4911000-0000-4000-8000-000000000005"
		bobID     = "f4911000-0000-4000-8000-000000000006"
		findingB  = "f4911000-0000-4000-8000-000000000007"
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupFindingCollaborationOrg(cleanupCtx, raw, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4491-api')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$3::uuid,'actor','$argon2id$bounded','analyst',true),
		($2::uuid,$3::uuid,'alice','$argon2id$bounded','analyst',true),
		($4::uuid,$3::uuid,'bob','$argon2id$bounded','analyst',true)`, actorID, aliceID, orgID, bobID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status) VALUES
		($1::uuid,$2::uuid,$3::uuid,'process','m4491-api',80,0.8,'high','open'),
		($4::uuid,$2::uuid,$3::uuid,'process','m4493-api-b',80,0.8,'high','open')`,
		findingID, orgID, serverID, findingB); err != nil {
		t.Fatal(err)
	}

	assigned, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		AssigneeUserID: aliceID, ExpectedAssignmentVersion: 1,
	})
	if err != nil || assigned.AssignmentVersion != 2 {
		t.Fatalf("API assignment=(%+v,%v)", assigned, err)
	}
	status, err := store.UpdateFindingStatus(ctx, FindingStatusUpdate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		Status: "investigating", ExpectedVersion: 1,
	})
	if err != nil || status.Version != 2 {
		t.Fatalf("API status=(%+v,%v)", status, err)
	}
	batchAssigned, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, AssigneeUserID: bobID,
		Items: []FindingAssignmentBatchItem{
			{FindingID: findingB, ExpectedAssignmentVersion: 1},
			{FindingID: findingID, ExpectedAssignmentVersion: 2},
		},
	})
	if err != nil || batchAssigned.Count != 2 || batchAssigned.Items[0].AssignmentVersion != 2 ||
		batchAssigned.Items[1].AssignmentVersion != 3 {
		t.Fatalf("API batch assignment=(%+v,%v)", batchAssigned, err)
	}
	batchStatus, err := store.BatchUpdateFindingStatus(ctx, FindingStatusBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, Status: "resolved",
		Items: []FindingStatusBatchItem{
			{FindingID: findingID, ExpectedVersion: 2},
			{FindingID: findingB, ExpectedVersion: 1},
		},
	})
	if err != nil || batchStatus.Count != 2 || batchStatus.Items[0].Version != 3 || batchStatus.Items[1].Version != 2 {
		t.Fatalf("API batch status=(%+v,%v)", batchStatus, err)
	}

	// 6 条审计：Finding A 单条负责人/状态 + 批量负责人/状态；Finding B 批量负责人/状态。
	// 6 条通知：每次负责人变更通知新负责人，每次状态由非负责人 actor 改变时通知当前负责人。
	// 每条通知必须绑定一条同组织、同 Finding、与通知类别对应的审计，且来源互不重复。
	var audits, notifications, bound, distinctSources int
	if err := raw.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid),
		  (SELECT count(*) FROM user_notifications WHERE org_id=$1::uuid),
		  (SELECT count(*) FROM user_notifications n JOIN audit_logs a ON a.id=n.source_audit_id
		    WHERE n.org_id=$1::uuid AND a.org_id=n.org_id AND a.target_type='finding'
		      AND a.target_id=n.finding_id::text AND a.user_id=$2::uuid
		      AND ((n.kind='assigned' AND a.action='finding.assignee_changed'
		            AND a.detail->>'to_assignee_user_id'=n.recipient_user_id::text)
		        OR (n.kind='status_changed' AND a.action='finding.status_changed'))),
		  (SELECT count(DISTINCT source_audit_id) FROM user_notifications WHERE org_id=$1::uuid)`,
		orgID, actorID).Scan(&audits, &notifications, &bound, &distinctSources); err != nil {
		t.Fatal(err)
	}
	if audits != 6 || notifications != 6 || bound != 6 || distinctSources != 6 {
		t.Fatalf("audits=%d notifications=%d bound=%d distinct=%d, want 6/6/6/6",
			audits, notifications, bound, distinctSources)
	}

	// 同一 API 槽读回：负责人历史按 audit identity 倒序形成连续链，组织审计目录整页有效。
	history, err := store.ListFindingAssignmentHistory(ctx, FindingAssignmentHistoryQuery{
		OrgID: orgID, FindingID: findingID,
	})
	if err != nil || len(history) != 2 || history[0].FromAssigneeUserID != aliceID ||
		history[0].ToAssigneeUserID != bobID || history[0].FromVersion != 2 ||
		history[1].FromAssigneeUserID != "" || history[1].ToAssigneeUserID != aliceID ||
		history[1].FromVersion != 1 {
		t.Fatalf("API assignment history=%+v err=%v", history, err)
	}
	activities, err := store.ListAuditActivities(ctx, AuditActivityQuery{OrgID: orgID, Limit: 25})
	if err != nil || len(activities) != 6 {
		t.Fatalf("API audit activities=%+v err=%v", activities, err)
	}
}

// TestFindingAssignmentBatchAtomicityIntegration 用真实PostgreSQL证明批量负责人变更
// 全有或全无、按请求顺序返回，并让同目标响应丢失重放保持无审计幂等。被测 Store 经 API 槽
// 执行；批量 SQL 含 `$4::uuid IS NULL OR EXISTS(users)` 可选分支，故两种计划模式各跑一遍。
func TestFindingAssignmentBatchAtomicityIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runFindingAssignmentBatchAtomicityIntegration(t, mode) })
	}
}

func runFindingAssignmentBatchAtomicityIntegration(t *testing.T, planMode string) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServicePlanModeStore(t, ctx, apiIntegrationService, planMode)

	const (
		orgID      = "f2510000-0000-4000-8000-000000000001"
		actorID    = "f2510000-0000-4000-8000-000000000002"
		assigneeID = "f2510000-0000-4000-8000-000000000003"
		serverID   = "f2510000-0000-4000-8000-000000000004"
		findingA   = "f2510000-0000-4000-8000-000000000005"
		findingB   = "f2510000-0000-4000-8000-000000000006"
	)
	// 分派会产生以审计为来源的通知；必须先删通知再删审计，否则外键阻挡会残留组织行，
	// 使同库重跑在建夹具时主键冲突。建夹具前先清一次，兜底上一轮异常中断的残留。
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupFindingCollaborationOrg(cleanupCtx, raw, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4251')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$3::uuid,'actor','$argon2id$bounded','analyst',true),
		($2::uuid,$3::uuid,'alice','$argon2id$bounded','analyst',true)`, actorID, assigneeID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status) VALUES
		($1::uuid,$3::uuid,$4::uuid,'process','a',80,0.8,'high','open'),
		($2::uuid,$3::uuid,$4::uuid,'process','b',80,0.8,'high','open')`,
		findingA, findingB, orgID, serverID); err != nil {
		t.Fatal(err)
	}
	items := []FindingAssignmentBatchItem{
		{FindingID: findingB, ExpectedAssignmentVersion: 1},
		{FindingID: findingA, ExpectedAssignmentVersion: 1},
	}
	result, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, AssigneeUserID: assigneeID, Items: items,
	})
	if err != nil || result.Count != 2 || result.Items[0].FindingID != findingB ||
		result.Items[1].FindingID != findingA || result.Items[0].AssignmentVersion != 2 ||
		result.Items[1].AssignmentVersion != 2 {
		t.Fatalf("result=%+v err=%v", result, err)
	}

	// Same-target replay deliberately carries stale versions and must converge.
	replay, err := store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, AssigneeUserID: assigneeID, Items: items,
	})
	if err != nil || replay.Items[0].AssignmentVersion != 2 || replay.Items[1].AssignmentVersion != 2 {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}

	// One stale changing item rolls back the otherwise-valid unassignment of both.
	_, err = store.BatchUpdateFindingAssignment(ctx, FindingAssignmentBatchUpdate{
		OrgID: orgID, ActorUserID: actorID, Items: []FindingAssignmentBatchItem{
			{FindingID: findingA, ExpectedAssignmentVersion: 2},
			{FindingID: findingB, ExpectedAssignmentVersion: 1},
		},
	})
	if !errors.Is(err, ErrFindingAssignmentVersionConflict) {
		t.Fatalf("conflict error=%v", err)
	}
	var assigned, audits int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM findings
		WHERE org_id=$1::uuid AND assignee_user_id=$2::uuid AND assignee_version=2`, orgID, assigneeID).
		Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
		WHERE org_id=$1::uuid AND action='finding.assignee_changed'`, orgID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if assigned != 2 || audits != 2 {
		t.Fatalf("assigned=%d audits=%d, want 2/2", assigned, audits)
	}
}

// TestFindingCommentIdempotencyIntegration 用真实PostgreSQL证明并发相同request_id只
// 追加一行、响应丢失重试返回原identity，且不同正文不能覆盖不可变证据。
func TestFindingCommentIdempotencyIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	const (
		orgID      = "f2490000-0000-4000-8000-000000000001"
		actorID    = "f2490000-0000-4000-8000-000000000002"
		serverID   = "f2490000-0000-4000-8000-000000000003"
		findingID  = "f2490000-0000-4000-8000-000000000004"
		requestID  = "f2490000-0000-4000-8000-000000000005"
		assigneeID = "f2490000-0000-4000-8000-000000000006"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM user_notifications WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM finding_comments WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4249')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'analyst','$argon2id$bounded','analyst',true)`, actorID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'assignee','$argon2id$bounded','analyst',true)`, assigneeID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status,assignee_user_id)
		VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4249',80,0.8,'high','open',$4::uuid)`,
		findingID, orgID, serverID, assigneeID); err != nil {
		t.Fatal(err)
	}
	create := FindingCommentCreate{OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		RequestID: requestID, Body: "正在核查\n请保留现场"}
	type outcome struct {
		result FindingCommentWriteResult
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			result, err := store.CreateFindingComment(context.Background(), create)
			outcomes <- outcome{result: result, err: err}
		}()
	}
	close(start)
	inserted := 0
	var commentID string
	for range 2 {
		out := <-outcomes
		if out.err != nil {
			t.Fatal(out.err)
		}
		if out.result.Inserted {
			inserted++
		}
		if commentID == "" {
			commentID = out.result.Comment.CommentID
		} else if out.result.Comment.CommentID != commentID {
			t.Fatalf("comment identities diverged: %s != %s", out.result.Comment.CommentID, commentID)
		}
	}
	if inserted != 1 {
		t.Fatalf("inserted=%d", inserted)
	}
	var notifications, sourceMatches int64
	if err := raw.QueryRow(ctx, `SELECT count(*),count(fc.id)
		FROM user_notifications n
		LEFT JOIN finding_comments fc ON fc.id=n.source_comment_id
		 AND fc.org_id=n.org_id AND fc.finding_id=n.finding_id
		WHERE n.org_id=$1::uuid AND n.recipient_user_id=$2::uuid
		 AND n.finding_id=$3::uuid AND n.kind='comment_added'`, orgID, assigneeID, findingID).
		Scan(&notifications, &sourceMatches); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 || sourceMatches != 1 {
		t.Fatalf("notifications=%d sourceMatches=%d", notifications, sourceMatches)
	}
	items, err := store.ListFindingComments(ctx, FindingCommentQuery{OrgID: orgID, FindingID: findingID})
	if err != nil || len(items) != 1 || items[0].CommentID != commentID {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	if _, err := store.CreateFindingComment(ctx, FindingCommentCreate{OrgID: orgID,
		ActorUserID: actorID, FindingID: findingID, RequestID: requestID, Body: "different"}); !errors.Is(err, ErrFindingCommentRequestConflict) {
		t.Fatalf("conflict err=%v", err)
	}
	if _, err := raw.Exec(ctx, `UPDATE users SET is_active=false WHERE id=$1::uuid`, actorID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `UPDATE findings SET assignee_user_id=NULL WHERE id=$1::uuid`, findingID); err != nil {
		t.Fatal(err)
	}
	replay, err := store.CreateFindingComment(ctx, create)
	if err != nil || replay.Inserted || replay.Comment.CommentID != commentID {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM user_notifications
		WHERE org_id=$1::uuid AND finding_id=$2::uuid AND kind='comment_added'`, orgID, findingID).
		Scan(&notifications); err != nil || notifications != 1 {
		t.Fatalf("replay notifications=%d err=%v", notifications, err)
	}
}

// TestNotificationPreferencesIntegration proves the real PostgreSQL default,
// response-loss replay, mandatory assignment, future-only suppression and the
// shared recipient-lock ordering between a preference change and status write.
func TestNotificationPreferencesIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	control := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(control)
	observer := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(observer)
	prefPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(prefPool)
	eventPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(eventPool)
	prefStore := NewWithPool(prefPool, nil)
	eventStore := NewWithPool(eventPool, nil)

	const (
		orgID      = "f3650000-0000-4000-8000-000000000001"
		actorID    = "f3650000-0000-4000-8000-000000000002"
		assigneeID = "f3650000-0000-4000-8000-000000000003"
		serverID   = "f3650000-0000-4000-8000-000000000004"
		findingID  = "f3650000-0000-4000-8000-000000000005"
		requestA   = "f3650000-0000-4000-8000-000000000006"
		requestB   = "f3650000-0000-4000-8000-000000000007"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = control.Exec(cleanupCtx, `DELETE FROM user_notifications WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM user_notification_preferences WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM finding_comments WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = control.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := control.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4365')`, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		($1::uuid,$3::uuid,'actor365','$argon2id$bounded','analyst',true),
		($2::uuid,$3::uuid,'assignee365','$argon2id$bounded','analyst',true)`, actorID, assigneeID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Exec(ctx, `INSERT INTO findings
		(id,org_id,server_id,type,title,score,confidence,severity,status) VALUES
		($1::uuid,$2::uuid,$3::uuid,'process','m4365',80,0.8,'high','open')`, findingID, orgID, serverID); err != nil {
		t.Fatal(err)
	}

	defaults, err := prefStore.GetNotificationPreferences(ctx, orgID, assigneeID)
	if err != nil || defaults != DefaultNotificationPreferences() {
		t.Fatalf("defaults=%+v err=%v", defaults, err)
	}
	muted, err := prefStore.UpdateNotificationPreferences(ctx, NotificationPreferencesUpdate{
		OrgID: orgID, RecipientUserID: assigneeID, ExpectedVersion: 0,
		StatusChanged: false, CommentAdded: false,
	})
	if err != nil || muted.Version != 1 || muted.StatusChanged || muted.CommentAdded {
		t.Fatalf("muted=%+v err=%v", muted, err)
	}
	replay, err := prefStore.UpdateNotificationPreferences(ctx, NotificationPreferencesUpdate{
		OrgID: orgID, RecipientUserID: assigneeID, ExpectedVersion: 0,
		StatusChanged: false, CommentAdded: false,
	})
	if err != nil || replay.Version != 1 {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}

	if _, err := eventStore.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		AssigneeUserID: assigneeID, ExpectedAssignmentVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eventStore.UpdateFindingStatus(ctx, FindingStatusUpdate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		Status: "investigating", ExpectedVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if result, err := eventStore.CreateFindingComment(ctx, FindingCommentCreate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		RequestID: requestA, Body: "muted comment",
	}); err != nil || !result.Inserted {
		t.Fatalf("muted comment=%+v err=%v", result, err)
	}
	var assigned, statusChanged, commentAdded int
	if err := control.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE kind='assigned'),
		count(*) FILTER (WHERE kind='status_changed'),
		count(*) FILTER (WHERE kind='comment_added')
	 FROM user_notifications WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid`, orgID, assigneeID).
		Scan(&assigned, &statusChanged, &commentAdded); err != nil {
		t.Fatal(err)
	}
	if assigned != 1 || statusChanged != 0 || commentAdded != 0 {
		t.Fatalf("muted counts=%d/%d/%d", assigned, statusChanged, commentAdded)
	}

	enabled, err := prefStore.UpdateNotificationPreferences(ctx, NotificationPreferencesUpdate{
		OrgID: orgID, RecipientUserID: assigneeID, ExpectedVersion: 1,
		StatusChanged: true, CommentAdded: true,
	})
	if err != nil || enabled.Version != 2 {
		t.Fatalf("enabled=%+v err=%v", enabled, err)
	}
	if result, err := eventStore.CreateFindingComment(ctx, FindingCommentCreate{
		OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
		RequestID: requestB, Body: "future comment",
	}); err != nil || !result.Inserted {
		t.Fatalf("enabled comment=%+v err=%v", result, err)
	}
	if err := control.QueryRow(ctx, `SELECT count(*) FROM user_notifications
	 WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid AND kind='comment_added'`, orgID, assigneeID).
		Scan(&commentAdded); err != nil || commentAdded != 1 {
		t.Fatalf("future comment count=%d err=%v", commentAdded, err)
	}

	// Hold the Finding row so the status writer cannot reach the recipient lock.
	// The preference update commits first; after release the status write must
	// observe disabled and commit without a notification.
	tx, err := control.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM findings WHERE id=$1::uuid FOR UPDATE`, findingID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	var eventPID int
	if err := eventPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&eventPID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	statusDone := make(chan error, 1)
	go func() {
		_, updateErr := eventStore.UpdateFindingStatus(context.Background(), FindingStatusUpdate{
			OrgID: orgID, ActorUserID: actorID, FindingID: findingID,
			Status: "contained", ExpectedVersion: 2,
		})
		statusDone <- updateErr
	}()
	waitForIntegrationLock(t, ctx, observer, eventPID, "%FROM findings%FOR UPDATE%")
	mutedAgain, err := prefStore.UpdateNotificationPreferences(ctx, NotificationPreferencesUpdate{
		OrgID: orgID, RecipientUserID: assigneeID, ExpectedVersion: 2,
		StatusChanged: false, CommentAdded: false,
	})
	if err != nil || mutedAgain.Version != 3 {
		_ = tx.Rollback(ctx)
		t.Fatalf("muted again=%+v err=%v", mutedAgain, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-statusDone; err != nil {
		t.Fatal(err)
	}
	if err := control.QueryRow(ctx, `SELECT count(*) FROM user_notifications
	 WHERE org_id=$1::uuid AND recipient_user_id=$2::uuid AND kind='status_changed'`, orgID, assigneeID).
		Scan(&statusChanged); err != nil || statusChanged != 0 {
		t.Fatalf("ordered status count=%d err=%v", statusChanged, err)
	}
}

// TestListFindingsCompositeCursorIntegration 用真实 PostgreSQL 证明同一 created_at
// 下的多页结果按 UUID 次序完整推进；每个 Finding 恰好出现一次，不漏项也不重复。
func TestListFindingsCompositeCursorIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1620000-0000-0000-0000-000000000001"
		serverID = "f1620000-0000-0000-0000-000000000002"
	)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.162 cursor') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert test organization: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID); err != nil {
		t.Fatalf("clear old cursor fixtures: %v", err)
	}

	created := time.Date(2026, 8, 18, 1, 2, 3, 456000000, time.UTC)
	want := []string{
		"f1620000-0000-0000-0000-000000000105",
		"f1620000-0000-0000-0000-000000000104",
		"f1620000-0000-0000-0000-000000000103",
		"f1620000-0000-0000-0000-000000000102",
		"f1620000-0000-0000-0000-000000000101",
	}
	for _, id := range want {
		if _, err := raw.Exec(ctx,
			`INSERT INTO findings
			 (id,org_id,server_id,type,title,score,confidence,severity,status,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'process','same timestamp',80,0.8,'high','open',$4)`,
			id, orgID, serverID, created,
		); err != nil {
			t.Fatalf("insert cursor fixture: %v", err)
		}
	}

	query := FindingQuery{OrgID: orgID, Severity: []string{"high"}, Limit: 2}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListFindings(ctx, query)
		if err != nil {
			t.Fatalf("page %d: %v", pageNo+1, err)
		}
		for _, finding := range page {
			if _, duplicate := seen[finding.ID]; duplicate {
				t.Fatalf("duplicate finding across pages: %s", finding.ID)
			}
			seen[finding.ID] = struct{}{}
			got = append(got, finding.ID)
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.Before = last.CreatedAt
		query.BeforeID = last.ID
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("composite pages=%v, want=%v", got, want)
	}
}

// TestListCommandsCompositeCursorIntegration 用真实 PostgreSQL 证明同一 created_at
// 命令跨页时按 UUID 稳定推进；第一页后的更新插入不会令后续页重复或跳过旧快照尾部。
func TestListCommandsCompositeCursorIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1630000-0000-0000-0000-000000000001"
		serverID = "f1630000-0000-0000-0000-000000000002"
		agentID  = "f1630000-0000-0000-0000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.163 command cursor') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert command cursor organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4163-host','online') ON CONFLICT (id) DO NOTHING`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert command cursor server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'online') ON CONFLICT (id) DO NOTHING`,
		agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert command cursor agent: %v", err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID); err != nil {
		t.Fatalf("clear old command cursor fixtures: %v", err)
	}

	created := time.Date(2026, 8, 18, 2, 3, 4, 567000000, time.UTC)
	want := []string{
		"f1630000-0000-0000-0000-000000000105",
		"f1630000-0000-0000-0000-000000000104",
		"f1630000-0000-0000-0000-000000000103",
		"f1630000-0000-0000-0000-000000000102",
		"f1630000-0000-0000-0000-000000000101",
	}
	for _, id := range want {
		if _, err := raw.Exec(ctx,
			`INSERT INTO agent_commands
			 (id,org_id,agent_id,action,target_ip,status,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'block_ip','45.9.148.99','acked',$4)`,
			id, orgID, agentID, created,
		); err != nil {
			t.Fatalf("insert command cursor fixture: %v", err)
		}
	}

	query := CommandQuery{
		OrgID: orgID, AgentID: agentID, Action: []string{CmdBlockIP},
		Status: []string{CmdAcked}, Limit: 2,
	}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListCommands(ctx, query)
		if err != nil {
			t.Fatalf("page %d: %v", pageNo+1, err)
		}
		for _, command := range page {
			if _, duplicate := seen[command.ID]; duplicate {
				t.Fatalf("duplicate command across pages: %s", command.ID)
			}
			seen[command.ID] = struct{}{}
			got = append(got, command.ID)
		}
		if pageNo == 0 {
			if _, err := raw.Exec(ctx,
				`INSERT INTO agent_commands
				 (id,org_id,agent_id,action,target_ip,status,created_at)
				 VALUES ('f1630000-0000-0000-0000-000000000999',$1::uuid,$2::uuid,
				         'block_ip','45.9.148.100','acked',$3)`,
				orgID, agentID, created.Add(time.Second),
			); err != nil {
				t.Fatalf("insert newer command after first page: %v", err)
			}
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.Before = last.CreatedAt
		query.BeforeID = last.ID
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("composite pages=%v, want=%v", got, want)
	}
}

// TestPendingCommandsStableDeliveryIntegration 用真实 PostgreSQL 证明同拍待发命令的
// 选集与返回行序均按数据库 enqueue_seq 严格升序。同拍历史字段与 UUID 不再决定
// 相反防火墙动作的顺序；并发心跳仍不在本轮声明范围内。
//
// M4.501a：空 actor 的自动入队是 Worker responder 路径，经 Worker 槽执行；Pending/Ack 是
// Ingest 心跳路径，经 Ingest 槽执行。入队 SQL 含 `$7::uuid IS NULL OR EXISTS(...)`，两种
// 计划模式各跑一遍。
func TestPendingCommandsStableDeliveryIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runPendingCommandsStableDeliveryIntegration(t, mode) })
	}
}

func runPendingCommandsStableDeliveryIntegration(t *testing.T, planMode string) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	ingest := openServicePlanModeStore(t, ctx, ingestIntegrationService, planMode)
	worker := openServicePlanModeStore(t, ctx, workerIntegrationService, planMode)

	const (
		orgID    = "f1700000-0000-4000-8000-000000000001"
		serverID = "f1700000-0000-4000-8000-000000000002"
		agentID  = "f1700000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.170 pending order')`, orgID,
	); err != nil {
		t.Fatalf("insert pending-order organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4170-host','online')`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert pending-order server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'online')`,
		agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert pending-order agent: %v", err)
	}

	// M4.176a:协作写者不能把 heartbeat 必然拒绝的控制字符 reason 持久化。
	// 该失败发生在 SQL 前，因此命令表仍须为空；合法命令的真实入队另在下方验证。
	if _, err := worker.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentID, Action: CmdBlockIP, IP: "45.9.148.99",
		Reason: "poison\treason", SourceFinding: "",
	}); !errors.Is(err, ErrInvalidCommandRow) {
		t.Fatalf("invalid command row error=%v, want ErrInvalidCommandRow", err)
	}
	var count int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid`, orgID,
	).Scan(&count); err != nil || count != 0 {
		t.Fatalf("commands after invalid enqueue count/error=%d/%v, want 0/nil", count, err)
	}
	validID, err := worker.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentID, Action: CmdBlockIP, IP: "45.9.148.99",
		Reason: "automatic response",
	})
	if err != nil || !validFindingUUID(validID) {
		t.Fatalf("valid command enqueue id/error=%q/%v", validID, err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM agent_commands WHERE id=$1::uuid`, validID); err != nil {
		t.Fatalf("delete valid boundary command: %v", err)
	}

	// M4.177a:owner/历史超长 reason 仍按原顺序参与选集，但 PostgreSQL 只能返回
	// 有界占位与 fields_ok=false；Storage 整批固定失败且不把原文物化为成功值。
	// 本轮不擅自终结该证据，故调用后状态仍是 delivered，随后显式删除测试夹具。
	const poisonID = "f1700000-0000-4000-8000-000000000099"
	if _, err := raw.Exec(ctx,
		`INSERT INTO agent_commands
		 (id,org_id,agent_id,action,target_ip,reason,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'block_ip','45.9.148.98',$4,'pending')`,
		poisonID, orgID, agentID, strings.Repeat("p", MaxCommandReasonBytes+1),
	); err != nil {
		t.Fatalf("insert historical poison command: %v", err)
	}
	if got, err := ingest.PendingCommands(ctx, agentID, 1); got != nil ||
		!errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("historical poison result/error=%v/%v", got, err)
	}
	var poisonStatus string
	if err := raw.QueryRow(ctx,
		`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, poisonID,
	).Scan(&poisonStatus); err != nil || poisonStatus != CmdDelivered {
		t.Fatalf("poison status/error=%q/%v, want delivered/nil", poisonStatus, err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM agent_commands WHERE id=$1::uuid`, poisonID); err != nil {
		t.Fatalf("delete historical poison command: %v", err)
	}

	created := time.Date(2026, 8, 18, 3, 0, 0, 0, time.UTC)
	ids := []string{
		"f1700000-0000-4000-8000-000000000105",
		"f1700000-0000-4000-8000-000000000104",
		"f1700000-0000-4000-8000-000000000103",
		"f1700000-0000-4000-8000-000000000102",
		"f1700000-0000-4000-8000-000000000101",
	}
	actions := []string{CmdBlockIP, CmdUnblockIP, CmdBlockIP, CmdBlockIP, CmdBlockIP}
	ips := []string{"45.9.148.99", "45.9.148.99", "45.9.148.100", "45.9.148.101", "45.9.148.102"}
	for i := range ids {
		if _, err := raw.Exec(ctx,
			`INSERT INTO agent_commands
			 (id,org_id,agent_id,action,target_ip,status,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,$4::response_type_t,$5::inet,'pending',$6)`,
			ids[i], orgID, agentID, actions[i], ips[i], created,
		); err != nil {
			t.Fatalf("insert pending-order command %d: %v", i, err)
		}
	}

	for attempt := 0; attempt < 5; attempt++ {
		commands, err := ingest.PendingCommands(ctx, agentID, 2)
		if err != nil {
			t.Fatalf("attempt %d pending commands: %v", attempt, err)
		}
		if len(commands) != 2 {
			t.Fatalf("attempt %d length=%d, want 2", attempt, len(commands))
		}
		gotIDs := []string{commands[0].ID, commands[1].ID}
		gotActions := []string{commands[0].Action, commands[1].Action}
		if fmt.Sprint(gotIDs) != fmt.Sprint(ids[:2]) || fmt.Sprint(gotActions) != fmt.Sprint(actions[:2]) {
			t.Fatalf("attempt %d ids/actions=%v/%v, want=%v/%v", attempt, gotIDs, gotActions, ids[:2], actions[:2])
		}
		if !commands[0].CreatedAt.Equal(created) || !commands[1].CreatedAt.Equal(created) {
			t.Fatalf("attempt %d created_at=%v/%v, want=%v", attempt, commands[0].CreatedAt, commands[1].CreatedAt, created)
		}
		if commands[0].EnqueueSeq <= 0 || commands[1].EnqueueSeq <= commands[0].EnqueueSeq {
			t.Fatalf("attempt %d enqueue_seq=%d/%d, want strict ascending", attempt, commands[0].EnqueueSeq, commands[1].EnqueueSeq)
		}
	}
	var delivered, pending int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FILTER (WHERE status='delivered'), count(*) FILTER (WHERE status='pending')
		   FROM agent_commands WHERE org_id=$1::uuid`, orgID,
	).Scan(&delivered, &pending); err != nil {
		t.Fatalf("count pending-order statuses: %v", err)
	}
	if delivered != 2 || pending != 3 {
		t.Fatalf("statuses delivered/pending=%d/%d, want 2/3", delivered, pending)
	}

	// M4.180a:Store 直调的畸形或非规范证书 Agent 身份必须在 SQL 前失败，
	// 不能依赖 PostgreSQL UUID cast；命令仍须保持 delivered。
	if err := ingest.AckCommand(ctx, strings.ToUpper(agentID), CommandResult{
		ID: ids[0], Status: CmdAcked,
	}); !errors.Is(err, ErrInvalidCommandResult) {
		t.Fatalf("invalid command agent error=%v, want ErrInvalidCommandResult", err)
	}
	var status string
	if err := raw.QueryRow(ctx,
		`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, ids[0],
	).Scan(&status); err != nil {
		t.Fatalf("read status after invalid agent: %v", err)
	}
	if status != CmdDelivered {
		t.Fatalf("status after invalid agent=%q, want %q", status, CmdDelivered)
	}
	var ackedAt *time.Time
	if err := raw.QueryRow(ctx,
		`SELECT acked_at FROM agent_commands WHERE id=$1::uuid`, ids[0],
	).Scan(&ackedAt); err != nil {
		t.Fatalf("read acked_at after invalid agent: %v", err)
	}
	if ackedAt != nil {
		t.Fatalf("acked_at after invalid agent=%v, want nil", ackedAt)
	}

	// M4.175a:Store 直调的非终态 ACK 必须在 SQL 前失败，不能把 delivered
	// 命令误确认为成功；随后合法 ACK 仍须通过 PostgreSQL 枚举更新终态。
	if err := ingest.AckCommand(ctx, agentID, CommandResult{
		ID: ids[0], Status: CmdPending,
	}); !errors.Is(err, ErrInvalidCommandResult) {
		t.Fatalf("invalid command result error=%v, want ErrInvalidCommandResult", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, ids[0],
	).Scan(&status); err != nil {
		t.Fatalf("read status after invalid result: %v", err)
	}
	if status != CmdDelivered {
		t.Fatalf("status after invalid result=%q, want %q", status, CmdDelivered)
	}
	if err := ingest.AckCommand(ctx, agentID, CommandResult{
		ID: ids[0], Status: CmdAcked,
	}); err != nil {
		t.Fatalf("valid command result: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, ids[0],
	).Scan(&status); err != nil {
		t.Fatalf("read status after valid result: %v", err)
	}
	if status != CmdAcked {
		t.Fatalf("status after valid result=%q, want %q", status, CmdAcked)
	}
}

// TestEnqueueCommandSourceFindingTenantBoundaryIntegration 证明可选 Finding 来源与目标
// Agent 必须属于同一组织。跨租户或缺失来源不得形成命令，也不得泄露其存在性；同租户
// 自动响应与人工空来源继续保持既有入队/去重语义。
func TestEnqueueCommandSourceFindingTenantBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if rawURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_WORKER_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// 空 actor 入队只由 Worker responder 发起；经部署 Worker LOGIN 槽执行，owner 池会
	// 绕过全部 ACL 而掩盖 M4.497a W-1 的 42501（M4.496a）。
	store := NewWithPool(openPlanModeIntegrationPool(t, ctx, workerURL, "force_generic_plan", "sentineledr-worker"), nil)

	const (
		orgA     = "f1810000-0000-4000-8000-000000000001"
		orgB     = "f1810000-0000-4000-8000-000000000002"
		serverA  = "f1810000-0000-4000-8000-000000000003"
		serverB  = "f1810000-0000-4000-8000-000000000004"
		agentA   = "f1810000-0000-4000-8000-000000000005"
		findingA = "f1810000-0000-4000-8000-000000000006"
		findingB = "f1810000-0000-4000-8000-000000000007"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.181 command source A'),($2::uuid,'M4.181 command source B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert source organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$2::uuid,'m4181-a','online'),($3::uuid,$4::uuid,'m4181-b','online')`,
		serverA, orgA, serverB, orgB,
	); err != nil {
		t.Fatalf("insert source servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'online')`, agentA, serverA, orgA,
	); err != nil {
		t.Fatalf("insert source agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO findings (id,org_id,server_id,type,title) VALUES
		 ($1::uuid,$2::uuid,$3::uuid,'network','same tenant'),
		 ($4::uuid,$5::uuid,$6::uuid,'network','other tenant')`,
		findingA, orgA, serverA, findingB, orgB, serverB,
	); err != nil {
		t.Fatalf("insert source findings: %v", err)
	}

	crossID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.99",
		Reason: "automatic response", SourceFinding: findingB,
	})
	if crossID != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant source result/error=%q/%v, want empty ErrNotFound", crossID, err)
	}
	var crossCount int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid AND source_finding=$2::uuid`,
		orgA, findingB,
	).Scan(&crossCount); err != nil || crossCount != 0 {
		t.Fatalf("cross-tenant source count/error=%d/%v, want 0/nil", crossCount, err)
	}

	sameID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.100",
		Reason: "automatic response", SourceFinding: findingA,
	})
	if err != nil || !validFindingUUID(sameID) {
		t.Fatalf("same-tenant source result/error=%q/%v", sameID, err)
	}
	duplicateID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.100",
		Reason: "automatic response", SourceFinding: findingA,
	})
	if err != nil || duplicateID != "" {
		t.Fatalf("same-tenant duplicate result/error=%q/%v, want empty/nil", duplicateID, err)
	}
	emptySourceID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: agentA, Action: CmdUnblockIP, IP: "45.9.148.101",
		Reason: "manual response",
	})
	if err != nil || !validFindingUUID(emptySourceID) {
		t.Fatalf("empty source result/error=%q/%v", emptySourceID, err)
	}
}

// TestEnqueueCommandCurrentAssetAuthorizationIntegration 证明命令入队与 heartbeat/
// PendingCommands 的当前资产授权口径一致：offline/enrolling/degraded 仍可排队，但已
// revoked Agent、revoked 或软删除父 Server 必须在同一写语句中失败且零新增。
func TestEnqueueCommandCurrentAssetAuthorizationIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	if rawURL == "" || workerURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_WORKER_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// 同一 Worker 单连接依次执行 7 次空 actor 入队（4 次接受 + 3 次拒绝），跨过默认
	// 计划缓存第 6 次切换点；资产状态改写仍由 owner 池完成（M4.496a）。
	store := NewWithPool(openPlanModeIntegrationPool(t, ctx, workerURL, "auto", "sentineledr-worker"), nil)

	const (
		orgID     = "f1820000-0000-4000-8000-000000000001"
		serverID  = "f1820000-0000-4000-8000-000000000002"
		agentID   = "f1820000-0000-4000-8000-000000000003"
		findingID = "f1820000-0000-4000-8000-000000000004"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.182 command authorization')`, orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4182','online')`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'online')`,
		agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO findings (id,org_id,server_id,type,title) VALUES
		 ($1::uuid,$2::uuid,$3::uuid,'network','authorized source')`, findingID, orgID, serverID,
	); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	for i, status := range []string{"online", "offline", "enrolling", "degraded"} {
		if _, err := raw.Exec(ctx, `UPDATE agents SET status=$2::agent_status_t WHERE id=$1::uuid`, agentID, status); err != nil {
			t.Fatalf("set compatible agent status %s: %v", status, err)
		}
		id, err := store.EnqueueCommand(ctx, CommandRow{
			OrgID: orgID, AgentID: agentID, Action: CmdBlockIP,
			IP: fmt.Sprintf("45.9.148.%d", 110+i), Reason: "automatic response",
			SourceFinding: findingID,
		})
		if err != nil || !validFindingUUID(id) {
			t.Fatalf("compatible agent status %s result/error=%q/%v", status, id, err)
		}
	}

	assertRejected := func(label, ip string) {
		t.Helper()
		var before int
		if err := raw.QueryRow(ctx, `SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid`, orgID).Scan(&before); err != nil {
			t.Fatalf("%s count before: %v", label, err)
		}
		id, err := store.EnqueueCommand(ctx, CommandRow{
			OrgID: orgID, AgentID: agentID, Action: CmdBlockIP, IP: ip,
			Reason: "automatic response", SourceFinding: findingID,
		})
		if id != "" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s result/error=%q/%v, want empty ErrNotFound", label, id, err)
		}
		var after int
		if err := raw.QueryRow(ctx, `SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid`, orgID).Scan(&after); err != nil {
			t.Fatalf("%s count after: %v", label, err)
		}
		if after != before {
			t.Fatalf("%s command count=%d, want unchanged %d", label, after, before)
		}
	}

	if _, err := raw.Exec(ctx, `UPDATE agents SET status='revoked' WHERE id=$1::uuid`, agentID); err != nil {
		t.Fatalf("revoke agent: %v", err)
	}
	assertRejected("revoked agent", "45.9.148.120")

	if _, err := raw.Exec(ctx, `UPDATE agents SET status='online' WHERE id=$1::uuid`, agentID); err != nil {
		t.Fatalf("restore agent: %v", err)
	}
	if _, err := raw.Exec(ctx, `UPDATE servers SET status='revoked' WHERE id=$1::uuid`, serverID); err != nil {
		t.Fatalf("revoke server: %v", err)
	}
	assertRejected("revoked server", "45.9.148.121")

	if _, err := raw.Exec(ctx, `UPDATE servers SET status='online', deleted_at=now() WHERE id=$1::uuid`, serverID); err != nil {
		t.Fatalf("soft-delete server: %v", err)
	}
	assertRejected("deleted server", "45.9.148.122")
}

// TestEnqueueCommandSourceFindingServerBoundaryIntegration 证明同组织不足以建立命令
// 来源资产关系：非空 SourceFinding 还必须属于目标 Agent 当前绑定的同一 Server。
// findings 不保存 agent_id，因此本测试和生产谓词只声称同 Server，不冒充原始 Agent 证明。
// M4.501a：全部调用均为空 actor 的 Worker responder 路径，经 Worker 槽在两种计划模式下执行。
func TestEnqueueCommandSourceFindingServerBoundaryIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runEnqueueCommandSourceFindingServerBoundaryIntegration(t, mode) })
	}
}

func runEnqueueCommandSourceFindingServerBoundaryIntegration(t *testing.T, planMode string) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServicePlanModeStore(t, ctx, workerIntegrationService, planMode)

	const (
		orgID    = "f1830000-0000-4000-8000-000000000001"
		serverA  = "f1830000-0000-4000-8000-000000000002"
		serverB  = "f1830000-0000-4000-8000-000000000003"
		agentA   = "f1830000-0000-4000-8000-000000000004"
		agentB   = "f1830000-0000-4000-8000-000000000005"
		findingA = "f1830000-0000-4000-8000-000000000006"
		findingB = "f1830000-0000-4000-8000-000000000007"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.183 command source server')`, orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4183-a','online'),($2::uuid,$3::uuid,'m4183-b','online')`,
		serverA, serverB, orgID,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'online'),($2::uuid,$4::uuid,$5::uuid,'online')`,
		agentA, agentB, serverA, serverB, orgID,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO findings (id,org_id,server_id,type,title) VALUES
		 ($1::uuid,$3::uuid,$4::uuid,'network','same server'),
		 ($2::uuid,$3::uuid,$5::uuid,'network','other server')`,
		findingA, findingB, orgID, serverA, serverB,
	); err != nil {
		t.Fatalf("insert findings: %v", err)
	}

	crossID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.130",
		Reason: "automatic response", SourceFinding: findingB,
	})
	if crossID != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-server source result/error=%q/%v, want empty ErrNotFound", crossID, err)
	}
	var crossCount int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM agent_commands WHERE org_id=$1::uuid AND source_finding=$2::uuid`,
		orgID, findingB,
	).Scan(&crossCount); err != nil || crossCount != 0 {
		t.Fatalf("cross-server source count/error=%d/%v, want 0/nil", crossCount, err)
	}

	sameID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.131",
		Reason: "automatic response", SourceFinding: findingA,
	})
	if err != nil || !validFindingUUID(sameID) {
		t.Fatalf("same-server source result/error=%q/%v", sameID, err)
	}
	duplicateID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentA, Action: CmdBlockIP, IP: "45.9.148.131",
		Reason: "automatic response", SourceFinding: findingA,
	})
	if err != nil || duplicateID != "" {
		t.Fatalf("same-server duplicate result/error=%q/%v, want empty/nil", duplicateID, err)
	}
	emptySourceID, err := store.EnqueueCommand(ctx, CommandRow{
		OrgID: orgID, AgentID: agentA, Action: CmdUnblockIP, IP: "45.9.148.132",
		Reason: "manual response",
	})
	if err != nil || !validFindingUUID(emptySourceID) {
		t.Fatalf("empty source result/error=%q/%v", emptySourceID, err)
	}
}

// TestCommandChannelRejectsCrossTenantParentServerIntegration 证明两个单列外键不足以
// 建立资产 lineage：当前 schema 允许 org A 的 Agent 指向 org B 的 Server。命令入队、
// 历史待发与 ACK 必须各自在同一 SQL 中证明父 Server 与 Agent 同组织；异常历史命令
// 保留为 pending 证据，但不能下发或被终结。正常同组织通道与去重保持不变。
// M4.501a：空 actor 入队经 Worker 槽、Pending/Ack 经 Ingest 槽，两种计划模式各跑一遍。
func TestCommandChannelRejectsCrossTenantParentServerIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runCommandChannelRejectsCrossTenantParentServerIntegration(t, mode) })
	}
}

func runCommandChannelRejectsCrossTenantParentServerIntegration(t *testing.T, planMode string) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	ingest := openServicePlanModeStore(t, ctx, ingestIntegrationService, planMode)
	worker := openServicePlanModeStore(t, ctx, workerIntegrationService, planMode)

	const (
		orgA              = "f1840000-0000-4000-8000-000000000001"
		orgB              = "f1840000-0000-4000-8000-000000000002"
		serverA           = "f1840000-0000-4000-8000-000000000003"
		serverB           = "f1840000-0000-4000-8000-000000000004"
		normalAgent       = "f1840000-0000-4000-8000-000000000005"
		crossTenantAgent  = "f1840000-0000-4000-8000-000000000006"
		normalFinding     = "f1840000-0000-4000-8000-000000000007"
		crossServerSource = "f1840000-0000-4000-8000-000000000008"
		historicalCommand = "f1840000-0000-4000-8000-000000000009"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE agent_id IN ($1::uuid,$2::uuid)`, normalAgent, crossTenantAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE id IN ($1::uuid,$2::uuid)`, normalFinding, crossServerSource)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid)`, normalAgent, crossTenantAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.184 command lineage A'),($2::uuid,'M4.184 command lineage B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4184-a','online'),($2::uuid,$4::uuid,'m4184-b','online')`,
		serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	// 第二行故意构造 schema 当前允许的异常 lineage：Agent 属于 A，却指向 B 的 Server。
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'online'),($2::uuid,$4::uuid,$5::uuid,'online')`,
		normalAgent, crossTenantAgent, serverA, serverB, orgA,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO findings (id,org_id,server_id,type,title) VALUES
		 ($1::uuid,$3::uuid,$4::uuid,'network','normal lineage'),
		 ($2::uuid,$3::uuid,$5::uuid,'network','cross-tenant parent lineage')`,
		normalFinding, crossServerSource, orgA, serverA, serverB,
	); err != nil {
		t.Fatalf("insert findings: %v", err)
	}

	for _, tc := range []struct {
		name   string
		ip     string
		source string
	}{
		{name: "empty source", ip: "45.9.148.140"},
		{name: "same agent server source", ip: "45.9.148.141", source: crossServerSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := worker.EnqueueCommand(ctx, CommandRow{
				OrgID: orgA, AgentID: crossTenantAgent, Action: CmdBlockIP, IP: tc.ip,
				Reason: "automatic response", SourceFinding: tc.source,
			})
			if id != "" || !errors.Is(err, ErrNotFound) {
				t.Fatalf("cross-tenant parent enqueue result/error=%q/%v, want empty ErrNotFound", id, err)
			}
		})
	}
	var rejectedCount int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM agent_commands WHERE agent_id=$1::uuid`, crossTenantAgent,
	).Scan(&rejectedCount); err != nil || rejectedCount != 0 {
		t.Fatalf("commands after rejected enqueue count/error=%d/%v, want 0/nil", rejectedCount, err)
	}

	normalID, err := worker.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: normalAgent, Action: CmdBlockIP, IP: "45.9.148.142",
		Reason: "automatic response", SourceFinding: normalFinding,
	})
	if err != nil || !validFindingUUID(normalID) {
		t.Fatalf("normal lineage enqueue result/error=%q/%v", normalID, err)
	}
	duplicateID, err := worker.EnqueueCommand(ctx, CommandRow{
		OrgID: orgA, AgentID: normalAgent, Action: CmdBlockIP, IP: "45.9.148.142",
		Reason: "automatic response", SourceFinding: normalFinding,
	})
	if err != nil || duplicateID != "" {
		t.Fatalf("normal lineage duplicate result/error=%q/%v, want empty/nil", duplicateID, err)
	}

	// owner/direct SQL 模拟 M4.184 前的历史异常命令；应用不得删除或改写证据。
	if _, err := raw.Exec(ctx,
		`INSERT INTO agent_commands
		 (id,org_id,agent_id,action,target_ip,reason,ttl_sec,source_finding,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'block_ip',$4::inet,'historical anomaly',60,$5::uuid,'pending')`,
		historicalCommand, orgA, crossTenantAgent, "45.9.148.143", crossServerSource,
	); err != nil {
		t.Fatalf("insert historical anomalous command: %v", err)
	}
	pending, err := ingest.PendingCommands(ctx, crossTenantAgent, MaxPendingCommands)
	if err != nil || len(pending) != 0 {
		t.Fatalf("cross-tenant parent PendingCommands=%v/%v, want empty/nil", pending, err)
	}
	if err := ingest.AckCommand(ctx, crossTenantAgent, CommandResult{ID: historicalCommand, Status: CmdAcked}); err != nil {
		t.Fatalf("cross-tenant parent AckCommand: %v", err)
	}
	var status string
	var deliveredAt, ackedAt *time.Time
	if err := raw.QueryRow(ctx,
		`SELECT status::text,delivered_at,acked_at FROM agent_commands WHERE id=$1::uuid`, historicalCommand,
	).Scan(&status, &deliveredAt, &ackedAt); err != nil {
		t.Fatalf("read historical anomalous command: %v", err)
	}
	if status != CmdPending || deliveredAt != nil || ackedAt != nil {
		t.Fatalf("historical anomalous command changed status/delivered/acked=%q/%v/%v", status, deliveredAt, ackedAt)
	}

	normalPending, err := ingest.PendingCommands(ctx, normalAgent, MaxPendingCommands)
	if err != nil || len(normalPending) != 1 || normalPending[0].ID != normalID {
		t.Fatalf("normal lineage PendingCommands=%v/%v, want command %s", normalPending, err, normalID)
	}
	if err := ingest.AckCommand(ctx, normalAgent, CommandResult{ID: normalID, Status: CmdAcked}); err != nil {
		t.Fatalf("normal lineage AckCommand: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, normalID,
	).Scan(&status); err != nil || status != CmdAcked {
		t.Fatalf("normal lineage final status/error=%q/%v, want acked/nil", status, err)
	}
}

// TestIngestAuthorizationRejectsCrossTenantParentServerIntegration 证明证书指纹正确也不能
// 授权异常资产 lineage。错绑必须判为已知但拒绝，不能伪装成缺失后进入 heartbeat 自愈；
// 直接心跳与 Provision 调用同样不得刷新 Agent 或外组织父 Server。
func TestIngestAuthorizationRejectsCrossTenantParentServerIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, ingestIntegrationService)

	const (
		orgA        = "f1850000-0000-4000-8000-000000000001"
		orgB        = "f1850000-0000-4000-8000-000000000002"
		serverA     = "f1850000-0000-4000-8000-000000000003"
		serverB     = "f1850000-0000-4000-8000-000000000004"
		normalAgent = "f1850000-0000-4000-8000-000000000005"
		crossAgent  = "f1850000-0000-4000-8000-000000000006"
		fingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	oldSeen := time.Date(2001, time.February, 3, 4, 5, 6, 0, time.UTC)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid)`, normalAgent, crossAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.185 ingest lineage A'),($2::uuid,'M4.185 ingest lineage B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status,last_seen_at) VALUES
		 ($1::uuid,$3::uuid,'m4185-a','offline',$5),
		 ($2::uuid,$4::uuid,'m4185-b','offline',$5)`,
		serverA, serverB, orgA, orgB, oldSeen,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,cert_fpr,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'normal-old',$6,'offline'),
		 ($2::uuid,$4::uuid,$5::uuid,'cross-old',$6,'offline')`,
		normalAgent, crossAgent, serverA, serverB, orgA, fingerprint,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	if err := store.AuthorizeAgent(ctx, crossAgent, fingerprint); !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("cross-lineage AuthorizeAgent error=%v, want ErrAgentUnauthorized", err)
	}
	if err := store.AuthorizeAgent(ctx, "f1850000-0000-4000-8000-000000000099", fingerprint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing AuthorizeAgent error=%v, want ErrNotFound", err)
	}
	// quarantinectl 回放前以 replay 槽复用同一授权（M4.106a）；未配置该槽时只跳过本子测试。
	t.Run("replay slot", func(t *testing.T) {
		replay := openServiceIntegrationStore(t, ctx, replayIntegrationService)
		if err := replay.AuthorizeAgent(ctx, crossAgent, fingerprint); !errors.Is(err, ErrAgentUnauthorized) {
			t.Fatalf("replay cross-lineage AuthorizeAgent error=%v, want ErrAgentUnauthorized", err)
		}
		if err := replay.AuthorizeAgent(ctx, "f1850000-0000-4000-8000-000000000099", fingerprint); !errors.Is(err, ErrNotFound) {
			t.Fatalf("replay missing AuthorizeAgent error=%v, want ErrNotFound", err)
		}
		if err := replay.AuthorizeAgent(ctx, normalAgent, fingerprint); err != nil {
			t.Fatalf("replay normal AuthorizeAgent: %v", err)
		}
	})
	if err := store.UpdateHeartbeat(ctx, crossAgent, "cross-new", fingerprint); !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("cross-lineage UpdateHeartbeat error=%v, want ErrAgentUnauthorized", err)
	}
	if _, err := store.ProvisionAgent(ctx, ProvisionInput{
		AgentID: crossAgent, Hostname: "must-not-change", Version: "cross-new", Fingerprint: fingerprint,
	}); !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("cross-lineage ProvisionAgent error=%v, want ErrAgentUnauthorized", err)
	}

	var crossVersion, crossStatus, parentStatus string
	var heartbeat *time.Time
	var parentSeen time.Time
	if err := raw.QueryRow(ctx,
		`SELECT a.version,a.status::text,a.last_heartbeat,s.status::text,s.last_seen_at
		   FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id=$1::uuid`, crossAgent,
	).Scan(&crossVersion, &crossStatus, &heartbeat, &parentStatus, &parentSeen); err != nil {
		t.Fatalf("read rejected lineage state: %v", err)
	}
	if crossVersion != "cross-old" || crossStatus != "offline" || heartbeat != nil ||
		parentStatus != "offline" || !parentSeen.Equal(oldSeen) {
		t.Fatalf("rejected lineage mutated version/status/heartbeat/parent=%q/%q/%v/%q/%v",
			crossVersion, crossStatus, heartbeat, parentStatus, parentSeen)
	}

	if err := store.AuthorizeAgent(ctx, normalAgent, fingerprint); err != nil {
		t.Fatalf("normal AuthorizeAgent: %v", err)
	}
	if err := store.UpdateHeartbeat(ctx, normalAgent, "normal-new", fingerprint); err != nil {
		t.Fatalf("normal UpdateHeartbeat: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT a.version,a.status::text,a.last_heartbeat,s.status::text,s.last_seen_at
		   FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id=$1::uuid`, normalAgent,
	).Scan(&crossVersion, &crossStatus, &heartbeat, &parentStatus, &parentSeen); err != nil {
		t.Fatalf("read normal lineage state: %v", err)
	}
	if crossVersion != "normal-new" || crossStatus != "online" || heartbeat == nil ||
		parentStatus != "online" || !parentSeen.After(oldSeen) {
		t.Fatalf("normal lineage state version/status/heartbeat/parent=%q/%q/%v/%q/%v",
			crossVersion, crossStatus, heartbeat, parentStatus, parentSeen)
	}
}

// TestAssetReadsRejectCrossTenantParentServerIntegration 用真实 PostgreSQL 证明资产
// 列表/详情不会把异常 Agent→外组织 Server 绑定渲染成正常数据。Agent 列表不得泄露
// 外组织 hostname，Server 的 AgentCount 也不得把跨组织行计入后继续成功。
func TestAssetReadsRejectCrossTenantParentServerIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgA        = "f1860000-0000-4000-8000-000000000001"
		orgB        = "f1860000-0000-4000-8000-000000000002"
		serverA     = "f1860000-0000-4000-8000-000000000003"
		serverB     = "f1860000-0000-4000-8000-000000000004"
		normalAgent = "f1860000-0000-4000-8000-000000000005"
		crossAgent  = "f1860000-0000-4000-8000-000000000006"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid)`, normalAgent, crossAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.186 asset lineage A'),($2::uuid,'M4.186 asset lineage B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4186-a','online'),
		 ($2::uuid,$4::uuid,'m4186-secret-b','online')`,
		serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'normal','online'),
		 ($2::uuid,$4::uuid,$5::uuid,'cross','online')`,
		normalAgent, crossAgent, serverA, serverB, orgA,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	if got, err := store.ListAgents(ctx, AssetQuery{OrgID: orgA}); !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("cross-lineage ListAgents=%v/%v, want nil/ErrInvalidAssetResult", got, err)
	}
	if got, err := store.ListServers(ctx, AssetQuery{OrgID: orgB}); !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("cross-lineage ListServers=%v/%v, want nil/ErrInvalidAssetResult", got, err)
	}
	if got, err := store.GetServer(ctx, orgB, serverB); !errors.Is(err, ErrInvalidAssetResult) {
		t.Fatalf("cross-lineage GetServer=%+v/%v, want ErrInvalidAssetResult", got, err)
	}
	normalServers, err := store.ListServers(ctx, AssetQuery{OrgID: orgA})
	if err != nil || len(normalServers) != 1 || normalServers[0].ID != serverA || normalServers[0].AgentCount != 1 {
		t.Fatalf("normal ListServers=%v/%v, want serverA count=1", normalServers, err)
	}

	// 修复异常组织绑定后，两个组织的只读资产结果应立即恢复为各自一条，且 B 的
	// hostname 只在 B 自己的查询中出现。
	if _, err := raw.Exec(ctx, `UPDATE agents SET org_id=$2::uuid WHERE id=$1::uuid`, crossAgent, orgB); err != nil {
		t.Fatalf("repair cross lineage: %v", err)
	}
	agentsA, err := store.ListAgents(ctx, AssetQuery{OrgID: orgA})
	if err != nil || len(agentsA) != 1 || agentsA[0].ID != normalAgent || agentsA[0].Hostname != "m4186-a" {
		t.Fatalf("repaired ListAgents A=%v/%v", agentsA, err)
	}
	agentsB, err := store.ListAgents(ctx, AssetQuery{OrgID: orgB})
	if err != nil || len(agentsB) != 1 || agentsB[0].ID != crossAgent || agentsB[0].Hostname != "m4186-secret-b" {
		t.Fatalf("repaired ListAgents B=%v/%v", agentsB, err)
	}
	server, err := store.GetServer(ctx, orgB, serverB)
	if err != nil || server.AgentCount != 1 {
		t.Fatalf("repaired GetServer B=%+v/%v, want count=1", server, err)
	}
}

// TestSweepOfflineRejectsCrossTenantParentServerIntegration 用真实 PostgreSQL 证明
// 离线扫描不会把异常 Agent 当作外组织 Server 的存活依据或熄灭依据。异常两侧保持
// 原样；修复组织绑定后，下一拍才按正常 stale 语义一起转为 offline。
func TestSweepOfflineRejectsCrossTenantParentServerIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgA        = "f1870000-0000-4000-8000-000000000001"
		orgB        = "f1870000-0000-4000-8000-000000000002"
		serverStale = "f1870000-0000-4000-8000-000000000003"
		serverCross = "f1870000-0000-4000-8000-000000000004"
		serverFresh = "f1870000-0000-4000-8000-000000000005"
		agentStale  = "f1870000-0000-4000-8000-000000000006"
		agentCross  = "f1870000-0000-4000-8000-000000000007"
		agentFresh  = "f1870000-0000-4000-8000-000000000008"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid,$3::uuid)`, agentStale, agentCross, agentFresh)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid,$3::uuid)`, serverStale, serverCross, serverFresh)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	oldBeat := time.Now().UTC().Add(-10 * time.Minute)
	freshBeat := time.Now().UTC()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.187 sweep lineage A'),($2::uuid,'M4.187 sweep lineage B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$4::uuid,'m4187-stale','online'),
		 ($2::uuid,$5::uuid,'m4187-cross','online'),
		 ($3::uuid,$4::uuid,'m4187-fresh','online')`,
		serverStale, serverCross, serverFresh, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status,last_heartbeat) VALUES
		 ($1::uuid,$4::uuid,$7::uuid,'online',$9),
		 ($2::uuid,$5::uuid,$7::uuid,'online',$9),
		 ($3::uuid,$6::uuid,$7::uuid,'online',$8)`,
		agentStale, agentCross, agentFresh, serverStale, serverCross, serverFresh,
		orgA, freshBeat, oldBeat,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	res, err := store.SweepOffline(ctx, 90*time.Second)
	if err != nil || res != (SweepResult{AgentsMarked: 1, ServersMarked: 1}) {
		t.Fatalf("first SweepOffline=%+v/%v, want 1/1", res, err)
	}
	var staleAgentStatus, crossAgentStatus, freshAgentStatus string
	var staleServerStatus, crossServerStatus, freshServerStatus string
	if err := raw.QueryRow(ctx,
		`SELECT
		 (SELECT status::text FROM agents WHERE id=$1::uuid),
		 (SELECT status::text FROM agents WHERE id=$2::uuid),
		 (SELECT status::text FROM agents WHERE id=$3::uuid),
		 (SELECT status::text FROM servers WHERE id=$4::uuid),
		 (SELECT status::text FROM servers WHERE id=$5::uuid),
		 (SELECT status::text FROM servers WHERE id=$6::uuid)`,
		agentStale, agentCross, agentFresh, serverStale, serverCross, serverFresh,
	).Scan(&staleAgentStatus, &crossAgentStatus, &freshAgentStatus,
		&staleServerStatus, &crossServerStatus, &freshServerStatus); err != nil {
		t.Fatalf("read first sweep state: %v", err)
	}
	if staleAgentStatus != "offline" || staleServerStatus != "offline" ||
		crossAgentStatus != "online" || crossServerStatus != "online" ||
		freshAgentStatus != "online" || freshServerStatus != "online" {
		t.Fatalf("first sweep statuses agents=%q/%q/%q servers=%q/%q/%q",
			staleAgentStatus, crossAgentStatus, freshAgentStatus,
			staleServerStatus, crossServerStatus, freshServerStatus)
	}
	if res, err := store.SweepOffline(ctx, 90*time.Second); err != nil || res != (SweepResult{}) {
		t.Fatalf("idempotent SweepOffline=%+v/%v, want zero", res, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE agents SET org_id=$2::uuid WHERE id=$1::uuid`, agentCross, orgB); err != nil {
		t.Fatalf("repair cross lineage: %v", err)
	}
	res, err = store.SweepOffline(ctx, 90*time.Second)
	if err != nil || res != (SweepResult{AgentsMarked: 1, ServersMarked: 1}) {
		t.Fatalf("repaired SweepOffline=%+v/%v, want 1/1", res, err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT a.status::text,s.status::text
		   FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id=$1::uuid`, agentCross,
	).Scan(&crossAgentStatus, &crossServerStatus); err != nil {
		t.Fatalf("read repaired sweep state: %v", err)
	}
	if crossAgentStatus != "offline" || crossServerStatus != "offline" {
		t.Fatalf("repaired sweep statuses=%q/%q, want offline/offline", crossAgentStatus, crossServerStatus)
	}
}

// TestPendingCommandsDoesNotReviveTerminalCommandIntegration 用真实 PostgreSQL
// 锁定一个可达的 READ COMMITTED 竞态：待发语句先在旧快照选中 delivered 行并
// 阻塞于 UPDATE 行锁，另一事务随后把同一行确认成终态。待发 UPDATE 获锁后必须
// 重新验证目标行仍未终结，禁止把 acked/failed 覆盖回 delivered 并再次下发。
func TestPendingCommandsDoesNotReviveTerminalCommandIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	lockerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(lockerPool)
	// M4.501a：被测待发领取是 Ingest 心跳路径，经 Ingest 槽执行；锁持有者与观察者仍为 owner。
	pendingPool := openServiceIntegrationPool(t, ctx, ingestIntegrationService, "auto")
	if _, err := pendingPool.Exec(ctx, `SET application_name='sentineledr-m4178-pending'`); err != nil {
		t.Fatalf("set pending application name: %v", err)
	}
	var pendingPID int
	if err := pendingPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pendingPID); err != nil {
		t.Fatalf("read pending backend pid: %v", err)
	}
	store := NewWithPool(pendingPool, nil)

	const (
		orgID    = "f1780000-0000-4000-8000-000000000001"
		serverID = "f1780000-0000-4000-8000-000000000002"
		agentID  = "f1780000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.178 terminal fence')`, orgID,
	); err != nil {
		t.Fatalf("insert terminal-fence organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4178-host','online')`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert terminal-fence server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'online')`,
		agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert terminal-fence agent: %v", err)
	}
	type pendingResult struct {
		commands []Command
		err      error
	}
	for _, tc := range []struct {
		name      string
		commandID string
		status    string
	}{
		{name: "acked", commandID: "f1780000-0000-4000-8000-000000000004", status: CmdAcked},
		{name: "failed", commandID: "f1780000-0000-4000-8000-000000000005", status: CmdFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := raw.Exec(ctx,
				`INSERT INTO agent_commands
				 (id,org_id,agent_id,action,target_ip,reason,status)
				 VALUES ($1::uuid,$2::uuid,$3::uuid,'block_ip','45.9.148.99','terminal fence','delivered')`,
				tc.commandID, orgID, agentID,
			); err != nil {
				t.Fatalf("insert terminal-fence command: %v", err)
			}

			locker, err := lockerPool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin row locker: %v", err)
			}
			defer func() { _ = locker.Rollback(context.Background()) }()
			var lockedID string
			if err := locker.QueryRow(ctx,
				`SELECT id::text FROM agent_commands WHERE id=$1::uuid FOR UPDATE`, tc.commandID,
			).Scan(&lockedID); err != nil || lockedID != tc.commandID {
				t.Fatalf("lock command id/error=%q/%v", lockedID, err)
			}

			resultCh := make(chan pendingResult, 1)
			go func() {
				commands, pendingErr := store.PendingCommands(ctx, agentID, 1)
				resultCh <- pendingResult{commands: commands, err: pendingErr}
			}()

			// 等到这个精确 backend 已完成 selected 快照并阻塞在同一行的 UPDATE
			// 锁上，才提交终态；否则无法稳定复现旧实现的 EvalPlanQual 回退。
			deadline := time.Now().Add(5 * time.Second)
			blocked := false
			for !blocked && time.Now().Before(deadline) {
				if err := raw.QueryRow(ctx,
					`SELECT EXISTS (
					   SELECT 1 FROM pg_stat_activity
					    WHERE pid=$1
					      AND application_name='sentineledr-m4178-pending'
					      AND wait_event_type='Lock'
					      AND query LIKE '%WITH selected AS MATERIALIZED%'
					      AND query LIKE '%UPDATE agent_commands c%'
					 )`, pendingPID,
				).Scan(&blocked); err != nil {
					t.Fatalf("observe blocked pending query: %v", err)
				}
				if !blocked {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if !blocked {
				t.Fatal("pending query did not block on command row")
			}
			if _, err := locker.Exec(ctx,
				`UPDATE agent_commands
				    SET status=$2::agent_command_status,acked_at=now()
				  WHERE id=$1::uuid`, tc.commandID, tc.status,
			); err != nil {
				t.Fatalf("finish locked command: %v", err)
			}
			if err := locker.Commit(ctx); err != nil {
				t.Fatalf("commit locked command terminal state: %v", err)
			}

			select {
			case result := <-resultCh:
				if result.err != nil || len(result.commands) != 0 {
					t.Fatalf("pending result commands/error=%v/%v, want empty/nil", result.commands, result.err)
				}
			case <-ctx.Done():
				t.Fatalf("pending query did not finish: %v", ctx.Err())
			}
			var status string
			if err := raw.QueryRow(ctx,
				`SELECT status::text FROM agent_commands WHERE id=$1::uuid`, tc.commandID,
			).Scan(&status); err != nil || status != tc.status {
				t.Fatalf("terminal status/error=%q/%v, want %s/nil", status, err, tc.status)
			}
		})
	}
}

// TestPendingCommandsPreservesFirstDeliveryTimeIntegration 用真实 PostgreSQL 证明
// delivered_at 是首次交付证据而非最近一次重发时间：pending 首次领取会填值，已有
// delivered 行和随后的重复领取都必须保留原时间。
func TestPendingCommandsPreservesFirstDeliveryTimeIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, ingestIntegrationService)

	const (
		orgID       = "f1790000-0000-4000-8000-000000000001"
		serverID    = "f1790000-0000-4000-8000-000000000002"
		agentID     = "f1790000-0000-4000-8000-000000000003"
		pendingID   = "f1790000-0000-4000-8000-000000000004"
		deliveredID = "f1790000-0000-4000-8000-000000000005"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.179 first delivery')`, orgID,
	); err != nil {
		t.Fatalf("insert first-delivery organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4179-host','online')`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert first-delivery server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,status) VALUES ($1::uuid,$2::uuid,$3::uuid,'online')`,
		agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert first-delivery agent: %v", err)
	}
	firstDelivered := time.Date(2026, 8, 18, 20, 0, 0, 123456000, time.UTC)
	if _, err := raw.Exec(ctx,
		`INSERT INTO agent_commands
		 (id,org_id,agent_id,action,target_ip,reason,status,delivered_at)
		 VALUES
		 ($1::uuid,$3::uuid,$4::uuid,'block_ip','45.9.148.99','first pending','pending',NULL),
		 ($2::uuid,$3::uuid,$4::uuid,'block_ip','45.9.148.100','already delivered','delivered',$5)`,
		pendingID, deliveredID, orgID, agentID, firstDelivered,
	); err != nil {
		t.Fatalf("insert first-delivery commands: %v", err)
	}

	var beforeFirst, afterFirst time.Time
	if err := raw.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&beforeFirst); err != nil {
		t.Fatalf("read database time before first delivery: %v", err)
	}
	commands, err := store.PendingCommands(ctx, agentID, 2)
	if err != nil || len(commands) != 2 {
		t.Fatalf("first pending commands=%v/%v, want two/nil", commands, err)
	}
	if err := raw.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&afterFirst); err != nil {
		t.Fatalf("read database time after first delivery: %v", err)
	}
	var pendingDelivered, existingDelivered time.Time
	if err := raw.QueryRow(ctx,
		`SELECT delivered_at FROM agent_commands WHERE id=$1::uuid`, pendingID,
	).Scan(&pendingDelivered); err != nil {
		t.Fatalf("read pending first-delivery time: %v", err)
	}
	if pendingDelivered.Before(beforeFirst) || pendingDelivered.After(afterFirst) {
		t.Fatalf("pending first-delivery time=%v, want within [%v,%v]", pendingDelivered, beforeFirst, afterFirst)
	}
	if err := raw.QueryRow(ctx,
		`SELECT delivered_at FROM agent_commands WHERE id=$1::uuid`, deliveredID,
	).Scan(&existingDelivered); err != nil || !existingDelivered.Equal(firstDelivered) {
		t.Fatalf("existing first-delivery time/error=%v/%v, want %v/nil", existingDelivered, err, firstDelivered)
	}

	// 让 now() 必然推进；旧实现会在这次重发覆盖两行的首次交付时间。
	time.Sleep(25 * time.Millisecond)
	commands, err = store.PendingCommands(ctx, agentID, 2)
	if err != nil || len(commands) != 2 {
		t.Fatalf("retry pending commands=%v/%v, want two/nil", commands, err)
	}
	var pendingRetry, existingRetry time.Time
	if err := raw.QueryRow(ctx,
		`SELECT delivered_at FROM agent_commands WHERE id=$1::uuid`, pendingID,
	).Scan(&pendingRetry); err != nil || !pendingRetry.Equal(pendingDelivered) {
		t.Fatalf("pending retry time/error=%v/%v, want %v/nil", pendingRetry, err, pendingDelivered)
	}
	if err := raw.QueryRow(ctx,
		`SELECT delivered_at FROM agent_commands WHERE id=$1::uuid`, deliveredID,
	).Scan(&existingRetry); err != nil || !existingRetry.Equal(firstDelivered) {
		t.Fatalf("existing retry time/error=%v/%v, want %v/nil", existingRetry, err, firstDelivered)
	}
}

// TestListReportsCompositeCursorIntegration 用真实 PostgreSQL 证明同一 created_at 报告
// 跨页时按 UUID 稳定推进；第一页后的新报告不会令原集合的后续页重复或漏失。
func TestListReportsCompositeCursorIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1640000-0000-0000-0000-000000000001"
		serverID = "f1640000-0000-0000-0000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM reports WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.164 report cursor') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert report cursor organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM reports WHERE org_id=$1::uuid`, orgID); err != nil {
		t.Fatalf("clear old report cursor fixtures: %v", err)
	}

	created := time.Date(2026, 8, 18, 3, 4, 5, 678000000, time.UTC)
	want := []string{
		"f1640000-0000-0000-0000-000000000105",
		"f1640000-0000-0000-0000-000000000104",
		"f1640000-0000-0000-0000-000000000103",
		"f1640000-0000-0000-0000-000000000102",
		"f1640000-0000-0000-0000-000000000101",
	}
	for _, id := range want {
		if _, err := raw.Exec(ctx,
			`INSERT INTO reports (id,org_id,server_id,kind,format,content,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'security_summary','html','bounded',$4)`,
			id, orgID, serverID, created,
		); err != nil {
			t.Fatalf("insert report cursor fixture: %v", err)
		}
	}

	query := ReportListQuery{
		OrgID: orgID, ServerID: serverID, Kind: ReportKindSecuritySummary, Limit: 2,
	}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListReports(ctx, query)
		if err != nil {
			t.Fatalf("page %d: %v", pageNo+1, err)
		}
		for _, meta := range page {
			if _, duplicate := seen[meta.ID]; duplicate {
				t.Fatalf("duplicate report across pages: %s", meta.ID)
			}
			seen[meta.ID] = struct{}{}
			got = append(got, meta.ID)
		}
		if pageNo == 0 {
			if _, err := raw.Exec(ctx,
				`INSERT INTO reports (id,org_id,server_id,kind,format,content,created_at)
				 VALUES ('f1640000-0000-0000-0000-000000000999',$1::uuid,$2::uuid,
				         'security_summary','html','newer',$3)`,
				orgID, serverID, created.Add(time.Second),
			); err != nil {
				t.Fatalf("insert newer report after first page: %v", err)
			}
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.Before = last.CreatedAt
		query.BeforeID = last.ID
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("composite pages=%v, want=%v", got, want)
	}
}

// TestAssetListsCompositeCursorIntegration 用真实 PostgreSQL 分别证明 servers/agents 在
// 同一 created_at 下按 UUID 稳定推进；第一页后前插的新资产不会把旧集合尾部推移或重复。
// 父服务器软删后其 agent 仍按既有 JOIN 语义从列表隐藏，这不是跨请求快照保证。
func TestAssetListsCompositeCursorIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const orgID = "f1650000-0000-0000-0000-000000000001"
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.165 asset cursor') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert asset cursor organization: %v", err)
	}
	_, _ = raw.Exec(ctx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
	_, _ = raw.Exec(ctx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)

	created := time.Date(2026, 8, 18, 4, 5, 6, 789000000, time.UTC)
	serverIDs := []string{
		"f1650000-0000-0000-0000-000000000105",
		"f1650000-0000-0000-0000-000000000104",
		"f1650000-0000-0000-0000-000000000103",
		"f1650000-0000-0000-0000-000000000102",
		"f1650000-0000-0000-0000-000000000101",
	}
	agentIDs := []string{
		"f1650000-0000-0000-0000-000000000205",
		"f1650000-0000-0000-0000-000000000204",
		"f1650000-0000-0000-0000-000000000203",
		"f1650000-0000-0000-0000-000000000202",
		"f1650000-0000-0000-0000-000000000201",
	}
	for i := range serverIDs {
		if _, err := raw.Exec(ctx,
			`INSERT INTO servers (id,org_id,hostname,status,created_at)
			 VALUES ($1::uuid,$2::uuid,$3,'online',$4)`,
			serverIDs[i], orgID, fmt.Sprintf("m4165-host-%d", i), created,
		); err != nil {
			t.Fatalf("insert server fixture %d: %v", i, err)
		}
		if _, err := raw.Exec(ctx,
			`INSERT INTO agents (id,server_id,org_id,status,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'online',$4)`,
			agentIDs[i], serverIDs[i], orgID, created,
		); err != nil {
			t.Fatalf("insert agent fixture %d: %v", i, err)
		}
	}

	serverQuery := AssetQuery{OrgID: orgID, Status: []string{"online"}, Limit: 2}
	var gotServers []string
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListServers(ctx, serverQuery)
		if err != nil {
			t.Fatalf("server page %d: %v", pageNo+1, err)
		}
		for _, item := range page {
			gotServers = append(gotServers, item.ID)
		}
		if pageNo == 0 {
			if _, err := raw.Exec(ctx,
				`INSERT INTO servers (id,org_id,hostname,status,created_at)
				 VALUES ('f1650000-0000-0000-0000-000000000999',$1::uuid,'newer-server','online',$2)`,
				orgID, created.Add(time.Second),
			); err != nil {
				t.Fatalf("insert newer server after first page: %v", err)
			}
		}
		if len(page) < serverQuery.Limit {
			break
		}
		last := page[len(page)-1]
		serverQuery.Before = last.CreatedAt
		serverQuery.BeforeID = last.ID
	}
	if fmt.Sprint(gotServers) != fmt.Sprint(serverIDs) {
		t.Fatalf("server composite pages=%v, want=%v", gotServers, serverIDs)
	}

	agentQuery := AssetQuery{OrgID: orgID, Status: []string{"online"}, Limit: 2}
	var gotAgents []string
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListAgents(ctx, agentQuery)
		if err != nil {
			t.Fatalf("agent page %d: %v", pageNo+1, err)
		}
		for _, item := range page {
			gotAgents = append(gotAgents, item.ID)
		}
		if pageNo == 0 {
			if _, err := raw.Exec(ctx,
				`INSERT INTO agents (id,server_id,org_id,status,created_at)
				 VALUES ('f1650000-0000-0000-0000-000000000999',
				         'f1650000-0000-0000-0000-000000000999',$1::uuid,'online',$2)`,
				orgID, created.Add(time.Second),
			); err != nil {
				t.Fatalf("insert newer agent after first page: %v", err)
			}
		}
		if len(page) < agentQuery.Limit {
			break
		}
		last := page[len(page)-1]
		agentQuery.Before = last.CreatedAt
		agentQuery.BeforeID = last.ID
	}
	if fmt.Sprint(gotAgents) != fmt.Sprint(agentIDs) {
		t.Fatalf("agent composite pages=%v, want=%v", gotAgents, agentIDs)
	}

	if _, err := raw.Exec(ctx, `UPDATE servers SET deleted_at=now() WHERE id=$1::uuid`, serverIDs[0]); err != nil {
		t.Fatalf("soft delete parent server: %v", err)
	}
	visible, err := store.ListAgents(ctx, AssetQuery{OrgID: orgID, Limit: MaxAssetLimit})
	if err != nil {
		t.Fatalf("list agents after parent soft delete: %v", err)
	}
	for _, item := range visible {
		if item.ID == agentIDs[0] {
			t.Fatalf("agent %s remained visible after parent soft delete", item.ID)
		}
	}
}

// TestRecordingListCompositeCursorIntegration 用真实 PostgreSQL 证明录像列表在三种精确
// 过滤同时生效时，仍能在同一 created_at 桶内按 UUID 稳定推进；第一页后的新录像前插
// 不会把原集合尾部推移、重复或漏失。本测试只写隔离夹具，不接入 Agent 采集/摄取。
func TestRecordingListCompositeCursorIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1660000-0000-0000-0000-000000000001"
		serverID = "f1660000-0000-0000-0000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM session_recordings WHERE org_id=$1::uuid`, orgID)
	}()
	_, _ = raw.Exec(ctx, `DELETE FROM session_recordings WHERE org_id=$1::uuid`, orgID)

	created := time.Date(2026, 8, 18, 6, 7, 8, 901000000, time.UTC)
	want := []string{
		"f1660000-0000-0000-0000-000000000105",
		"f1660000-0000-0000-0000-000000000104",
		"f1660000-0000-0000-0000-000000000103",
		"f1660000-0000-0000-0000-000000000102",
		"f1660000-0000-0000-0000-000000000101",
	}
	for _, id := range want {
		if _, err := raw.Exec(ctx,
			`INSERT INTO session_recordings
			 (id,org_id,server_id,session_kind,trace_key,timeline,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'ssh_pty','m4166-trace','[]'::jsonb,$4)`,
			id, orgID, serverID, created,
		); err != nil {
			t.Fatalf("insert recording cursor fixture: %v", err)
		}
	}

	query := RecordingListQuery{
		OrgID: orgID, ServerID: serverID, TraceKey: "m4166-trace", SessionKind: "ssh_pty", Limit: 2,
	}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for pageNo := 0; pageNo < 4; pageNo++ {
		page, err := store.ListRecordings(ctx, query)
		if err != nil {
			t.Fatalf("recording page %d: %v", pageNo+1, err)
		}
		for _, meta := range page {
			if _, duplicate := seen[meta.ID]; duplicate {
				t.Fatalf("duplicate recording across pages: %s", meta.ID)
			}
			seen[meta.ID] = struct{}{}
			got = append(got, meta.ID)
		}
		if pageNo == 0 {
			if _, err := raw.Exec(ctx,
				`INSERT INTO session_recordings
				 (id,org_id,server_id,session_kind,trace_key,timeline,created_at)
				 VALUES ('f1660000-0000-0000-0000-000000000999',$1::uuid,$2::uuid,
				         'ssh_pty','m4166-trace','[]'::jsonb,$3)`,
				orgID, serverID, created.Add(time.Second),
			); err != nil {
				t.Fatalf("insert newer recording after first page: %v", err)
			}
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.Before = last.CreatedAt
		query.BeforeID = last.ID
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("recording composite pages=%v, want=%v", got, want)
	}
}

// TestChainReadBoundaryIntegration 用真实 PostgreSQL 证明链头/时间线在大字段物化前按
// JSONB 文本成本失败关闭；高度可压缩的实体快照不能借 TOAST 磁盘尺寸绕过 128 KiB。
func TestChainReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1330000-0000-4000-8000-000000000001"
		serverID = "f1330000-0000-4000-8000-000000000002"
		chainID  = "f1330000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID)
	}()
	clear := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear chains: %v", err)
		}
	}
	insertHead := func(title string) {
		t.Helper()
		if _, err := raw.Exec(ctx,
			`INSERT INTO attack_chains
			 (id,org_id,server_id,src_ip,title,stage,total_score,severity,status,started_at,last_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'45.9.148.99',$4,'execution',90,'high','open',now(),now())`,
			chainID, orgID, serverID, title,
		); err != nil {
			t.Fatalf("insert chain head: %v", err)
		}
	}
	insertEvent := func(entityBytes int) {
		t.Helper()
		if _, err := raw.Exec(ctx,
			`INSERT INTO attack_chain_events
			 (chain_id,seq,occurred_at,tactic,action,description,entity_before,entity_after)
			 VALUES ($1::uuid,1,now(),'execution','action','description',
			         jsonb_build_object('blob',repeat('x',$2)),'{}'::jsonb)`,
			chainID, entityBytes,
		); err != nil {
			t.Fatalf("insert chain event: %v", err)
		}
	}

	insertHead(strings.Repeat("t", MaxChainTitleBytes))
	insertEvent(1024)
	if got, err := store.ListChains(ctx, ChainQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact chain list=(%d,%v)", len(got), err)
	}
	if got, err := store.GetChain(ctx, orgID, chainID); err != nil || len(got.Timeline) != 1 {
		t.Fatalf("exact chain detail=(%d,%v)", len(got.Timeline), err)
	}
	clear()

	insertHead(strings.Repeat("t", MaxChainTitleBytes+1))
	if got, err := store.ListChains(ctx, ChainQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidChainResult) || got != nil {
		t.Fatalf("oversized title list=(%v,%v), want fixed whole-page failure", got, err)
	}
	clear()

	insertHead("compressed timeline")
	insertEvent(MaxChainEntitiesJSONBytes + 1)
	var diskBytes, textBytes int
	if err := raw.QueryRow(ctx,
		`SELECT pg_column_size(entity_before),octet_length(entity_before::text)
		   FROM attack_chain_events WHERE chain_id=$1::uuid`, chainID,
	).Scan(&diskBytes, &textBytes); err != nil {
		t.Fatalf("measure compressed chain JSONB: %v", err)
	}
	if diskBytes >= textBytes || textBytes <= MaxChainEntitiesJSONBytes {
		t.Fatalf("compression precondition disk=%d text=%d", diskBytes, textBytes)
	}
	if got, err := store.GetChain(ctx, orgID, chainID); !errors.Is(err, ErrInvalidChainResult) || got.Timeline != nil {
		t.Fatalf("compressed oversized timeline=(%+v,%v), want fixed whole-detail failure", got, err)
	}
}

// TestChainListStableOffsetOrderIntegration 用真实 PostgreSQL 证明共享同一最近活动时间的
// 攻击链桶仍按 UUID 尾键稳定分页。该测试只证明静态集合的 OFFSET 总序；并发 Rollup
// 更新 last_at 仍可使记录跨页移动。
func TestChainListStableOffsetOrderIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1680000-0000-4000-8000-000000000001"
		serverID = "f1680000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID)
	}()
	_, _ = raw.Exec(ctx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID)

	want := []string{
		"f1680000-0000-4000-8000-000000000105",
		"f1680000-0000-4000-8000-000000000104",
		"f1680000-0000-4000-8000-000000000103",
		"f1680000-0000-4000-8000-000000000102",
		"f1680000-0000-4000-8000-000000000101",
	}
	activity := time.Date(2026, 8, 18, 9, 0, 0, 0, time.UTC)
	tx, err := raw.Begin(ctx)
	if err != nil {
		t.Fatalf("begin chain fixtures: %v", err)
	}
	for i, id := range want {
		if _, err := tx.Exec(ctx,
			`INSERT INTO attack_chains
			 (id,org_id,server_id,title,stage,total_score,severity,status,last_at,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'execution',90,'high','open',$5,$5)`,
			id, orgID, serverID, fmt.Sprintf("M4.168 chain %d", i), activity,
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("insert chain fixture %d: %v", i, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit chain fixtures: %v", err)
	}

	query := ChainQuery{
		OrgID: orgID, ServerID: serverID, Severity: []string{"high"}, Status: []string{"open"}, Limit: 2,
	}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for query.Offset = 0; query.Offset < len(want); query.Offset += query.Limit {
		page, err := store.ListChains(ctx, query)
		if err != nil {
			t.Fatalf("offset %d: %v", query.Offset, err)
		}
		for _, item := range page {
			if _, duplicate := seen[item.ID]; duplicate {
				t.Fatalf("duplicate chain across pages: %s", item.ID)
			}
			seen[item.ID] = struct{}{}
			got = append(got, item.ID)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stable offset pages=%v, want=%v", got, want)
	}
}

// TestReportWindowStableSelectionIntegration 用真实 PostgreSQL 证明两类报告窗口事实即使
// 共享同一排序时间，静态 top-N 选集仍按 UUID 尾键确定。连续查询只证明静态数据库；
// 新 finding 或 Rollup 更新仍可合法改变选集。
func TestReportWindowStableSelectionIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：报告窗口读取同时由 API 手工生成与 Worker 定时报告调用，两个槽各验证一遍。
	readers := []integrationService{apiIntegrationService, workerIntegrationService}
	requireIntegrationServices(t, readers...)

	const (
		orgID    = "f1690000-0000-4000-8000-000000000001"
		serverID = "f1690000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	_, _ = raw.Exec(ctx, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
	_, _ = raw.Exec(ctx, `DELETE FROM attack_chains WHERE org_id=$1::uuid`, orgID)
	_, _ = raw.Exec(ctx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.169 integration')`, orgID,
	); err != nil {
		t.Fatalf("insert report-window org: %v", err)
	}

	findingIDs := []string{
		"f1690000-0000-4000-8000-000000000105",
		"f1690000-0000-4000-8000-000000000104",
		"f1690000-0000-4000-8000-000000000103",
		"f1690000-0000-4000-8000-000000000102",
		"f1690000-0000-4000-8000-000000000101",
	}
	chainIDs := []string{
		"f1690000-0000-4000-8000-000000000205",
		"f1690000-0000-4000-8000-000000000204",
		"f1690000-0000-4000-8000-000000000203",
		"f1690000-0000-4000-8000-000000000202",
		"f1690000-0000-4000-8000-000000000201",
	}
	activity := time.Date(2026, 8, 18, 10, 0, 0, 0, time.UTC)
	tx, err := raw.Begin(ctx)
	if err != nil {
		t.Fatalf("begin report-window fixtures: %v", err)
	}
	for i, id := range findingIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO findings
			 (id,org_id,server_id,type,title,severity,entities,created_at,updated_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'fim',$4,'high','{}'::jsonb,$5,$5)`,
			id, orgID, serverID, fmt.Sprintf("M4.169 finding %d", i), activity,
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("insert report finding fixture %d: %v", i, err)
		}
	}
	for i, id := range chainIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO attack_chains
			 (id,org_id,server_id,title,stage,total_score,severity,status,last_at,created_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'execution',90,'high','open',$5,$5)`,
			id, orgID, serverID, fmt.Sprintf("M4.169 chain %d", i), activity,
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("insert report chain fixture %d: %v", i, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit report-window fixtures: %v", err)
	}

	query := ReportWindowQuery{
		OrgID: orgID, ServerID: serverID, From: activity.Add(-time.Hour), To: activity.Add(time.Hour), Limit: 2,
	}
	for _, reader := range readers {
		t.Run(reader.role, func(t *testing.T) {
			store := openServiceIntegrationStore(t, ctx, reader)
			for attempt := 0; attempt < 5; attempt++ {
				findings, err := store.FindingsInWindow(ctx, query)
				if err != nil {
					t.Fatalf("findings attempt %d: %v", attempt, err)
				}
				chains, err := store.ChainsInWindow(ctx, query)
				if err != nil {
					t.Fatalf("chains attempt %d: %v", attempt, err)
				}
				if len(findings) != 2 || len(chains) != 2 {
					t.Fatalf("attempt %d lengths findings=%d chains=%d, want 2/2", attempt, len(findings), len(chains))
				}
				gotFindings := []string{findings[0].ID, findings[1].ID}
				gotChains := []string{chains[0].ID, chains[1].ID}
				if fmt.Sprint(gotFindings) != fmt.Sprint(findingIDs[:2]) {
					t.Fatalf("findings attempt %d=%v, want=%v", attempt, gotFindings, findingIDs[:2])
				}
				if fmt.Sprint(gotChains) != fmt.Sprint(chainIDs[:2]) {
					t.Fatalf("chains attempt %d=%v, want=%v", attempt, gotChains, chainIDs[:2])
				}
			}
		})
	}
}

// TestVulnerabilityListStableOffsetOrderIntegration 用真实 PostgreSQL 证明同一事务内
// 共享 fixed、severity 与 last_seen_at 的漏洞桶仍按 UUID 尾键稳定分页。该测试只
// 证明静态集合的 OFFSET 总序，不把并发 Replace 期间的页视为数据库快照。
func TestVulnerabilityListStableOffsetOrderIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1670000-0000-0000-0000-000000000001"
		serverID = "f1670000-0000-0000-0000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID)
	}()
	_, _ = raw.Exec(ctx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID)

	activeIDs := []string{
		"f1670000-0000-0000-0000-000000000105",
		"f1670000-0000-0000-0000-000000000104",
		"f1670000-0000-0000-0000-000000000103",
		"f1670000-0000-0000-0000-000000000102",
		"f1670000-0000-0000-0000-000000000101",
	}
	tx, err := raw.Begin(ctx)
	if err != nil {
		t.Fatalf("begin vulnerability fixtures: %v", err)
	}
	for i, id := range activeIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO vulnerabilities
			 (id,org_id,server_id,source,advisory_id,category,component,instance_key,
			  severity,detail,fixed,created_at,last_seen_at)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'m4167',$4,'system','openssl','',
			         'high','{}'::jsonb,FALSE,now(),now())`,
			id, orgID, serverID, fmt.Sprintf("M4.167-%d", i),
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("insert active vulnerability fixture %d: %v", i, err)
		}
	}
	fixedID := "f1670000-0000-0000-0000-000000000999"
	if _, err := tx.Exec(ctx,
		`INSERT INTO vulnerabilities
		 (id,org_id,server_id,source,advisory_id,category,component,instance_key,
		  severity,detail,fixed,created_at,last_seen_at,fixed_at)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'m4167','M4.167-fixed','system','openssl','',
		         'high','{}'::jsonb,TRUE,now(),now(),now())`,
		fixedID, orgID, serverID,
	); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("insert fixed vulnerability fixture: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit vulnerability fixtures: %v", err)
	}

	want := append(append([]string(nil), activeIDs...), fixedID)
	query := VulnerabilityQuery{
		OrgID: orgID, ServerID: serverID, Severity: []string{"high"}, Limit: 2,
	}
	var got []string
	seen := make(map[string]struct{}, len(want))
	for query.Offset = 0; query.Offset < len(want); query.Offset += query.Limit {
		page, err := store.ListVulnerabilities(ctx, query)
		if err != nil {
			t.Fatalf("offset %d: %v", query.Offset, err)
		}
		for _, item := range page {
			if _, duplicate := seen[item.ID]; duplicate {
				t.Fatalf("duplicate vulnerability across pages: %s", item.ID)
			}
			seen[item.ID] = struct{}{}
			got = append(got, item.ID)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stable offset pages=%v, want=%v", got, want)
	}
}

// TestVulnerabilityReadBoundaryIntegration 用真实 PostgreSQL 证明漏洞 TEXT/detail
// 在大字段物化前按 JSON 文本成本失败关闭；高度可压缩 JSONB 不能借 TOAST 磁盘
// 尺寸绕过 16 KiB 读取边界。
func TestVulnerabilityReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1340000-0000-4000-8000-000000000001"
		serverID = "f1340000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID)
	}()
	clear := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear vulnerabilities: %v", err)
		}
	}
	insert := func(source string, paddingBytes int) {
		t.Helper()
		if _, err := raw.Exec(ctx,
			`INSERT INTO vulnerabilities
			 (org_id,server_id,source,advisory_id,category,component,instance_key,version,cve,
			  fixed_version,severity,detail,fixed,created_at,last_seen_at)
			 VALUES ($1::uuid,$2::uuid,$3,'DSA-1','system','openssl','','3.0.1','CVE-2026-1',
			         '3.0.2','high',
			         CASE WHEN $4=0 THEN jsonb_build_object('summary','issue','aliases',jsonb_build_array('CVE-2026-1'))
			              ELSE jsonb_build_object('summary','issue','aliases',jsonb_build_array(),'padding',repeat('x',$4)) END,
			         FALSE,now(),now())`,
			orgID, serverID, source, paddingBytes,
		); err != nil {
			t.Fatalf("insert vulnerability: %v", err)
		}
	}

	insert(strings.Repeat("s", MaxVulnerabilitySourceBytes), 0)
	if got, err := store.ListVulnerabilities(ctx, VulnerabilityQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact vulnerability list=(%d,%v)", len(got), err)
	}
	clear()

	insert(strings.Repeat("s", MaxVulnerabilitySourceBytes+1), 0)
	if got, err := store.ListVulnerabilities(ctx, VulnerabilityQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidVulnerabilityList) || got != nil {
		t.Fatalf("oversized source list=(%v,%v), want fixed whole-page failure", got, err)
	}
	clear()

	insert("osv", MaxVulnerabilityDetailJSONBytes+1)
	var diskBytes, textBytes int
	if err := raw.QueryRow(ctx,
		`SELECT pg_column_size(detail),octet_length(detail::text)
		   FROM vulnerabilities WHERE org_id=$1::uuid`, orgID,
	).Scan(&diskBytes, &textBytes); err != nil {
		t.Fatalf("measure compressed vulnerability JSONB: %v", err)
	}
	if diskBytes >= textBytes || textBytes <= MaxVulnerabilityDetailJSONBytes {
		t.Fatalf("compression precondition disk=%d text=%d", diskBytes, textBytes)
	}
	if got, err := store.ListVulnerabilities(ctx, VulnerabilityQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidVulnerabilityList) || got != nil {
		t.Fatalf("compressed oversized detail list=(%v,%v), want fixed whole-page failure", got, err)
	}
}

// TestRecordingReadBoundaryIntegration 用真实 PostgreSQL 证明录像 TEXT/timeline 在
// 物化前按 JSON 文本成本失败关闭；非数组和高度可压缩的巨大 JSONB 均不能进入 Go。
func TestRecordingReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID       = "f1350000-0000-4000-8000-000000000001"
		serverID    = "f1350000-0000-4000-8000-000000000002"
		recordingID = "f1350000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM session_recordings WHERE org_id=$1::uuid`, orgID)
	}()
	clear := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM session_recordings WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear recordings: %v", err)
		}
	}
	insert := func(actor string, timelineExpr string, extraArgs ...any) {
		t.Helper()
		query := `INSERT INTO session_recordings
                 (id,org_id,server_id,session_kind,actor_user,src_ip,trace_key,timeline,storage_ref,
                  started_at,ended_at,created_at)
                VALUES ($1::uuid,$2::uuid,$3::uuid,'ssh_pty',$4,'45.9.148.99','trace',` + timelineExpr +
			`,NULL,now(),now(),now())`
		args := []any{recordingID, orgID, serverID, actor}
		args = append(args, extraArgs...)
		if _, err := raw.Exec(ctx, query, args...); err != nil {
			t.Fatalf("insert recording: %v", err)
		}
	}

	insert(strings.Repeat("a", MaxRecordingActorUserBytes),
		`jsonb_build_array(jsonb_build_object('ts',now(),'kind','exec','detail','ok'))`)
	if got, err := store.ListRecordings(ctx, RecordingListQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact recording list=(%d,%v)", len(got), err)
	}
	if got, err := store.GetRecording(ctx, orgID, recordingID); err != nil || len(got.Timeline) != 1 {
		t.Fatalf("exact recording get=(%d,%v)", len(got.Timeline), err)
	}
	clear()

	insert(strings.Repeat("a", MaxRecordingActorUserBytes+1), `'[]'::jsonb`)
	if got, err := store.ListRecordings(ctx, RecordingListQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
		t.Fatalf("oversized actor list=(%v,%v), want fixed whole-page failure", got, err)
	}
	clear()

	insert("root", `'{}'::jsonb`)
	if got, err := store.ListRecordings(ctx, RecordingListQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
		t.Fatalf("object timeline list=(%v,%v), want fixed failure", got, err)
	}
	if got, err := store.GetRecording(ctx, orgID, recordingID); !errors.Is(err, ErrInvalidRecordingResult) || got.ID != "" {
		t.Fatalf("object timeline get=(%+v,%v), want fixed failure", got, err)
	}
	clear()

	insert("root",
		`(SELECT jsonb_agg(jsonb_build_object('ts',now(),'kind','exec','detail','ok')) FROM generate_series(1,$5))`,
		MaxRecordingTimeline+1)
	if got, err := store.ListRecordings(ctx, RecordingListQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
		t.Fatalf("oversized timeline list=(%v,%v), want fixed failure", got, err)
	}
	if got, err := store.GetRecording(ctx, orgID, recordingID); !errors.Is(err, ErrInvalidRecordingResult) || got.ID != "" {
		t.Fatalf("oversized timeline get=(%+v,%v), want fixed failure", got, err)
	}
	clear()

	// 33 MiB 的换行正文经 JSON 转义后超过 64 MiB；重复内容应被 TOAST 高度压缩。
	insert("root", `jsonb_build_array(jsonb_build_object('ts',now(),'kind','exec','detail',repeat(E'\n',$5)))`, 33<<20)
	var diskBytes, textBytes int
	if err := raw.QueryRow(ctx,
		`SELECT pg_column_size(timeline),octet_length(timeline::text)
           FROM session_recordings WHERE id=$1::uuid`, recordingID,
	).Scan(&diskBytes, &textBytes); err != nil {
		t.Fatalf("measure compressed recording JSONB: %v", err)
	}
	if diskBytes >= textBytes || textBytes <= MaxRecordingTimelineJSONBytes {
		t.Fatalf("compression precondition disk=%d text=%d", diskBytes, textBytes)
	}
	if got, err := store.GetRecording(ctx, orgID, recordingID); !errors.Is(err, ErrInvalidRecordingResult) || got.ID != "" {
		t.Fatalf("compressed oversized timeline=(%+v,%v), want fixed failure", got, err)
	}
}

// TestEventRecordingIdempotencyIntegration 证明来源 Event 必须唯一继承 org/server，
// Worker 重试只会返回同谱系录像；历史错绑和分区重复 ID 均失败关闭。
func TestEventRecordingIdempotencyIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	const (
		orgID    = "f2370000-0000-4000-8000-000000000001"
		serverID = "f2370000-0000-4000-8000-000000000002"
	)
	var eventID int64
	if err := raw.QueryRow(ctx,
		`INSERT INTO events(org_id,server_id,type,data,trace_key,created_at)
		 VALUES($1::uuid,$2::uuid,'process','{}'::jsonb,'proc:42',now()) RETURNING id`,
		orgID, serverID,
	).Scan(&eventID); err != nil {
		t.Fatalf("insert source event: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM session_recordings WHERE source_event_id=$1`, eventID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE id=$1`, eventID)
	}()
	stamp := time.Now().UTC().Truncate(time.Microsecond)
	in := RecordingInput{
		OrgID: orgID, ServerID: serverID, SessionKind: "reverse_shell",
		ActorUser: "uid:1000", TraceKey: "proc:42",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "rule=reverse_shell process=bash pid=42 ppid=7"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	cross := in
	cross.OrgID = "f2380000-0000-4000-8000-000000000003"
	if id, err := store.SaveEventRecording(ctx, eventID, cross); id != "" ||
		!errors.Is(err, ErrInvalidEventRecordingLineage) {
		t.Fatalf("cross-org SaveEventRecording=(%q,%v), want lineage failure", id, err)
	}
	first, err := store.SaveEventRecording(ctx, eventID, in)
	if err != nil {
		t.Fatalf("first SaveEventRecording: %v", err)
	}
	second, err := store.SaveEventRecording(ctx, eventID, in)
	if err != nil || second != first {
		t.Fatalf("replay SaveEventRecording=(%q,%v), want %q", second, err, first)
	}
	const wrongServer = "f2380000-0000-4000-8000-000000000004"
	if _, err := raw.Exec(ctx,
		`UPDATE session_recordings SET server_id=$2::uuid WHERE source_event_id=$1`,
		eventID, wrongServer,
	); err != nil {
		t.Fatalf("poison existing recording lineage: %v", err)
	}
	if id, err := store.SaveEventRecording(ctx, eventID, in); id != "" ||
		!errors.Is(err, ErrInvalidEventRecordingLineage) {
		t.Fatalf("mismatched replay=(%q,%v), want lineage failure", id, err)
	}
	if _, err := raw.Exec(ctx,
		`UPDATE session_recordings SET server_id=$2::uuid WHERE source_event_id=$1`,
		eventID, serverID,
	); err != nil {
		t.Fatalf("restore recording lineage: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO events(id,org_id,server_id,type,data,trace_key,created_at)
		 OVERRIDING SYSTEM VALUE
		 VALUES($1,$2::uuid,$3::uuid,'process','{}'::jsonb,'proc:duplicate',now()+interval '1 microsecond')`,
		eventID, orgID, serverID,
	); err != nil {
		t.Fatalf("insert ambiguous source event: %v", err)
	}
	if id, err := store.SaveEventRecording(ctx, eventID, in); id != "" ||
		!errors.Is(err, ErrInvalidEventRecordingLineage) {
		t.Fatalf("ambiguous source replay=(%q,%v), want lineage failure", id, err)
	}
	var count int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM session_recordings WHERE source_event_id=$1`, eventID,
	).Scan(&count); err != nil || count != 1 {
		t.Fatalf("recording count=(%d,%v), want 1", count, err)
	}
}

// TestEventRecordingConcurrentIdempotencyIntegration 以两个独立连接池并发首写同一
// Event，证明唯一索引等待/冲突后两方只得到同谱系的一个录像 ID。
func TestEventRecordingConcurrentIdempotencyIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：两个并发写者都是 Worker 录像摄取，各自独占一个 Worker 槽连接。
	workerA := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	workerB := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	const (
		orgID    = "f2380000-0000-4000-8000-000000000011"
		serverID = "f2380000-0000-4000-8000-000000000012"
	)
	var eventID int64
	if err := raw.QueryRow(ctx,
		`INSERT INTO events(org_id,server_id,type,data,trace_key,created_at)
		 VALUES($1::uuid,$2::uuid,'process','{}'::jsonb,'proc:concurrent',now()) RETURNING id`,
		orgID, serverID,
	).Scan(&eventID); err != nil {
		t.Fatalf("insert concurrent source event: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM session_recordings WHERE source_event_id=$1`, eventID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE id=$1`, eventID)
	}()
	stamp := time.Now().UTC().Truncate(time.Microsecond)
	in := RecordingInput{
		OrgID: orgID, ServerID: serverID, SessionKind: "other",
		ActorUser: "uid:0", TraceKey: "proc:concurrent",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "rule=miner process=x pid=1 ppid=0"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	type result struct {
		id  string
		err error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, store := range []*Postgres{workerA, workerB} {
		go func(store *Postgres) {
			<-start
			id, err := store.SaveEventRecording(ctx, eventID, in)
			results <- result{id: id, err: err}
		}(store)
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.id == "" || second.id != first.id {
		t.Fatalf("concurrent results=(%q,%v),(%q,%v), want same id", first.id, first.err, second.id, second.err)
	}
	var count int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM session_recordings WHERE source_event_id=$1`, eventID,
	).Scan(&count); err != nil || count != 1 {
		t.Fatalf("concurrent recording count=(%d,%v), want 1", count, err)
	}
}

// TestAssetReadBoundaryIntegration 用真实 PostgreSQL 证明 server/agent 的无 CHECK
// TEXT 在物化前按 octet_length + CASE + valid-bit 失败关闭，exact/+1 不依赖测试替身。
func TestAssetReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID    = "f1360000-0000-4000-8000-000000000001"
		serverID = "f1360000-0000-4000-8000-000000000002"
		agentID  = "f1360000-0000-4000-8000-000000000003"
	)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.136 boundary') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	clearAssets := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear agents: %v", err)
		}
		if _, err := raw.Exec(ctx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID); err != nil {
			t.Fatalf("clear servers: %v", err)
		}
	}
	insertServer := func(hostname string) {
		t.Helper()
		if _, err := raw.Exec(ctx,
			`INSERT INTO servers (id,org_id,hostname,status,created_at) VALUES ($1::uuid,$2::uuid,$3,'online',now())`,
			serverID, orgID, hostname,
		); err != nil {
			t.Fatalf("insert server: %v", err)
		}
	}

	insertServer(strings.Repeat("h", MaxAssetHostnameBytes))
	if got, err := store.ListServers(ctx, AssetQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact server list=(%d,%v)", len(got), err)
	}
	clearAssets()

	insertServer(strings.Repeat("h", MaxAssetHostnameBytes+1))
	if got, err := store.ListServers(ctx, AssetQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("oversized hostname list=(%v,%v), want fixed whole-page failure", got, err)
	}
	clearAssets()

	insertServer("web01")
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,org_id,server_id,version,status,created_at) VALUES ($1::uuid,$2::uuid,$3::uuid,$4,'online',now())`,
		agentID, orgID, serverID, strings.Repeat("v", MaxAssetVersionBytes),
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if got, err := store.ListAgents(ctx, AssetQuery{OrgID: orgID, Limit: 1}); err != nil || len(got) != 1 {
		t.Fatalf("exact agent list=(%d,%v)", len(got), err)
	}
	if _, err := raw.Exec(ctx, `UPDATE agents SET version=$2 WHERE id=$1::uuid`,
		agentID, strings.Repeat("v", MaxAssetVersionBytes+1)); err != nil {
		t.Fatalf("oversize agent version: %v", err)
	}
	if got, err := store.ListAgents(ctx, AssetQuery{OrgID: orgID, Limit: 1}); !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("oversized version list=(%v,%v), want fixed whole-page failure", got, err)
	}
}

// TestCommandReadBoundaryIntegration 用真实 PostgreSQL 证明命令历史的 reason/detail
// 在物化前按逻辑字节预算失败关闭；高度可压缩 TEXT 也不能用 TOAST 存储尺寸旁路。
func TestCommandReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID     = "f1370000-0000-4000-8000-000000000001"
		serverID  = "f1370000-0000-4000-8000-000000000002"
		agentID   = "f1370000-0000-4000-8000-000000000003"
		commandID = "f1370000-0000-4000-8000-000000000004"
	)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.137 boundary') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agent_commands WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status,created_at) VALUES ($1::uuid,$2::uuid,'worker01','online',now())`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,org_id,server_id,status,created_at) VALUES ($1::uuid,$2::uuid,$3::uuid,'online',now())`,
		agentID, orgID, serverID,
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agent_commands
          (id,org_id,agent_id,action,target_ip,reason,ttl_sec,status,detail,created_at)
         VALUES ($1::uuid,$2::uuid,$3::uuid,'block_ip','45.9.148.99',$4,60,'pending',$5,now())`,
		commandID, orgID, agentID, strings.Repeat("r", MaxCommandReasonBytes),
		strings.Repeat("d", MaxCommandDetailBytes),
	); err != nil {
		t.Fatalf("insert command: %v", err)
	}
	query := CommandQuery{OrgID: orgID, Limit: 1}
	if got, err := store.ListCommands(ctx, query); err != nil || len(got) != 1 {
		t.Fatalf("exact command list=(%d,%v)", len(got), err)
	}

	if _, err := raw.Exec(ctx, `UPDATE agent_commands SET reason=$2 WHERE id=$1::uuid`,
		commandID, strings.Repeat("r", MaxCommandReasonBytes+1)); err != nil {
		t.Fatalf("oversize command reason: %v", err)
	}
	var diskBytes, textBytes int
	if err := raw.QueryRow(ctx,
		`SELECT pg_column_size(reason),octet_length(reason) FROM agent_commands WHERE id=$1::uuid`,
		commandID,
	).Scan(&diskBytes, &textBytes); err != nil {
		t.Fatalf("measure command reason: %v", err)
	}
	if textBytes != MaxCommandReasonBytes+1 || diskBytes >= textBytes {
		t.Fatalf("compression precondition disk=%d text=%d", diskBytes, textBytes)
	}
	if got, err := store.ListCommands(ctx, query); !errors.Is(err, ErrInvalidCommandList) || got != nil {
		t.Fatalf("oversized reason list=(%v,%v), want fixed whole-page failure", got, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE agent_commands SET reason=$2,detail=$3 WHERE id=$1::uuid`,
		commandID, strings.Repeat("r", MaxCommandReasonBytes), strings.Repeat("d", MaxCommandDetailBytes+1)); err != nil {
		t.Fatalf("oversize command detail: %v", err)
	}
	if got, err := store.ListCommands(ctx, query); !errors.Is(err, ErrInvalidCommandList) || got != nil {
		t.Fatalf("oversized detail list=(%v,%v), want fixed whole-page failure", got, err)
	}
}

// TestSecurityRuleReadBoundaryIntegration 用真实 PostgreSQL 锁定逻辑 TEXT/JSONB
// 预算、管理分页以及 Worker 的第 1025 条超限探针；不使用 pg_column_size。
func TestSecurityRuleReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：管理分页是 API 读面，启用规则缓存装载是 Worker 读面，各经自己的槽执行。
	apiStore := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	workerStore := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const orgID = "f1380000-0000-4000-8000-000000000001"
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.138 boundary') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM security_rules WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	exactName := strings.Repeat("😀", rules.MaxNameRunes)
	if _, err := raw.Exec(ctx, `INSERT INTO security_rules
          (org_id,name,category,conditions,score,severity,enabled)
        VALUES ($1::uuid,$2,'ssh',$3::jsonb,85,'high',true)`,
		orgID, exactName, `{"schema":"event-v1","min_source_score":60}`,
	); err != nil {
		t.Fatalf("insert exact rule: %v", err)
	}
	query := SecurityRuleQuery{OrgID: orgID, Limit: 1}
	if got, err := apiStore.ListSecurityRules(ctx, query); err != nil || len(got) != 1 {
		t.Fatalf("exact management list=(%d,%v)", len(got), err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO security_rules
          (org_id,name,category,conditions,score,severity,enabled)
        VALUES ($1::uuid,'ASCII','ssh',$2::jsonb,85,'high',true),
               ($1::uuid,'界','ssh',$2::jsonb,85,'high',true)`,
		orgID, `{"schema":"event-v1","min_source_score":60}`); err != nil {
		t.Fatalf("insert C collation rules: %v", err)
	}
	ordered, err := apiStore.ListSecurityRules(ctx, SecurityRuleQuery{OrgID: orgID, Limit: 3})
	if err != nil || len(ordered) != 3 {
		t.Fatalf("C collation list count=%d err=%v", len(ordered), err)
	}
	if ordered[0].Name != "ASCII" || ordered[1].Name != "界" || ordered[2].Name != exactName {
		t.Fatalf("C collation order=%v", []string{ordered[0].Name, ordered[1].Name, ordered[2].Name})
	}
	if _, err := raw.Exec(ctx, `DELETE FROM security_rules WHERE org_id=$1::uuid AND name<>$2`, orgID, exactName); err != nil {
		t.Fatalf("clear C collation rules: %v", err)
	}

	if _, err := raw.Exec(ctx, `UPDATE security_rules SET name=$2 WHERE org_id=$1::uuid`,
		orgID, exactName+"x"); err != nil {
		t.Fatalf("oversize name: %v", err)
	}
	if got, err := apiStore.ListSecurityRules(ctx, query); !errors.Is(err, ErrInvalidSecurityRuleResult) || got != nil {
		t.Fatalf("oversized name list=(%v,%v)", got, err)
	}

	oversizedConditions := `{"schema":"event-v1","min_source_score":60,"padding":"` +
		strings.Repeat("z", MaxSecurityRuleConditionsBytes) + `"}`
	if _, err := raw.Exec(ctx, `UPDATE security_rules SET name='rule-1',conditions=$2::jsonb WHERE org_id=$1::uuid`,
		orgID, oversizedConditions); err != nil {
		t.Fatalf("oversize conditions: %v", err)
	}
	if got, err := apiStore.ListSecurityRules(ctx, query); !errors.Is(err, ErrInvalidSecurityRuleResult) || got != nil {
		t.Fatalf("oversized conditions list=(%v,%v)", got, err)
	}

	if _, err := raw.Exec(ctx, `DELETE FROM security_rules WHERE org_id=$1::uuid`, orgID); err != nil {
		t.Fatalf("clear rules: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO security_rules
          (org_id,name,category,conditions,score,severity,enabled)
        SELECT $1::uuid,'rule-'||i,'ssh','{"schema":"event-v1","min_source_score":60}'::jsonb,
               85,'high',true FROM generate_series(1,$2) AS i`,
		orgID, MaxEnabledSecurityRules+1); err != nil {
		t.Fatalf("insert enabled probe set: %v", err)
	}
	if got, err := workerStore.ListEnabledSecurityRules(ctx, orgID); err != nil || len(got) != MaxEnabledSecurityRules+1 {
		t.Fatalf("enabled probe list=(%d,%v)", len(got), err)
	}
}

// TestSecurityRuleEnabledCapacityIntegration 用两个独立连接并发争用最后一个启用
// 名额，锁定“检查容量 + 写入”在同一组织 advisory transaction lock 下串行完成。
func TestSecurityRuleEnabledCapacityIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：两个并发创建者都是 API 管理写面，各自独占一个 API 槽连接。
	left := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	right := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID   = "f1390000-0000-4000-8000-000000000001"
		actorID = "f1390000-0000-4000-8000-000000000002"
	)
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.139 capacity') ON CONFLICT (id) DO NOTHING`,
		orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users (id,org_id,username,password_hash,role)
        VALUES ($1::uuid,$2::uuid,'m4139-capacity-actor','integration-placeholder','admin')
        ON CONFLICT (id) DO UPDATE SET is_active=true,deleted_at=NULL`, actorID, orgID); err != nil {
		t.Fatalf("insert actor: %v", err)
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM security_rules WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	if _, err := raw.Exec(ctx, `INSERT INTO security_rules
          (org_id,name,category,conditions,score,severity,enabled)
        SELECT $1::uuid,'rule-'||i,'ssh','{"schema":"event-v1","min_source_score":60}'::jsonb,
               85,'high',true FROM generate_series(1,$2) AS i`,
		orgID, MaxEnabledSecurityRules-1); err != nil {
		t.Fatalf("seed enabled rules: %v", err)
	}

	stores := []*Postgres{left, right}
	inputs := []rules.Input{
		{Name: "concurrent-left", Category: "ssh", Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60}, Score: 85, Severity: "high", Enabled: true},
		{Name: "concurrent-right", Category: "ssh", Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60}, Score: 85, Severity: "high", Enabled: true},
	}
	start := make(chan struct{})
	results := make(chan error, len(stores))
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			_, err := stores[index].CreateSecurityRule(ctx, orgID, actorID, inputs[index])
			results <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	var succeeded, capacityRejected int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrSecurityRuleEnabledCapacity):
			capacityRejected++
		default:
			t.Fatalf("unexpected concurrent result: %v", err)
		}
	}
	if succeeded != 1 || capacityRejected != 1 {
		t.Fatalf("results=(success=%d,capacity=%d), want (1,1)", succeeded, capacityRejected)
	}
	var enabledCount int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM security_rules
        WHERE org_id=$1::uuid AND enabled AND conditions->>'schema'='event-v1'`, orgID).Scan(&enabledCount); err != nil {
		t.Fatalf("count enabled rules: %v", err)
	}
	if enabledCount != MaxEnabledSecurityRules {
		t.Fatalf("enabled count=%d, want %d", enabledCount, MaxEnabledSecurityRules)
	}
}

// TestThreatIntelReadBoundaryIntegration 用真实 PostgreSQL 锁定 TEXT[] 单项、JSONB
// 逻辑文本与对象项数预算；高度可压缩 JSONB 也不得按 pg_column_size 放行。
func TestThreatIntelReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：持久化信誉由 API 管理读面与 Worker 富化路径共用，两个槽逐阶段各读一次。
	readers := []*Postgres{
		openServiceIntegrationStore(t, ctx, apiIntegrationService),
		openServiceIntegrationStore(t, ctx, workerIntegrationService),
	}

	const ip = "45.9.148.90"
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM threat_intel WHERE ip=$1::inet`, ip)
	}()

	categories := make([]string, MaxThreatIntelCategories)
	sources := make(map[string]int, MaxThreatIntelSources)
	for i := 0; i < MaxThreatIntelCategories; i++ {
		categories[i] = fmt.Sprintf("category%02d", i)
	}
	for i := 0; i < MaxThreatIntelSources; i++ {
		sources[fmt.Sprintf("source%02d", i)] = i
	}
	sourcesJSON, err := json.Marshal(sources)
	if err != nil {
		t.Fatalf("marshal sources: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO threat_intel
          (ip,score,categories,sources,country,expires_at)
        VALUES ($1::inet,90,$2,$3::jsonb,'US',NULL)
        ON CONFLICT (ip) DO UPDATE SET score=EXCLUDED.score,categories=EXCLUDED.categories,
          sources=EXCLUDED.sources,country=EXCLUDED.country,expires_at=NULL`,
		ip, categories, string(sourcesJSON)); err != nil {
		t.Fatalf("insert exact threat intel: %v", err)
	}
	for i, store := range readers {
		if got, err := store.GetThreatIntel(ctx, ip); err != nil || len(got.Categories) != MaxThreatIntelCategories || len(got.Sources) != MaxThreatIntelSources {
			t.Fatalf("reader %d exact result=(%#v,%v)", i, got, err)
		}
	}

	assertInvalid := func(label string) {
		t.Helper()
		for i, store := range readers {
			if got, err := store.GetThreatIntel(ctx, ip); !errors.Is(err, ErrInvalidThreatIntelResult) || got.IP != "" {
				t.Fatalf("reader %d %s result=(%#v,%v)", i, label, got, err)
			}
		}
	}
	if _, err := raw.Exec(ctx, `UPDATE threat_intel SET categories=$2 WHERE ip=$1::inet`,
		ip, []string{strings.Repeat("a", MaxThreatIntelCategoryBytes+1)}); err != nil {
		t.Fatalf("oversize category: %v", err)
	}
	assertInvalid("oversize category")

	tooManyCategories := make([]string, MaxThreatIntelCategories+1)
	for i := range tooManyCategories {
		tooManyCategories[i] = fmt.Sprintf("category%02d", i)
	}
	if _, err := raw.Exec(ctx, `UPDATE threat_intel SET categories=$2 WHERE ip=$1::inet`, ip, tooManyCategories); err != nil {
		t.Fatalf("too many categories: %v", err)
	}
	assertInvalid("too many categories")

	oversizedSources := `{"` + strings.Repeat("x", MaxThreatIntelSourcesJSONBytes) + `":1}`
	if _, err := raw.Exec(ctx, `UPDATE threat_intel SET categories=$2,sources=$3::jsonb WHERE ip=$1::inet`,
		ip, categories, oversizedSources); err != nil {
		t.Fatalf("oversize sources: %v", err)
	}
	assertInvalid("oversize sources")

	tooManySources := make(map[string]int, MaxThreatIntelSources+1)
	for i := 0; i <= MaxThreatIntelSources; i++ {
		tooManySources[fmt.Sprintf("source%02d", i)] = i
	}
	tooManyJSON, err := json.Marshal(tooManySources)
	if err != nil {
		t.Fatalf("marshal too many sources: %v", err)
	}
	if _, err := raw.Exec(ctx, `UPDATE threat_intel SET sources=$2::jsonb WHERE ip=$1::inet`, ip, string(tooManyJSON)); err != nil {
		t.Fatalf("too many sources: %v", err)
	}
	assertInvalid("too many sources")
}

// TestAlertChannelPolicyReadBoundaryIntegration 用真实 PostgreSQL 锁定 name 的逻辑
// 字节预算、第四行探针和 config 永不进入管理投影。测试仅操作一次性组织。
func TestAlertChannelPolicyReadBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID          = "41414141-4141-4141-8141-414141414141"
		configSentinel = "alert-channel-config-secret-sentinel"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM alert_channels WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4141')
		ON CONFLICT (id) DO NOTHING`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM alert_channels WHERE org_id=$1::uuid`, orgID); err != nil {
		t.Fatalf("clear policies: %v", err)
	}

	exactName := strings.Repeat("😀", MaxAlertChannelNameRunes)
	if len(exactName) != MaxAlertChannelNameBytes {
		t.Fatalf("exact name bytes=%d", len(exactName))
	}
	if _, err := raw.Exec(ctx, `INSERT INTO alert_channels
		(org_id,name,kind,config,min_severity,enabled,managed_by_console)
		VALUES ($1::uuid,$2,'telegram',jsonb_build_object('token',$3::text),'high',true,true)`,
		orgID, exactName, configSentinel); err != nil {
		t.Fatalf("insert exact policy: %v", err)
	}
	got, err := store.ListAlertChannelPolicies(ctx, orgID)
	if err != nil || len(got) != 1 || got[0].Name != exactName || strings.Contains(fmt.Sprintf("%+v", got), configSentinel) {
		t.Fatalf("exact policies=(%+v,%v)", got, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE alert_channels SET name=$2
		WHERE org_id=$1::uuid AND kind='telegram' AND managed_by_console`,
		orgID, strings.Repeat("a", MaxAlertChannelNameBytes+1)); err != nil {
		t.Fatalf("oversize name: %v", err)
	}
	if got, err := store.ListAlertChannelPolicies(ctx, orgID); !errors.Is(err, ErrInvalidAlertChannelPolicyResult) || got != nil {
		t.Fatalf("oversize result=(%+v,%v)", got, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE alert_channels SET name='telegram'
		WHERE org_id=$1::uuid AND kind='telegram' AND managed_by_console`, orgID); err != nil {
		t.Fatalf("restore telegram: %v", err)
	}
	for _, kind := range []string{"webhook", "email", "pagerduty"} {
		if _, err := raw.Exec(ctx, `INSERT INTO alert_channels
			(org_id,name,kind,config,min_severity,enabled,managed_by_console)
			VALUES ($1::uuid,$2,$2,'{}'::jsonb,'high',true,true)`, orgID, kind); err != nil {
			t.Fatalf("insert %s: %v", kind, err)
		}
	}
	if got, err := store.ListAlertChannelPolicies(ctx, orgID); !errors.Is(err, ErrInvalidAlertChannelPolicyResult) || got != nil {
		t.Fatalf("fourth/unknown result=(%+v,%v)", got, err)
	}
}

// TestSiteCensusBoundaryIntegration 用真实 PostgreSQL 锁定 sites TEXT 逻辑字节、
// 第 129 行探针及 Upsert 在旧清册异常时的整事务零变更。
func TestSiteCensusBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgID        = "f1430000-0000-4000-8000-000000000001"
		serverID     = "f1430000-0000-4000-8000-000000000002"
		foreignOrgID = "f1430000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM sites WHERE server_id=$1::uuid OR org_id IN ($2::uuid,$3::uuid)`, serverID, orgID, foreignOrgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgID, foreignOrgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name)
		VALUES ($1::uuid,'m4143'),($2::uuid,'m4192-foreign')
		ON CONFLICT (id) DO NOTHING`, orgID, foreignOrgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status)
		VALUES ($1::uuid,$2::uuid,'m4143','online')`, serverID, orgID); err != nil {
		t.Fatalf("seed server: %v", err)
	}
	clearSites := func() {
		t.Helper()
		if _, err := raw.Exec(ctx, `DELETE FROM sites WHERE server_id=$1::uuid`, serverID); err != nil {
			t.Fatalf("clear sites: %v", err)
		}
	}

	exactRoot := "/" + strings.Repeat("x", MaxSiteDocRootBytes-1)
	if _, err := raw.Exec(ctx, `INSERT INTO sites(server_id,org_id,domain,doc_root)
		VALUES ($1::uuid,$2::uuid,'exact.example',$3)`, serverID, orgID, exactRoot); err != nil {
		t.Fatalf("insert exact root: %v", err)
	}
	if got, err := store.ListSiteRoots(ctx, orgID, serverID); err != nil || len(got) != 1 || got[0].DocRoot != exactRoot {
		t.Fatalf("exact roots=(%+v,%v)", got, err)
	}

	overRoot := "/" + strings.Repeat("x", MaxSiteDocRootBytes)
	if _, err := raw.Exec(ctx, `UPDATE sites SET doc_root=$2 WHERE server_id=$1::uuid`, serverID, overRoot); err != nil {
		t.Fatalf("oversize root: %v", err)
	}
	var textBytes, diskBytes int
	if err := raw.QueryRow(ctx, `SELECT octet_length(doc_root),pg_column_size(doc_root)
		FROM sites WHERE server_id=$1::uuid`, serverID).Scan(&textBytes, &diskBytes); err != nil {
		t.Fatalf("measure oversized root: %v", err)
	}
	if textBytes != MaxSiteDocRootBytes+1 || diskBytes >= textBytes {
		t.Fatalf("root sizes=(text:%d,disk:%d)", textBytes, diskBytes)
	}
	if got, err := store.ListSiteRoots(ctx, orgID, serverID); !errors.Is(err, ErrInvalidSiteRootResult) || got != nil {
		t.Fatalf("oversize roots=(%+v,%v)", got, err)
	}
	clearSites()

	if _, err := raw.Exec(ctx, `INSERT INTO sites(server_id,org_id,domain,doc_root)
		SELECT $1::uuid,$2::uuid,'site-'||i||'.example','/www/site-'||i
		FROM generate_series(1,$3::int) AS i`, serverID, orgID, MaxSiteCensusRecords+1); err != nil {
		t.Fatalf("insert excess sites: %v", err)
	}
	if got, err := store.ListSiteRoots(ctx, orgID, serverID); !errors.Is(err, ErrInvalidSiteRootResult) || got != nil {
		t.Fatalf("excess roots=(%+v,%v)", got, err)
	}
	if err := store.UpsertCensus(ctx, orgID, serverID, []SiteInput{{DocRoot: "/www/new", Domain: "new.example"}}); !errors.Is(err, ErrInvalidSiteRootResult) {
		t.Fatalf("upsert against excess old census error=%v", err)
	}
	var count int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM sites WHERE server_id=$1::uuid AND deleted_at IS NULL`, serverID).Scan(&count); err != nil {
		t.Fatalf("count unchanged sites: %v", err)
	}
	if count != MaxSiteCensusRecords+1 {
		t.Fatalf("site count=%d, want unchanged %d", count, MaxSiteCensusRecords+1)
	}

	clearSites()
	if _, err := raw.Exec(ctx, `INSERT INTO sites(server_id,org_id,domain,doc_root)
		VALUES ($1::uuid,$2::uuid,'foreign.example','/www/foreign')`, serverID, foreignOrgID); err != nil {
		t.Fatalf("insert foreign-org site: %v", err)
	}
	if got, err := store.ListSiteRoots(ctx, orgID, serverID); got != nil || !errors.Is(err, ErrInvalidSiteLineage) {
		t.Fatalf("foreign lineage roots=(%+v,%v), want nil ErrInvalidSiteLineage", got, err)
	}
	if err := store.UpsertCensus(ctx, orgID, serverID, []SiteInput{{DocRoot: "/www/local", Domain: "local.example"}}); !errors.Is(err, ErrInvalidSiteLineage) {
		t.Fatalf("foreign lineage upsert error=%v, want ErrInvalidSiteLineage", err)
	}
	var activeForeign, activeLocal int
	if err := raw.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE org_id=$2::uuid AND deleted_at IS NULL),
		count(*) FILTER (WHERE org_id=$3::uuid AND deleted_at IS NULL)
		FROM sites WHERE server_id=$1::uuid`, serverID, foreignOrgID, orgID).Scan(&activeForeign, &activeLocal); err != nil {
		t.Fatalf("count lineage rows: %v", err)
	}
	if activeForeign != 1 || activeLocal != 0 {
		t.Fatalf("lineage failure changed census: foreign=%d local=%d", activeForeign, activeLocal)
	}
	if got, err := store.ListSiteRoots(ctx, foreignOrgID, serverID); got != nil || !errors.Is(err, ErrInvalidSiteLineage) {
		t.Fatalf("wrong parent org roots=(%+v,%v), want nil ErrInvalidSiteLineage", got, err)
	}
	if _, err := raw.Exec(ctx, `UPDATE sites SET deleted_at=now() WHERE server_id=$1::uuid`, serverID); err != nil {
		t.Fatalf("soft-delete foreign site: %v", err)
	}
	if got, err := store.ListSiteRoots(ctx, orgID, serverID); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("soft-deleted foreign roots=(%+v,%v), want empty success", got, err)
	}
}

// TestLoginAccountBoundaryIntegration 用真实 PostgreSQL 锁定 username 在 pgx
// 物化前按逻辑 UTF-8 字节隔离；高度可压缩 TEXT 不能用磁盘尺寸绕过 4 KiB 边界。
func TestLoginAccountBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID  = "f1440000-0000-4000-8000-000000000001"
		userID = "f1440000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4144')
		ON CONFLICT (id) DO NOTHING`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	exactUsername := strings.Repeat("u", MaxLoginUsernameBytes)
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,$3,'$argon2id$bounded','viewer',true)`,
		userID, orgID, exactUsername); err != nil {
		t.Fatalf("seed exact user: %v", err)
	}
	if got, err := store.UserByUsername(ctx, orgID, exactUsername); err != nil || got.Username != exactUsername {
		t.Fatalf("exact account=(%+v,%v)", got, err)
	}

	overUsername := strings.Repeat("u", MaxLoginUsernameBytes+1)
	if _, err := raw.Exec(ctx, `UPDATE users SET username=$2 WHERE id=$1::uuid`, userID, overUsername); err != nil {
		t.Fatalf("update oversized username: %v", err)
	}
	var textBytes, diskBytes int
	if err := raw.QueryRow(ctx, `SELECT octet_length(username),pg_column_size(username)
		FROM users WHERE id=$1::uuid`, userID).Scan(&textBytes, &diskBytes); err != nil {
		t.Fatalf("measure oversized username: %v", err)
	}
	if textBytes != MaxLoginUsernameBytes+1 || diskBytes >= textBytes {
		t.Fatalf("username sizes=(text:%d,disk:%d)", textBytes, diskBytes)
	}
	if got, err := store.UserByUsername(ctx, orgID, overUsername); !errors.Is(err, ErrInvalidLoginAccount) || !reflect.DeepEqual(got, UserRow{}) {
		t.Fatalf("oversize account=(%+v,%v)", got, err)
	}
}

// TestLoginAccountCapabilityRoleIntegration proves the deployed API LOGIN
// capability can materialize exactly the bounded account projection used by
// the public login handler. The bootstrap owner is used only to create and
// remove the isolated fixture; the read itself cannot inherit owner rights.
func TestLoginAccountCapabilityRoleIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)

	const (
		orgID  = "f2890000-0000-4000-8000-000000000001"
		userID = "f2890000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4289')`, orgID); err != nil {
		t.Fatal("seed organization failed")
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES($1::uuid,$2::uuid,'m4289-login',$3,'owner',TRUE)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatal("seed account failed")
	}
	got, err := NewWithPool(apiPool, nil).UserByUsername(ctx, orgID, "m4289-login")
	if err != nil || got.ID != userID || got.OrgID != orgID || got.Role != "owner" || !got.IsActive {
		var pgErr *pgconn.PgError
		pgCode := "none"
		pgPosition := int32(0)
		if errors.As(err, &pgErr) {
			pgCode = pgErr.Code
			pgPosition = pgErr.Position
		}
		t.Fatalf("capability account projection invalid: err=%t invalid=%t not_found=%t pgcode=%s position=%d id=%t org=%t role=%t active=%t",
			err != nil, errors.Is(err, ErrInvalidLoginAccount), errors.Is(err, ErrNotFound),
			pgCode, pgPosition, got.ID == userID, got.OrgID == orgID, got.Role == "owner", got.IsActive)
	}
}

// TestCreateLoginSessionCapabilityRoleIntegration executes the complete
// login-history/access-session commit through the deployed API LOGIN role.
// Unit mocks cannot prove PostgreSQL syntax, conflict-target permissions, or
// the column ACL introduced by later session migrations.
func TestCreateLoginSessionCapabilityRoleIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)
	const (
		orgID     = "f2891000-0000-4000-8000-000000000001"
		userID    = "f2891000-0000-4000-8000-000000000002"
		sessionID = "f2891000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_login_history WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM refresh_key_identity`)
	}()
	if _, err := owner.Exec(ctx, `DELETE FROM refresh_key_identity`); err != nil {
		t.Fatal("reset refresh key identity failed")
	}
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4289-session')`, orgID); err != nil {
		t.Fatal("seed organization failed")
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES($1::uuid,$2::uuid,'m4289-session',$3,'owner',TRUE)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatal("seed account failed")
	}
	refreshIdentity := bytes.Repeat([]byte{0x33}, 32)
	if status, err := NewWithPool(apiPool, nil).CheckRefreshKeyring(ctx, refreshIdentity, nil); err != nil ||
		status != RefreshKeyIdentityVerified {
		t.Fatalf("bind refresh keyring: status=%d err=%v", status, err)
	}
	result, err := NewWithPool(apiPool, nil).CreateLoginSession(ctx, LoginSessionInput{
		LoginHistoryInput: LoginHistoryInput{OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1,
			Method: LoginMethodPassword, SessionKind: LoginSessionFull},
		SessionID: sessionID,
		AccessTTL: 15 * time.Minute,
		Refresh: &RefreshSessionIssue{Generation: 1, CurrentHash: bytes.Repeat([]byte{0x31}, 32),
			CSRFHash: bytes.Repeat([]byte{0x32}, 32), KeyIdentity: refreshIdentity,
			FamilyTTL: 30 * 24 * time.Hour},
	})
	if err != nil || result.Session.ID != sessionID || result.Session.AuthMethod != LoginMethodPassword ||
		result.History.Method != LoginMethodPassword || result.Session.CreatedAt.Nanosecond() != 0 ||
		!result.Session.ExpiresAt.Equal(result.Session.CreatedAt.Add(15*time.Minute)) ||
		!result.RefreshExpiresAt.Equal(result.Session.CreatedAt.Add(30*24*time.Hour)) {
		var pgErr *pgconn.PgError
		pgCode := "none"
		pgPosition := int32(0)
		if errors.As(err, &pgErr) {
			pgCode, pgPosition = pgErr.Code, pgErr.Position
		}
		t.Fatalf("capability session commit invalid: err=%t invalid=%t conflict=%t pgcode=%s position=%d session=%t method=%t history=%t",
			err != nil, errors.Is(err, ErrInvalidAccountSession), errors.Is(err, ErrAccountSessionConflict),
			pgCode, pgPosition, result.Session.ID == sessionID, result.Session.AuthMethod == LoginMethodPassword,
			result.History.Method == LoginMethodPassword)
	}
}

// TestInitialLoginAuthorityAfterUserLockWaitIntegration 以真实用户行锁证明首次登录
// 只能在等待结束后冻结数据库时刻，不能退回事务开始时刻或API进程时钟。
func TestInitialLoginAuthorityAfterUserLockWaitIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)
	const (
		orgID     = "f2900000-0000-4000-8000-000000000001"
		userID    = "f2900000-0000-4000-8000-000000000002"
		sessionID = "f2900000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_login_history WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4290-authority')`, orgID); err != nil {
		t.Fatal("seed organization failed")
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES($1::uuid,$2::uuid,'m4290-authority',$3,'viewer',TRUE)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatal("seed account failed")
	}
	lockTx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal("begin lock transaction failed")
	}
	defer func() { _ = lockTx.Rollback(ctx) }()
	var lockedID string
	if err := lockTx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1::uuid FOR UPDATE`, userID).Scan(&lockedID); err != nil || lockedID != userID {
		t.Fatal("lock account failed")
	}
	type loginOutcome struct {
		result LoginSessionResult
		err    error
	}
	var requestFloor time.Time
	if err := lockTx.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&requestFloor); err != nil {
		t.Fatal("read request floor failed")
	}
	requestFloor = requestFloor.UTC().Truncate(time.Second)
	started := make(chan struct{})
	finished := make(chan loginOutcome, 1)
	go func() {
		close(started)
		result, createErr := NewWithPool(apiPool, nil).CreateLoginSession(ctx, LoginSessionInput{
			LoginHistoryInput: LoginHistoryInput{OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1,
				Method: LoginMethodPassword, SessionKind: LoginSessionFull},
			SessionID: sessionID, AccessTTL: 15 * time.Minute,
		})
		finished <- loginOutcome{result: result, err: createErr}
	}()
	<-started
	select {
	case outcome := <-finished:
		t.Fatalf("login escaped held user lock: result=%#v error=%v", outcome.result, outcome.err)
	case <-time.After(100 * time.Millisecond):
	}
	var releaseFloor time.Time
	for {
		if err := lockTx.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&releaseFloor); err != nil {
			t.Fatal("read release floor failed")
		}
		releaseFloor = releaseFloor.UTC().Truncate(time.Second)
		if releaseFloor.After(requestFloor) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := lockTx.Commit(ctx); err != nil {
		t.Fatal("release account lock failed")
	}
	outcome := <-finished
	if outcome.err != nil || outcome.result.Session.CreatedAt.Before(releaseFloor) ||
		!outcome.result.Session.ExpiresAt.Equal(outcome.result.Session.CreatedAt.Add(15*time.Minute)) {
		t.Fatalf("result=%#v release_floor=%v error=%v", outcome.result, releaseFloor, outcome.err)
	}
}

// TestSessionVerificationDatabaseClockIntegration proves the deployed API
// capability evaluates both signed JWT bounds and the server-side session
// ledger in one PostgreSQL-authoritative statement. A process-local clock is
// never consulted by VerifySession.
func TestSessionVerificationDatabaseClockIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	defer ClosePool(apiPool)
	const (
		orgID     = "f2910000-0000-4000-8000-000000000001"
		userID    = "f2910000-0000-4000-8000-000000000002"
		sessionID = "f2910000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_login_history WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4291-authority')`, orgID); err != nil {
		t.Fatal("seed organization failed")
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES($1::uuid,$2::uuid,'m4291-authority',$3,'viewer',TRUE)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatal("seed account failed")
	}
	store := NewWithPool(apiPool, nil)
	result, err := store.CreateLoginSession(ctx, LoginSessionInput{
		LoginHistoryInput: LoginHistoryInput{OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1,
			Method: LoginMethodPassword, SessionKind: LoginSessionFull},
		SessionID: sessionID, AccessTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateLoginSession: %v", err)
	}
	// The verifier consumes a signed JWT identity. NumericDate decoding projects
	// every bound to time.UTC even if pgx represented the equal database instant
	// with a connection-specific location object.
	issuedAt := result.Session.CreatedAt.UTC().Truncate(time.Second)
	valid := auth.SessionIdentity{UserID: userID, OrgID: orgID, Role: "viewer", AuthVersion: 1,
		SessionID: sessionID, IssuedAt: issuedAt, NotBefore: issuedAt,
		ExpiresAt: issuedAt.Add(5 * time.Minute)}
	if !auth.ValidSessionIdentityTimes(valid) {
		t.Fatal("database session did not produce a valid signed-identity fixture")
	}
	if err := store.VerifySession(ctx, valid); err != nil {
		t.Fatalf("database-valid JWT window rejected: %v", err)
	}

	expired := valid
	expired.IssuedAt = result.Session.CreatedAt.Add(-time.Second)
	expired.NotBefore = expired.IssuedAt
	expired.ExpiresAt = result.Session.CreatedAt
	if err := store.VerifySession(ctx, expired); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("database-expired JWT error=%v, want ErrSessionInvalid", err)
	}
	future := valid
	future.IssuedAt = result.Session.CreatedAt.Add(time.Hour)
	future.NotBefore = future.IssuedAt
	future.ExpiresAt = future.IssuedAt.Add(5 * time.Minute)
	if err := store.VerifySession(ctx, future); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("database-not-before JWT error=%v, want ErrSessionInvalid", err)
	}
}

// TestLoginHistoryRingIntegration 用真实 PostgreSQL 锁定当前用户的generation推进、
// 100槽覆盖和倒序keyset。该事实只表示Center已签发凭据并提交记录，不表示HTTP响应已送达。
func TestLoginHistoryRingIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID  = "f2700000-0000-4000-8000-000000000001"
		userID = "f2700000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM user_login_history WHERE user_id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4270')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'history-user',$3,'viewer',true)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	for generation := int64(1); generation <= 101; generation++ {
		entry, err := store.RecordSuccessfulLogin(ctx, LoginHistoryInput{
			OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1,
			Method: LoginMethodPassword, SessionKind: LoginSessionFull,
		})
		if err != nil || entry.Generation != generation {
			t.Fatalf("record generation %d=(%+v,%v)", generation, entry, err)
		}
	}
	page, err := store.ListOwnLoginHistory(ctx, orgID, userID, 0, LoginHistoryCapacity)
	if err != nil || len(page) != LoginHistoryCapacity {
		t.Fatalf("ring page len=%d err=%v", len(page), err)
	}
	if page[0].Generation != 101 || page[99].Generation != 2 {
		t.Fatalf("ring bounds first=%+v last=%+v", page[0], page[99])
	}
	older, err := store.ListOwnLoginHistory(ctx, orgID, userID, 51, 10)
	if err != nil || len(older) != 10 || older[0].Generation != 50 || older[9].Generation != 41 {
		t.Fatalf("older page=%+v err=%v", older, err)
	}
	var rows int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM user_login_history WHERE user_id=$1::uuid`, userID).Scan(&rows); err != nil || rows != LoginHistoryCapacity {
		t.Fatalf("history rows=%d err=%v", rows, err)
	}
}

// TestRevokeOtherOwnSessionsIntegration locks the one-statement exclusion
// proof: the authenticated full-session sid survives while every other
// bounded access/refresh ledger row becomes unusable. A response-loss retry
// converges without advancing an account generation.
func TestRevokeOtherOwnSessionsIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID   = "f2810000-0000-4000-8000-000000000001"
		userID  = "f2810000-0000-4000-8000-000000000002"
		current = "f2810000-0000-4000-8000-000000000003"
		otherA  = "f2810000-0000-4000-8000-000000000004"
		otherB  = "f2810000-0000-4000-8000-000000000005"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4281')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'session-user',$3,'viewer',true)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	now := time.Now().UTC()
	methods := []string{LoginMethodPassword, LoginMethodPasswordTOTP, LoginMethodPasswordRecovery}
	for index, id := range []string{current, otherA, otherB} {
		if _, err := raw.Exec(ctx, `INSERT INTO user_sessions
			(user_id,org_id,slot,id,generation,auth_version,session_kind,auth_method,created_at,expires_at)
			VALUES ($1::uuid,$2::uuid,$3,$4::uuid,$5,1,'full',$6,$7,$8)`,
			userID, orgID, index+1, id, index+1, methods[index], now, now.Add(time.Hour)); err != nil {
			t.Fatalf("seed session %d: %v", index, err)
		}
	}
	sessions, err := store.ListOwnSessions(ctx, orgID, userID, MaxAccountSessionLimit)
	if err != nil || len(sessions) != 3 || sessions[0].AuthMethod != LoginMethodPasswordRecovery ||
		sessions[1].AuthMethod != LoginMethodPasswordTOTP || sessions[2].AuthMethod != LoginMethodPassword {
		t.Fatalf("session methods=%+v err=%v", sessions, err)
	}
	if err := store.RevokeOtherOwnSessions(ctx, orgID, userID, current); err != nil {
		t.Fatalf("first revoke: %v", err)
	}
	if err := store.RevokeOtherOwnSessions(ctx, orgID, userID, current); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
	rows, err := raw.Query(ctx, `SELECT id::text,revoked_at IS NOT NULL FROM user_sessions
		WHERE user_id=$1::uuid ORDER BY id`, userID)
	if err != nil {
		t.Fatalf("read sessions: %v", err)
	}
	defer rows.Close()
	got := make(map[string]bool, 3)
	for rows.Next() {
		var id string
		var revoked bool
		if err := rows.Scan(&id, &revoked); err != nil {
			t.Fatalf("scan session: %v", err)
		}
		got[id] = revoked
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate sessions: %v", err)
	}
	if len(got) != 3 || got[current] || !got[otherA] || !got[otherB] {
		t.Fatalf("revocation state=%v", got)
	}
}

// TestRefreshRotationAuthorityTimeIntegration proves that rotation derives its
// issuance, grace, expiry, and persisted timestamps from PostgreSQL only after
// locking the session row. The HTTP process supplies a duration, never a wall clock.
func TestRefreshRotationAuthorityTimeIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)

	const (
		orgID     = "f2880000-0000-4000-8000-000000000001"
		userID    = "f2880000-0000-4000-8000-000000000002"
		sessionID = "f2880000-0000-4000-8000-000000000003"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM refresh_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM refresh_key_identity`); err != nil {
		t.Fatal("reset refresh key identity failed")
	}
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4288')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'refresh-authority',$3,'viewer',true)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	current := bytes.Repeat([]byte{0x11}, 32)
	successor := bytes.Repeat([]byte{0x22}, 32)
	csrf := bytes.Repeat([]byte{0x33}, 32)
	identity := bytes.Repeat([]byte{0x34}, 32)
	if status, err := store.CheckRefreshKeyring(ctx, identity, nil); err != nil ||
		status != RefreshKeyIdentityVerified {
		t.Fatalf("bind refresh keyring: status=%d err=%v", status, err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO user_sessions
		(user_id,org_id,slot,id,generation,auth_version,session_kind,auth_method,created_at,expires_at,
		 refresh_generation,refresh_current_hash,refresh_expires_at,refresh_csrf_hash)
		VALUES ($1::uuid,$2::uuid,1,$3::uuid,1,1,'full','password',
		 statement_timestamp()-interval '1 minute',statement_timestamp()+interval '15 minutes',
		 1,$4,statement_timestamp()+interval '1 day',$5)`, userID, orgID, sessionID, current, csrf); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	result, err := store.RotateRefreshSession(ctx, RefreshRotationInput{
		SessionID: sessionID, PresentedGeneration: 1, PresentedHash: current,
		SuccessorHash: successor, CSRFHash: csrf, KeyIdentity: identity,
		AccessTTL: 15 * time.Minute,
	}, 30*time.Second)
	if err != nil || result.Generation != 2 || result.Disposition != RefreshDispositionRotated ||
		!result.AccessExpiresAt.Equal(result.IssuedAt.Add(15*time.Minute)) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	var previousUntil, accessExpires time.Time
	var boundIdentity []byte
	if err := raw.QueryRow(ctx, `SELECT refresh_previous_valid_until,expires_at,refresh_key_identity
		FROM user_sessions WHERE id=$1::uuid`, sessionID).Scan(&previousUntil, &accessExpires, &boundIdentity); err != nil {
		t.Fatalf("read rotation: %v", err)
	}
	if !previousUntil.Equal(result.IssuedAt.Add(30*time.Second)) ||
		!accessExpires.Equal(result.AccessExpiresAt) || !bytes.Equal(boundIdentity, identity) {
		t.Fatalf("issued=%v previous=%v access=%v result=%+v",
			result.IssuedAt, previousUntil, accessExpires, result)
	}
	var nearDatabaseNow bool
	if err := raw.QueryRow(ctx, `SELECT abs(extract(epoch FROM ($1::timestamptz-statement_timestamp()))) < 5`,
		result.IssuedAt).Scan(&nearDatabaseNow); err != nil || !nearDatabaseNow {
		t.Fatalf("authority time near database now=%v err=%v", nearDatabaseNow, err)
	}
}

// TestUserWriteBoundaryIntegration 用真实 PostgreSQL 锁定大小写幂等、停用账户的
// 显式复活授权，以及 4 KiB username 写前边界。所有测试事实均在隔离库内清理。
func TestUserWriteBoundaryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, adminIntegrationService)

	const (
		orgID      = "f1450000-0000-4000-8000-000000000011"
		boundedOrg = "f1450000-0000-4000-8000-000000000012"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`, orgID, boundedOrg)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgID, boundedOrg)
	}()

	first := UpsertUserInput{
		OrgID: orgID, Username: "M4145Admin", PasswordHash: validUserWriteHash, Role: "owner",
	}
	id, err := store.UpsertUser(ctx, first)
	if err != nil || !ValidLoginUUID(id) {
		t.Fatalf("first upsert=(%q,%v)", id, err)
	}
	first.Username = strings.ToLower(first.Username)
	replayID, err := store.UpsertUser(ctx, first)
	if err != nil || replayID != id {
		t.Fatalf("case-insensitive upsert=(%q,%v), want %q", replayID, err, id)
	}
	if _, err := raw.Exec(ctx, `UPDATE users SET is_active=false WHERE id=$1::uuid`, id); err != nil {
		t.Fatalf("disable account: %v", err)
	}
	changed := first
	changed.Role = "admin"
	changed.PasswordHash = "$argon2id$v=19$m=65536,t=2,p=4$" +
		"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := store.UpsertUser(ctx, changed); !errors.Is(err, ErrUserReactivationRequired) {
		t.Fatalf("implicit reactivation error=%v", err)
	}
	var active bool
	var role, hash string
	if err := raw.QueryRow(ctx, `SELECT is_active,role::text,password_hash FROM users WHERE id=$1::uuid`, id).
		Scan(&active, &role, &hash); err != nil {
		t.Fatalf("read inactive account: %v", err)
	}
	if active || role != "owner" || hash != validUserWriteHash {
		t.Fatalf("implicit reactivation mutated account=(active:%v role:%q hash_changed:%v)",
			active, role, hash != validUserWriteHash)
	}
	changed.Reactivate = true
	if reactivatedID, err := store.UpsertUser(ctx, changed); err != nil || reactivatedID != id {
		t.Fatalf("explicit reactivation=(%q,%v), want %q", reactivatedID, err, id)
	}
	if err := raw.QueryRow(ctx, `SELECT is_active,role::text,password_hash FROM users WHERE id=$1::uuid`, id).
		Scan(&active, &role, &hash); err != nil {
		t.Fatalf("read reactivated account: %v", err)
	}
	if !active || role != "admin" || hash != changed.PasswordHash {
		t.Fatalf("explicit reactivation account=(active:%v role:%q hash_match:%v)",
			active, role, hash == changed.PasswordHash)
	}

	exact := UpsertUserInput{
		OrgID: boundedOrg, Username: strings.Repeat("u", MaxLoginUsernameBytes),
		PasswordHash: validUserWriteHash, Role: "viewer",
	}
	if exactID, err := store.UpsertUser(ctx, exact); err != nil || !ValidLoginUUID(exactID) {
		t.Fatalf("exact username upsert=(%q,%v)", exactID, err)
	}
	over := exact
	over.Username += "u"
	if overID, err := store.UpsertUser(ctx, over); overID != "" || !errors.Is(err, ErrInvalidUserWrite) {
		t.Fatalf("oversized username upsert=(%q,%v)", overID, err)
	}
	var count int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1::uuid`, boundedOrg).Scan(&count); err != nil {
		t.Fatalf("count bounded users: %v", err)
	}
	if count != 1 {
		t.Fatalf("bounded user count=%d, want 1", count)
	}
}

// TestCancelMFAEnrollmentIntegration 用真实 PostgreSQL 锁定完成未知重试幂等，
// 并证明确认与取消争用同一行时只有一个结果能提交。
func TestCancelMFAEnrollmentIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	keyIdentity := bindMFAKeyringFixture(t, ctx, raw, store, 0x77)
	const orgID = "f2770000-0000-4000-8000-000000000001"
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4277')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}

	// 已经没有pending secret的账户仍命中禁用态谓词，重试两次都必须成功。
	const idempotentUser = "f2770000-0000-4000-8000-000000000002"
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,must_change_password)
	    VALUES($1::uuid,$2::uuid,'m4277-idempotent',$3,'owner',TRUE,FALSE)`,
		idempotentUser, orgID, validUserWriteHash); err != nil {
		t.Fatalf("insert idempotent user: %v", err)
	}
	var idempotentVersion int64
	if err := raw.QueryRow(ctx, `SELECT auth_version FROM users WHERE id=$1::uuid`, idempotentUser).
		Scan(&idempotentVersion); err != nil {
		t.Fatalf("read idempotent version: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.CancelMFAEnrollment(ctx, MFACancelInput{
			OrgID: orgID, UserID: idempotentUser, ExpectedAuthVersion: idempotentVersion,
		}); err != nil {
			t.Fatalf("idempotent cancel attempt %d: %v", attempt+1, err)
		}
	}

	for iteration := 0; iteration < 5; iteration++ {
		userID := fmt.Sprintf("f2770000-0000-4000-8000-%012d", iteration+10)
		username := fmt.Sprintf("m4277-race-%d", iteration)
		ciphertext := bytes.Repeat([]byte{byte(0x31 + iteration)}, 36)
		nonce := bytes.Repeat([]byte{byte(0x41 + iteration)}, 12)
		if _, err := raw.Exec(ctx, `INSERT INTO users
		      (id,org_id,username,password_hash,role,is_active,must_change_password,
		       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_pending_expires_at)
		    VALUES($1::uuid,$2::uuid,$3,$4,'owner',TRUE,FALSE,$5,$6,$7,
		      statement_timestamp()+interval '10 minutes')`,
			userID, orgID, username, validUserWriteHash, ciphertext, nonce, keyIdentity); err != nil {
			t.Fatalf("iteration %d insert user: %v", iteration, err)
		}
		var version int64
		if err := raw.QueryRow(ctx, `SELECT auth_version FROM users WHERE id=$1::uuid`, userID).Scan(&version); err != nil {
			t.Fatalf("iteration %d read version: %v", iteration, err)
		}

		start := make(chan struct{})
		results := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			results <- store.CancelMFAEnrollment(ctx, MFACancelInput{
				OrgID: orgID, UserID: userID, ExpectedAuthVersion: version,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, err := store.ConfirmMFAEnrollment(ctx, MFAConfirmationInput{
				OrgID: orgID, UserID: userID, ExpectedAuthVersion: version, TOTPCounter: 7,
				Ciphertext: ciphertext, Nonce: nonce, SecretKeyIdentity: keyIdentity,
				RecoveryHashes: testMFAHashes(), RecoveryKeyIdentity: keyIdentity,
			})
			results <- err
		}()
		close(start)
		wg.Wait()
		close(results)
		successes := 0
		conflicts := 0
		for err := range results {
			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrMFAConflict):
				conflicts++
			default:
				t.Fatalf("iteration %d unexpected result: %v", iteration, err)
			}
		}
		if successes != 1 || conflicts != 1 {
			t.Fatalf("iteration %d successes=%d conflicts=%d", iteration, successes, conflicts)
		}
		var enabled bool
		var storedCiphertext, storedNonce []byte
		if err := raw.QueryRow(ctx, `SELECT mfa_enabled,mfa_secret_ciphertext,mfa_secret_nonce
		    FROM users WHERE id=$1::uuid`, userID).Scan(&enabled, &storedCiphertext, &storedNonce); err != nil {
			t.Fatalf("iteration %d read final state: %v", iteration, err)
		}
		if enabled {
			if !bytes.Equal(storedCiphertext, ciphertext) || !bytes.Equal(storedNonce, nonce) {
				t.Fatalf("iteration %d confirmed secret was partially cleared", iteration)
			}
		} else if storedCiphertext != nil || storedNonce != nil {
			t.Fatalf("iteration %d cancelled secret remains", iteration)
		}
	}
}

// TestMFAEnrollmentExpiryIntegration 锁定待确认TOTP secret的数据库权威十分钟窗口：
// 过期secret不再投影到Go，也不能被旧验证码确认；新setup覆盖secret和deadline后可正常确认。
func TestMFAEnrollmentExpiryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	keyIdentity := bindMFAKeyringFixture(t, ctx, raw, store, 0x78)
	const orgID = "f2830000-0000-4000-8000-000000000001"
	const userID = "f2830000-0000-4000-8000-000000000002"
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4283')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,must_change_password)
	    VALUES($1::uuid,$2::uuid,'m4283-owner',$3,'owner',TRUE,FALSE)`,
		userID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	oldCiphertext := bytes.Repeat([]byte{0x31}, 36)
	oldNonce := bytes.Repeat([]byte{0x41}, 12)
	if err := store.BeginMFAEnrollment(ctx, MFAEnrollmentInput{
		OrgID: orgID, UserID: userID, ExpectedPasswordHash: validUserWriteHash, ExpectedAuthVersion: 1,
		Ciphertext: oldCiphertext, Nonce: oldNonce, SecretKeyIdentity: keyIdentity,
	}); err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	var tenMinuteWindow bool
	if err := raw.QueryRow(ctx, `SELECT extract(epoch FROM (mfa_pending_expires_at-statement_timestamp()))
	      BETWEEN 590 AND 600 FROM users WHERE id=$1::uuid`, userID).Scan(&tenMinuteWindow); err != nil || !tenMinuteWindow {
		t.Fatalf("pending expiry window=%v err=%v", tenMinuteWindow, err)
	}
	if _, err := raw.Exec(ctx, `UPDATE users SET mfa_pending_expires_at=statement_timestamp()-interval '1 second'
	      WHERE id=$1::uuid`, userID); err != nil {
		t.Fatalf("expire enrollment: %v", err)
	}
	projected, err := store.UserByID(ctx, orgID, userID)
	if err != nil {
		t.Fatalf("read expired enrollment: %v", err)
	}
	if projected.MFASecretCiphertext != nil || projected.MFASecretNonce != nil || projected.MFAEnabled {
		t.Fatalf("expired secret escaped projection: %+v", projected)
	}
	if version, err := store.ConfirmMFAEnrollment(ctx, MFAConfirmationInput{
		OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1, TOTPCounter: 7,
		Ciphertext: oldCiphertext, Nonce: oldNonce, SecretKeyIdentity: keyIdentity,
		RecoveryHashes: testMFAHashes(), RecoveryKeyIdentity: keyIdentity,
	}); version != 0 || !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("expired confirm=(%d,%v), want conflict", version, err)
	}
	newCiphertext := bytes.Repeat([]byte{0x32}, 36)
	newNonce := bytes.Repeat([]byte{0x42}, 12)
	if err := store.BeginMFAEnrollment(ctx, MFAEnrollmentInput{
		OrgID: orgID, UserID: userID, ExpectedPasswordHash: validUserWriteHash, ExpectedAuthVersion: 1,
		Ciphertext: newCiphertext, Nonce: newNonce, SecretKeyIdentity: keyIdentity,
	}); err != nil {
		t.Fatalf("restart enrollment: %v", err)
	}
	version, err := store.ConfirmMFAEnrollment(ctx, MFAConfirmationInput{
		OrgID: orgID, UserID: userID, ExpectedAuthVersion: 1, TOTPCounter: 8,
		Ciphertext: newCiphertext, Nonce: newNonce, SecretKeyIdentity: keyIdentity,
		RecoveryHashes: testMFAHashes(), RecoveryKeyIdentity: keyIdentity,
	})
	if err != nil || version != 2 {
		t.Fatalf("confirm restarted enrollment=(%d,%v)", version, err)
	}
	var enabled bool
	var pendingExpiry *time.Time
	if err := raw.QueryRow(ctx, `SELECT mfa_enabled,mfa_pending_expires_at FROM users WHERE id=$1::uuid`, userID).
		Scan(&enabled, &pendingExpiry); err != nil || !enabled || pendingExpiry != nil {
		t.Fatalf("final enabled=%v pending_expiry=%v err=%v", enabled, pendingExpiry, err)
	}
}

// TestMFAPendingSweepIntegration verifies the migration-owned function rather
// than duplicating its UPDATE in test code: one call clears at most 256 expired
// rows, leaves future pending material intact, and grants Worker only EXECUTE.
func TestMFAPendingSweepIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：过期清扫是 Worker 后台任务，Begin 与密钥绑定是 API 路径；两池独立，
	// 下方竞态因此在两个真实会话间并发，而非在单连接 owner 池里串行。
	apiStore := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	workerStore := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	keyIdentity := bindMFAKeyringFixture(t, ctx, raw, apiStore, 0x79)
	const orgID = "f2840000-0000-4000-8000-000000000001"
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4284')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
		      (org_id,username,password_hash,role,is_active,must_change_password,
		       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_pending_expires_at)
		    SELECT $1::uuid,'m4284-expired-'||g,$2,'viewer',TRUE,FALSE,
		           decode(repeat('31',36),'hex'),decode(repeat('41',12),'hex'),$3,
		           statement_timestamp()-interval '1 minute'
		      FROM generate_series(1,257) AS g`, orgID, validUserWriteHash, keyIdentity); err != nil {
		t.Fatalf("insert expired pending rows: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
		      (org_id,username,password_hash,role,is_active,must_change_password,
		       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_pending_expires_at)
		    VALUES($1::uuid,'m4284-future',$2,'viewer',TRUE,FALSE,
		      decode(repeat('32',36),'hex'),decode(repeat('42',12),'hex'),$3,
		      statement_timestamp()+interval '10 minutes')`, orgID, validUserWriteHash, keyIdentity); err != nil {
		t.Fatalf("insert future pending row: %v", err)
	}

	cleared, err := workerStore.SweepExpiredMFAPending(ctx)
	if err != nil || cleared != MFAPendingSweepBatch {
		t.Fatalf("first sweep=(%d,%v), want (%d,nil)", cleared, err, MFAPendingSweepBatch)
	}
	cleared, err = workerStore.SweepExpiredMFAPending(ctx)
	if err != nil || cleared != 1 {
		t.Fatalf("second sweep=(%d,%v), want (1,nil)", cleared, err)
	}
	cleared, err = workerStore.SweepExpiredMFAPending(ctx)
	if err != nil || cleared != 0 {
		t.Fatalf("third sweep=(%d,%v), want (0,nil)", cleared, err)
	}

	var expiredPending, futurePending int
	if err := raw.QueryRow(ctx, `SELECT
	      count(*) FILTER (WHERE username LIKE 'm4284-expired-%' AND mfa_secret_ciphertext IS NOT NULL),
	      count(*) FILTER (WHERE username='m4284-future' AND mfa_secret_ciphertext IS NOT NULL
	        AND mfa_pending_expires_at>statement_timestamp())
	    FROM users WHERE org_id=$1::uuid`, orgID).Scan(&expiredPending, &futurePending); err != nil {
		t.Fatalf("read sweep state: %v", err)
	}
	if expiredPending != 0 || futurePending != 1 {
		t.Fatalf("expired_pending=%d future_pending=%d, want 0/1", expiredPending, futurePending)
	}
	for iteration := 0; iteration < 5; iteration++ {
		userID := fmt.Sprintf("f2840000-0000-4000-8000-%012d", iteration+10)
		username := fmt.Sprintf("m4284-race-%d", iteration)
		if _, err := raw.Exec(ctx, `INSERT INTO users
			      (id,org_id,username,password_hash,role,is_active,must_change_password,
			       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_pending_expires_at)
			    VALUES($1::uuid,$2::uuid,$3,$4,'viewer',TRUE,FALSE,
			      decode(repeat('33',36),'hex'),decode(repeat('43',12),'hex'),$5,
			      statement_timestamp()-interval '1 minute')`, userID, orgID, username,
			validUserWriteHash, keyIdentity); err != nil {
			t.Fatalf("iteration %d insert race row: %v", iteration, err)
		}
		newCiphertext := bytes.Repeat([]byte{byte(0x50 + iteration)}, 36)
		newNonce := bytes.Repeat([]byte{byte(0x60 + iteration)}, 12)
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			_, err := workerStore.SweepExpiredMFAPending(ctx)
			results <- err
		}()
		go func() {
			<-start
			results <- apiStore.BeginMFAEnrollment(ctx, MFAEnrollmentInput{
				OrgID: orgID, UserID: userID, ExpectedPasswordHash: validUserWriteHash,
				ExpectedAuthVersion: 1, Ciphertext: newCiphertext, Nonce: newNonce,
				SecretKeyIdentity: keyIdentity,
			})
		}()
		close(start)
		for result := 0; result < 2; result++ {
			if err := <-results; err != nil {
				t.Fatalf("iteration %d concurrent result: %v", iteration, err)
			}
		}
		var storedCiphertext, storedNonce []byte
		var deadlineInFuture bool
		if err := raw.QueryRow(ctx, `SELECT mfa_secret_ciphertext,mfa_secret_nonce,
		      mfa_pending_expires_at>statement_timestamp() FROM users WHERE id=$1::uuid`, userID).
			Scan(&storedCiphertext, &storedNonce, &deadlineInFuture); err != nil {
			t.Fatalf("iteration %d read race state: %v", iteration, err)
		}
		if !bytes.Equal(storedCiphertext, newCiphertext) || !bytes.Equal(storedNonce, newNonce) || !deadlineInFuture {
			t.Fatalf("iteration %d new enrollment was cleared", iteration)
		}
	}

	var canExecute, canSelectUsers, canUpdateUsers bool
	if err := raw.QueryRow(ctx, `SELECT
	      has_function_privilege('sentineledr-worker',
	        'public.sentineledr_sweep_expired_mfa_pending()', 'EXECUTE'),
	      has_table_privilege('sentineledr-worker','public.users','SELECT'),
	      has_table_privilege('sentineledr-worker','public.users','UPDATE')`).
		Scan(&canExecute, &canSelectUsers, &canUpdateUsers); err != nil {
		t.Fatalf("read worker privileges: %v", err)
	}
	if !canExecute || canSelectUsers || canUpdateUsers {
		t.Fatalf("worker privileges execute/select/update=%v/%v/%v", canExecute, canSelectUsers, canUpdateUsers)
	}
}

// TestMFAKeyIdentityIntegration locks the migration-owned compare-or-bind
// protocol: a legacy database with MFA material requires an exact row proof,
// concurrent replicas converge on one identity, and the API role has EXECUTE
// without direct access to the singleton table.
func TestMFAKeyIdentityIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	const (
		orgID  = "f2850000-0000-4000-8000-000000000001"
		userID = "f2850000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM public.mfa_key_identity`); err != nil {
		t.Fatalf("clear key identity: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4285')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	ciphertext := bytes.Repeat([]byte{0x35}, mfaProofCipherBytes)
	nonce := bytes.Repeat([]byte{0x45}, mfaProofNonceBytes)
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,must_change_password,
	       mfa_secret_ciphertext,mfa_secret_nonce,mfa_pending_expires_at)
	    VALUES($1::uuid,$2::uuid,'m4285-owner',$3,'owner',TRUE,FALSE,$4,$5,
	      statement_timestamp()+interval '10 minutes')`,
		userID, orgID, validUserWriteHash, ciphertext, nonce); err != nil {
		t.Fatalf("insert proof user: %v", err)
	}
	identityA := bytes.Repeat([]byte{0x61}, mfaKeyIdentityBytes)
	identityB := bytes.Repeat([]byte{0x62}, mfaKeyIdentityBytes)
	status, err := store.CheckMFAKeyIdentity(ctx, identityA, nil)
	if err != nil || status != MFAKeyIdentityProofRequired {
		t.Fatalf("initial status=(%d,%v), want proof required", status, err)
	}
	proof, err := store.LoadMFAKeyProof(ctx)
	if err != nil || proof.OrgID != orgID || proof.UserID != userID ||
		!bytes.Equal(proof.Ciphertext, ciphertext) || !bytes.Equal(proof.Nonce, nonce) {
		t.Fatalf("proof=(%+v,%v)", proof, err)
	}
	status, err = store.CheckMFAKeyIdentity(ctx, identityA, &proof)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("proof bind=(%d,%v)", status, err)
	}
	status, err = store.CheckMFAKeyIdentity(ctx, identityA, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("same identity=(%d,%v)", status, err)
	}
	status, err = store.CheckMFAKeyIdentity(ctx, identityB, nil)
	if err != nil || status != MFAKeyIdentityMismatch {
		t.Fatalf("different identity=(%d,%v)", status, err)
	}

	var apiExecute, apiSelect, publicExecute bool
	if err := raw.QueryRow(ctx, `SELECT
	      has_function_privilege('sentineledr-api',
	        'public.sentineledr_check_or_bind_mfa_key_identity(bytea,uuid,uuid,bytea,bytea)','EXECUTE'),
	      has_table_privilege('sentineledr-api','public.mfa_key_identity','SELECT'),
	      has_function_privilege('public',
	        'public.sentineledr_check_or_bind_mfa_key_identity(bytea,uuid,uuid,bytea,bytea)','EXECUTE')`).
		Scan(&apiExecute, &apiSelect, &publicExecute); err != nil {
		t.Fatalf("read key identity privileges: %v", err)
	}
	if !apiExecute || apiSelect || publicExecute {
		t.Fatalf("key identity privileges api_execute/api_select/public_execute=%v/%v/%v",
			apiExecute, apiSelect, publicExecute)
	}
}

// TestMFAKeyringRotationIntegration锁定prepare/activate/finalize三态协议：
// prepare期间旧单钥副本不得取消next，activate后旧写围栏关闭，且previous只有
// 在TOTP与非空恢复摘要依赖同时归零后才可在同一锁事务中退役。
func TestMFAKeyringRotationIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	const (
		orgID  = "f2920000-0000-4000-8000-000000000001"
		userID = "f2920000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM public.mfa_key_identity`); err != nil {
		t.Fatal(err)
	}
	oldIdentity := bytes.Repeat([]byte{0x71}, mfaKeyIdentityBytes)
	newIdentity := bytes.Repeat([]byte{0x72}, mfaKeyIdentityBytes)
	status, err := store.CheckMFAKeyring(ctx, oldIdentity, nil, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("initial bind=(%d,%v)", status, err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4292')`, orgID); err != nil {
		t.Fatal(err)
	}
	hashes := testMFAHashes()
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,mfa_enabled,mfa_enabled_at,
	       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_recovery_hashes,
	       mfa_recovery_key_identity)
	    VALUES($1::uuid,$2::uuid,'m4292-owner',$3,'owner',TRUE,TRUE,statement_timestamp(),
	      $4,$5,$6,$7,$6)`, userID, orgID, validUserWriteHash,
		bytes.Repeat([]byte{0x31}, 36), bytes.Repeat([]byte{0x41}, 12), oldIdentity, hashes); err != nil {
		t.Fatalf("insert dependency user: %v", err)
	}
	status, err = store.CheckMFAKeyring(ctx, oldIdentity, newIdentity, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("prepare=(%d,%v)", status, err)
	}
	// An overlapping old binary presents only the old active identity. It may
	// continue serving during prepare but must not erase the prepared next key.
	status, err = store.CheckMFAKeyring(ctx, oldIdentity, nil, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("old replica during prepare=(%d,%v)", status, err)
	}
	var active, previous, next []byte
	if err := raw.QueryRow(ctx, `SELECT key_identity,previous_key_identity,next_key_identity
	    FROM public.mfa_key_identity WHERE singleton`).Scan(&active, &previous, &next); err != nil ||
		!bytes.Equal(active, oldIdentity) || previous != nil || !bytes.Equal(next, newIdentity) {
		t.Fatalf("prepared state active/previous/next=%x/%x/%x err=%v", active, previous, next, err)
	}
	status, err = store.CheckMFAKeyring(ctx, newIdentity, oldIdentity, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("activate=(%d,%v)", status, err)
	}
	var oldWrites, newWrites bool
	if err := raw.QueryRow(ctx, `SELECT
	    public.sentineledr_mfa_active_key_identity_matches($1::bytea),
	    public.sentineledr_mfa_active_key_identity_matches($2::bytea)`, oldIdentity, newIdentity).
		Scan(&oldWrites, &newWrites); err != nil || oldWrites || !newWrites {
		t.Fatalf("write fence old/new=%v/%v err=%v", oldWrites, newWrites, err)
	}
	status, err = store.CheckMFAKeyring(ctx, newIdentity, nil, nil)
	if err != nil || status != MFAKeyIdentityMismatch {
		t.Fatalf("premature retirement=(%d,%v)", status, err)
	}
	// This direct update models a completed future rewrap plus user-driven
	// recovery-code regeneration; M4.292a itself intentionally does not transform hashes.
	if _, err := raw.Exec(ctx, `UPDATE users SET mfa_secret_key_identity=$3,
	    mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
	    WHERE org_id=$1::uuid AND id=$2::uuid`, orgID, userID, newIdentity); err != nil {
		t.Fatal(err)
	}
	status, err = store.CheckMFAKeyring(ctx, newIdentity, nil, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("finalize=(%d,%v)", status, err)
	}
	if err := raw.QueryRow(ctx, `SELECT previous_key_identity FROM public.mfa_key_identity WHERE singleton`).
		Scan(&previous); err != nil || previous != nil {
		t.Fatalf("previous after finalize=%x err=%v", previous, err)
	}
	var apiKeyring, apiFence, publicKeyring, workerKeyring, apiIdentityTable, apiSecretTag, workerSecretTag bool
	if err := raw.QueryRow(ctx, `SELECT
	    has_function_privilege('sentineledr-api',
	      'public.sentineledr_check_or_bind_mfa_keyring(bytea,bytea,uuid,uuid,bytea,bytea)','EXECUTE'),
	    has_function_privilege('sentineledr-api',
	      'public.sentineledr_mfa_active_key_identity_matches(bytea)','EXECUTE'),
	    has_function_privilege('public',
	      'public.sentineledr_check_or_bind_mfa_keyring(bytea,bytea,uuid,uuid,bytea,bytea)','EXECUTE'),
	    has_function_privilege('sentineledr-worker',
	      'public.sentineledr_check_or_bind_mfa_keyring(bytea,bytea,uuid,uuid,bytea,bytea)','EXECUTE'),
	    has_table_privilege('sentineledr-api','public.mfa_key_identity','SELECT'),
	    has_column_privilege('sentineledr-api','public.users','mfa_secret_key_identity','SELECT'),
	    has_column_privilege('sentineledr-worker','public.users','mfa_secret_key_identity','SELECT')`).Scan(
		&apiKeyring, &apiFence, &publicKeyring, &workerKeyring, &apiIdentityTable, &apiSecretTag,
		&workerSecretTag); err != nil {
		t.Fatalf("read keyring privileges: %v", err)
	}
	if !apiKeyring || !apiFence || publicKeyring || workerKeyring || apiIdentityTable || !apiSecretTag || workerSecretTag {
		t.Fatalf("keyring ACL api/keyfence/public/worker/table/tag/worker-tag=%v/%v/%v/%v/%v/%v/%v",
			apiKeyring, apiFence, publicKeyring, workerKeyring, apiIdentityTable, apiSecretTag, workerSecretTag)
	}
}

// TestMFATOTPRewrapIntegration proves the M4.293a runtime boundary with real
// PostgreSQL: prepare cannot write, activated previous can be rewrapped once,
// replay loses the exact row CAS, unrelated MFA/auth facts remain unchanged,
// and recovery HMAC dependencies remain visible instead of being transformed.
//
// M4.501a：重包装循环运行在 API 进程，全部被测方法经 API 槽执行；候选分页 SQL 含
// `$2::uuid IS NULL OR id>$2` 可选分支，故两种计划模式各跑一遍。
func TestMFATOTPRewrapIntegration(t *testing.T) {
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) { runMFATOTPRewrapIntegration(t, mode) })
	}
}

func runMFATOTPRewrapIntegration(t *testing.T, planMode string) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServicePlanModeStore(t, ctx, apiIntegrationService, planMode)
	const (
		orgID  = "f2930000-0000-4000-8000-000000000001"
		userID = "f2930000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM public.mfa_key_identity`); err != nil {
		t.Fatal(err)
	}
	oldEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x81}, 32))
	newEncoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x82}, 32))
	oldService, err := auth.NewMFAService(oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := auth.NewMFAService(newEncoded, oldEncoded)
	if err != nil {
		t.Fatal(err)
	}
	oldIdentity, _ := oldService.KeyIdentity()
	newIdentity, _ := rotated.KeyIdentity()
	status, err := store.CheckMFAKeyring(ctx, oldIdentity, nil, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("initial bind=(%d,%v)", status, err)
	}
	enrollment, err := oldService.GenerateEnrollment(orgID, userID, "m4293-owner")
	if err != nil {
		t.Fatal(err)
	}
	originalPlain, err := oldService.OpenSecretForIdentity(orgID, userID,
		enrollment.Ciphertext, enrollment.Nonce, oldIdentity)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(originalPlain)
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4293')`, orgID); err != nil {
		t.Fatal(err)
	}
	hashes := testMFAHashes()
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,mfa_enabled,mfa_enabled_at,
	       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_recovery_hashes,
	       mfa_recovery_key_identity,mfa_last_totp_counter,auth_version,session_generation)
	    VALUES($1::uuid,$2::uuid,'m4293-owner',$3,'owner',TRUE,TRUE,statement_timestamp(),
	      $4,$5,$6,$7,$6,23,7,4)`, userID, orgID, validUserWriteHash,
		enrollment.Ciphertext, enrollment.Nonce, oldIdentity, hashes); err != nil {
		t.Fatalf("insert old-key user: %v", err)
	}
	status, err = store.CheckMFAKeyring(ctx, oldIdentity, newIdentity, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("prepare=(%d,%v)", status, err)
	}
	progress, err := store.MFARewrapProgress(ctx, orgID, oldIdentity, newIdentity)
	if err != nil || progress.Phase != MFARewrapPrepared || progress.PreviousTOTP != 0 ||
		progress.PreviousRecoverySets != 0 {
		t.Fatalf("prepared progress=(%+v,%v)", progress, err)
	}
	wrapped, err := rotated.RewrapSecretToActive(orgID, userID, enrollment.Ciphertext,
		enrollment.Nonce, oldIdentity)
	if err != nil {
		t.Fatal(err)
	}
	input := MFARewrapInput{OrgID: orgID, UserID: userID, OldCiphertext: enrollment.Ciphertext,
		OldNonce: enrollment.Nonce, SourceIdentity: oldIdentity, NewCiphertext: wrapped.Ciphertext,
		NewNonce: wrapped.Nonce, TargetIdentity: newIdentity}
	if changed, err := store.CASRewrapMFASecret(ctx, input); err != nil || changed {
		t.Fatalf("prepare CAS=(%v,%v), want false,nil", changed, err)
	}
	status, err = store.CheckMFAKeyring(ctx, newIdentity, oldIdentity, nil)
	if err != nil || status != MFAKeyIdentityVerified {
		t.Fatalf("activate=(%d,%v)", status, err)
	}
	progress, err = store.MFARewrapProgress(ctx, orgID, newIdentity, oldIdentity)
	if err != nil || progress.Phase != MFARewrapActivePrevious || progress.PreviousTOTP != 1 ||
		progress.PreviousRecoverySets != 1 {
		t.Fatalf("activated progress=(%+v,%v)", progress, err)
	}
	candidates, err := store.ListMFARewrapCandidates(ctx, oldIdentity, "", MFARewrapBatch)
	if err != nil || len(candidates) != 1 || candidates[0].OrgID != orgID || candidates[0].UserID != userID {
		t.Fatalf("candidates=(%+v,%v)", candidates, err)
	}
	if changed, err := store.CASRewrapMFASecret(ctx, input); err != nil || !changed {
		t.Fatalf("activated CAS=(%v,%v)", changed, err)
	}
	if changed, err := store.CASRewrapMFASecret(ctx, input); err != nil || changed {
		t.Fatalf("replay CAS=(%v,%v), want false,nil", changed, err)
	}
	var gotCipher, gotNonce, gotIdentity, gotRecoveryIdentity []byte
	var gotHashes [][]byte
	var enabled bool
	var counter, authVersion, sessionGeneration int64
	if err := raw.QueryRow(ctx, `SELECT mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,
	      mfa_recovery_hashes,mfa_recovery_key_identity,mfa_enabled,mfa_last_totp_counter,
	      auth_version,session_generation FROM users WHERE org_id=$1::uuid AND id=$2::uuid`,
		orgID, userID).Scan(&gotCipher, &gotNonce, &gotIdentity, &gotHashes, &gotRecoveryIdentity,
		&enabled, &counter, &authVersion, &sessionGeneration); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCipher, wrapped.Ciphertext) || !bytes.Equal(gotNonce, wrapped.Nonce) ||
		!bytes.Equal(gotIdentity, newIdentity) || !reflect.DeepEqual(gotHashes, hashes) ||
		!bytes.Equal(gotRecoveryIdentity, oldIdentity) || !enabled || counter != 23 ||
		authVersion != 7 || sessionGeneration != 4 {
		t.Fatal("rewrap changed facts outside ciphertext/nonce/key identity")
	}
	opened, err := rotated.OpenSecretForIdentity(orgID, userID, gotCipher, gotNonce, gotIdentity)
	if err != nil || !bytes.Equal(opened, originalPlain) {
		t.Fatalf("new-key open err=%v equal=%v", err, bytes.Equal(opened, originalPlain))
	}
	clear(opened)
	progress, err = store.MFARewrapProgress(ctx, orgID, newIdentity, oldIdentity)
	if err != nil || progress.PreviousTOTP != 0 || progress.PreviousRecoverySets != 1 {
		t.Fatalf("final progress=(%+v,%v)", progress, err)
	}
	var apiProgress, apiCAS, publicProgress, workerProgress, workerCAS bool
	if err := raw.QueryRow(ctx, `SELECT
	    has_function_privilege('sentineledr-api',
	      'public.sentineledr_mfa_rewrap_progress(uuid,bytea,bytea)','EXECUTE'),
	    has_function_privilege('sentineledr-api',
	      'public.sentineledr_rewrap_mfa_totp(uuid,uuid,bytea,bytea,bytea,bytea,bytea,bytea)','EXECUTE'),
	    has_function_privilege('public',
	      'public.sentineledr_mfa_rewrap_progress(uuid,bytea,bytea)','EXECUTE'),
	    has_function_privilege('sentineledr-worker',
	      'public.sentineledr_mfa_rewrap_progress(uuid,bytea,bytea)','EXECUTE'),
	    has_function_privilege('sentineledr-worker',
	      'public.sentineledr_rewrap_mfa_totp(uuid,uuid,bytea,bytea,bytea,bytea,bytea,bytea)','EXECUTE')`).
		Scan(&apiProgress, &apiCAS, &publicProgress, &workerProgress, &workerCAS); err != nil {
		t.Fatal(err)
	}
	if !apiProgress || !apiCAS || publicProgress || workerProgress || workerCAS {
		t.Fatalf("rewrap ACL api-progress/api-cas/public/worker-progress/worker-cas=%v/%v/%v/%v/%v",
			apiProgress, apiCAS, publicProgress, workerProgress, workerCAS)
	}
}

// TestMFAKeyRetirementStatusIntegration proves the out-of-band status is
// global across organizations, follows single/prepare/active-previous phases,
// refuses unknown key identities, and is executable only by the admin
// capability without granting direct reads of keyring or user secret columns.
func TestMFAKeyRetirementStatusIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：密钥环绑定/轮换是 API 启动预检，全局退役状态是 adminctl 带外查询。
	apiStore := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	adminStore := openServiceIntegrationStore(t, ctx, adminIntegrationService)
	const (
		orgA  = "f2940000-0000-4000-8000-000000000001"
		orgB  = "f2940000-0000-4000-8000-000000000002"
		userA = "f2940000-0000-4000-8000-000000000011"
		userB = "f2940000-0000-4000-8000-000000000012"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `DELETE FROM public.mfa_key_identity`); err != nil {
		t.Fatal(err)
	}
	oldIdentity := bytes.Repeat([]byte{0x91}, mfaKeyIdentityBytes)
	newIdentity := bytes.Repeat([]byte{0x92}, mfaKeyIdentityBytes)
	unknownIdentity := bytes.Repeat([]byte{0x93}, mfaKeyIdentityBytes)
	if status, err := apiStore.CheckMFAKeyring(ctx, oldIdentity, nil, nil); err != nil ||
		status != MFAKeyIdentityVerified {
		t.Fatalf("initial bind=(%d,%v)", status, err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES
	    ($1::uuid,'m4294-a'),($2::uuid,'m4294-b')`, orgA, orgB); err != nil {
		t.Fatal(err)
	}
	hashes := testMFAHashes()
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,mfa_enabled,mfa_enabled_at,
	       mfa_secret_ciphertext,mfa_secret_nonce,mfa_secret_key_identity,mfa_recovery_hashes,
	       mfa_recovery_key_identity)
	    VALUES
	      ($1::uuid,$2::uuid,'m4294-a',$5,'owner',TRUE,TRUE,statement_timestamp(),$6,$7,$8,$9,$8),
	      ($3::uuid,$4::uuid,'m4294-b',$5,'owner',TRUE,TRUE,statement_timestamp(),$6,$7,$8,'{}'::bytea[],NULL)`,
		userA, orgA, userB, orgB, validUserWriteHash, bytes.Repeat([]byte{0x31}, 36),
		bytes.Repeat([]byte{0x41}, 12), oldIdentity, hashes); err != nil {
		t.Fatalf("insert global dependencies: %v", err)
	}
	assertMFAKeyRetirementStatus(t, adminStore, MFAKeyRetirementSingleKey, 0, 0, false)
	if status, err := apiStore.CheckMFAKeyring(ctx, oldIdentity, newIdentity, nil); err != nil ||
		status != MFAKeyIdentityVerified {
		t.Fatalf("prepare=(%d,%v)", status, err)
	}
	assertMFAKeyRetirementStatus(t, adminStore, MFAKeyRetirementPrepared, 0, 0, false)
	if status, err := apiStore.CheckMFAKeyring(ctx, newIdentity, oldIdentity, nil); err != nil ||
		status != MFAKeyIdentityVerified {
		t.Fatalf("activate=(%d,%v)", status, err)
	}
	assertMFAKeyRetirementStatus(t, adminStore, MFAKeyRetirementActivePrevious, 2, 1, false)
	if _, err := raw.Exec(ctx, `UPDATE users SET mfa_secret_key_identity=$2::bytea WHERE id=$1::uuid`,
		userA, newIdentity); err != nil {
		t.Fatal(err)
	}
	assertMFAKeyRetirementStatus(t, adminStore, MFAKeyRetirementActivePrevious, 1, 1, false)
	if _, err := raw.Exec(ctx, `UPDATE users SET
	      mfa_secret_key_identity=$3::bytea,
	      mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
	    WHERE id IN ($1::uuid,$2::uuid)`, userA, userB, newIdentity); err != nil {
		t.Fatal(err)
	}
	assertMFAKeyRetirementStatus(t, adminStore, MFAKeyRetirementActivePrevious, 0, 0, true)
	if _, err := raw.Exec(ctx, `UPDATE users SET mfa_secret_key_identity=$2::bytea WHERE id=$1::uuid`,
		userB, unknownIdentity); err != nil {
		t.Fatal(err)
	}
	if got, err := adminStore.GlobalMFAKeyRetirementStatus(ctx); got != (MFAKeyRetirementStatus{}) ||
		!errors.Is(err, ErrInvalidMFAKeyRetirementStatus) {
		t.Fatalf("unknown identity status=(%+v,%v)", got, err)
	}
	if _, err := raw.Exec(ctx, `UPDATE users SET mfa_secret_key_identity=$2::bytea WHERE id=$1::uuid`,
		userB, newIdentity); err != nil {
		t.Fatal(err)
	}

	var adminExecute, apiExecute, workerExecute, publicExecute, adminKeyring, adminSecret bool
	if err := raw.QueryRow(ctx, `SELECT
	    has_function_privilege('sentineledr-admin',
	      'public.sentineledr_admin_mfa_key_retirement_status()','EXECUTE'),
	    has_function_privilege('sentineledr-api',
	      'public.sentineledr_admin_mfa_key_retirement_status()','EXECUTE'),
	    has_function_privilege('sentineledr-worker',
	      'public.sentineledr_admin_mfa_key_retirement_status()','EXECUTE'),
	    has_function_privilege('public',
	      'public.sentineledr_admin_mfa_key_retirement_status()','EXECUTE'),
	    has_table_privilege('sentineledr-admin','public.mfa_key_identity','SELECT'),
	    has_column_privilege('sentineledr-admin','public.users','mfa_secret_ciphertext','SELECT')`).
		Scan(&adminExecute, &apiExecute, &workerExecute, &publicExecute, &adminKeyring, &adminSecret); err != nil {
		t.Fatal(err)
	}
	if !adminExecute || apiExecute || workerExecute || publicExecute || adminKeyring || adminSecret {
		t.Fatalf("retirement ACL admin/api/worker/public/keyring/secret=%v/%v/%v/%v/%v/%v",
			adminExecute, apiExecute, workerExecute, publicExecute, adminKeyring, adminSecret)
	}
}

func assertMFAKeyRetirementStatus(t *testing.T, store *Postgres, phase MFAKeyRetirementPhase,
	totp, recovery int64, ready bool,
) {
	t.Helper()
	got, err := store.GlobalMFAKeyRetirementStatus(context.Background())
	if err != nil || got.Phase != phase || got.PreviousTOTP != totp ||
		got.PreviousRecoverySets != recovery || got.Ready() != ready {
		t.Fatalf("retirement status=(%+v,%v), want phase=%d totp=%d recovery=%d ready=%v",
			got, err, phase, totp, recovery, ready)
	}
}

// TestRegenerateMFARecoveryCodesIntegration 用真实 PostgreSQL 锁定同一实时
// TOTP counter 的并发替换只有一个赢家；摘要集合、counter、授权版本和审计必须
// 原子提交，绝不能混合两组恢复码或让旧摘要残留。
func TestRegenerateMFARecoveryCodesIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	keyIdentity := bindMFAKeyringFixture(t, ctx, raw, store, 0x7a)
	const (
		orgID  = "f2780000-0000-4000-8000-000000000001"
		userID = "f2780000-0000-4000-8000-000000000002"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM public.mfa_key_identity`)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4278')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	oldHashes := make([][]byte, 8)
	setA := make([][]byte, 8)
	setB := make([][]byte, 8)
	for i := range oldHashes {
		oldHashes[i] = bytes.Repeat([]byte{byte(0x20 + i)}, 32)
		setA[i] = bytes.Repeat([]byte{byte(0x40 + i)}, 32)
		setB[i] = bytes.Repeat([]byte{byte(0x60 + i)}, 32)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
		      (id,org_id,username,password_hash,role,is_active,must_change_password,
		       mfa_secret_ciphertext,mfa_secret_nonce,mfa_enabled,mfa_enabled_at,
		       mfa_last_totp_counter,mfa_recovery_hashes,mfa_secret_key_identity,mfa_recovery_key_identity)
		    VALUES($1::uuid,$2::uuid,'m4278-owner',$3,'owner',TRUE,FALSE,$4,$5,TRUE,now(),7,$6,$7,$7)`,
		userID, orgID, validUserWriteHash, bytes.Repeat([]byte{0x31}, 36),
		bytes.Repeat([]byte{0x41}, 12), oldHashes, keyIdentity); err != nil {
		t.Fatalf("insert enabled user: %v", err)
	}
	var initialVersion, initialGeneration int64
	if err := raw.QueryRow(ctx, `SELECT auth_version,session_generation FROM users WHERE id=$1::uuid`, userID).
		Scan(&initialVersion, &initialGeneration); err != nil {
		t.Fatalf("read initial authorization state: %v", err)
	}

	type regenerationResult struct {
		version int64
		err     error
	}
	start := make(chan struct{})
	results := make(chan regenerationResult, 2)
	var wg sync.WaitGroup
	for _, hashes := range [][][]byte{setA, setB} {
		hashes := hashes
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			version, err := store.RegenerateMFARecoveryCodes(ctx, MFARecoveryRegenerationInput{
				MFAProofInput: MFAProofInput{
					OrgID: orgID, UserID: userID, ExpectedAuthVersion: initialVersion,
					TOTPCounter: 8,
				},
				ExpectedPasswordHash: validUserWriteHash,
				RecoveryHashes:       hashes,
				RecoveryKeyIdentity:  keyIdentity,
			})
			results <- regenerationResult{version: version, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for result := range results {
		switch {
		case result.err == nil && result.version == initialVersion+1:
			successes++
		case errors.Is(result.err, ErrMFAConflict) && result.version == 0:
			conflicts++
		default:
			t.Fatalf("unexpected concurrent regeneration result=(%d,%v)", result.version, result.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("regeneration successes=%d conflicts=%d", successes, conflicts)
	}

	var finalVersion, finalGeneration, finalCounter int64
	var finalHashes [][]byte
	if err := raw.QueryRow(ctx, `SELECT auth_version,session_generation,mfa_last_totp_counter,
	      mfa_recovery_hashes FROM users WHERE id=$1::uuid`, userID).
		Scan(&finalVersion, &finalGeneration, &finalCounter, &finalHashes); err != nil {
		t.Fatalf("read final MFA state: %v", err)
	}
	if finalVersion != initialVersion+1 || finalGeneration != initialGeneration+1 || finalCounter != 8 {
		t.Fatalf("final authorization state=(%d,%d,%d), want (%d,%d,8)",
			finalVersion, finalGeneration, finalCounter, initialVersion+1, initialGeneration+1)
	}
	if !reflect.DeepEqual(finalHashes, setA) && !reflect.DeepEqual(finalHashes, setB) {
		t.Fatal("stored recovery hashes are mixed or retain old material")
	}
	var auditCount int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
	    WHERE org_id=$1::uuid AND user_id=$2::uuid
	      AND action='user.mfa_recovery_codes_regenerated'`, orgID, userID).Scan(&auditCount); err != nil {
		t.Fatalf("count regeneration audit: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("regeneration audit count=%d, want 1", auditCount)
	}
	if version, err := store.RegenerateMFARecoveryCodes(ctx, MFARecoveryRegenerationInput{
		MFAProofInput: MFAProofInput{
			OrgID: orgID, UserID: userID, ExpectedAuthVersion: initialVersion,
			TOTPCounter: 8,
		},
		ExpectedPasswordHash: validUserWriteHash,
		RecoveryHashes:       setA,
		RecoveryKeyIdentity:  keyIdentity,
	}); version != 0 || !errors.Is(err, ErrMFAConflict) {
		t.Fatalf("replayed proof result=(%d,%v), want fixed conflict", version, err)
	}
}

// TestAdminMFARecoveryIntegration 用真实 PostgreSQL 锁定 active owner 资格、
// 第二因子秘密清除、授权版本单次推进、固定带外审计和完成未知精确重放。
func TestAdminMFARecoveryIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, adminIntegrationService)
	const (
		orgID         = "f2740000-0000-4000-8000-000000000001"
		userID        = "f2740000-0000-4000-8000-000000000002"
		disabledOwner = "f2740000-0000-4000-8000-000000000003"
		ordinaryUser  = "f2740000-0000-4000-8000-000000000004"
		inactiveOwner = "f2740000-0000-4000-8000-000000000005"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES($1::uuid,'m4274')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,must_change_password,
	       mfa_enabled,mfa_enabled_at,mfa_secret_ciphertext,mfa_secret_nonce,
	       mfa_last_totp_counter,mfa_recovery_hashes)
	    VALUES($1::uuid,$2::uuid,'locked-owner',$3,'owner',TRUE,TRUE,
	       TRUE,now(),$4,$5,7,ARRAY[$6]::bytea[])`,
		userID, orgID, validUserWriteHash, bytes.Repeat([]byte{0x41}, 36),
		bytes.Repeat([]byte{0x42}, 12), bytes.Repeat([]byte{0x43}, 32)); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users
	      (id,org_id,username,password_hash,role,is_active,must_change_password)
	    VALUES($1::uuid,$4::uuid,'disabled-owner',$5,'owner',TRUE,FALSE),
	          ($2::uuid,$4::uuid,'ordinary-user',$5,'viewer',TRUE,FALSE),
	          ($3::uuid,$4::uuid,'inactive-owner',$5,'owner',FALSE,FALSE)`,
		disabledOwner, ordinaryUser, inactiveOwner, orgID, validUserWriteHash); err != nil {
		t.Fatalf("insert ineligible targets: %v", err)
	}
	if _, err := raw.Exec(ctx, `UPDATE users SET
	      mfa_enabled=TRUE,mfa_enabled_at=now(),mfa_secret_ciphertext=$3,
	      mfa_secret_nonce=$4,mfa_last_totp_counter=7,mfa_recovery_hashes=ARRAY[$5]::bytea[]
	    WHERE id IN ($1::uuid,$2::uuid)`, ordinaryUser, inactiveOwner,
		bytes.Repeat([]byte{0x51}, 36), bytes.Repeat([]byte{0x52}, 12),
		bytes.Repeat([]byte{0x53}, 32)); err != nil {
		t.Fatalf("enable MFA on ineligible targets: %v", err)
	}
	for _, tc := range []struct {
		name     string
		username string
		approved any
	}{
		{name: "approval false", username: "locked-owner", approved: false},
		{name: "approval null", username: "locked-owner", approved: nil},
		{name: "oversized username", username: strings.Repeat("u", MaxLoginUsernameBytes+1), approved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotID string
			var gotVersion int64
			var changed bool
			err := raw.QueryRow(ctx, `SELECT user_id::text,auth_version,changed
		      FROM public.sentineledr_admin_reset_user_mfa($1::uuid,$2::text,$3::boolean)`,
				orgID, tc.username, tc.approved).Scan(&gotID, &gotVersion, &changed)
			if err == nil {
				t.Fatalf("direct function accepted id=%s version=%d changed=%v", gotID, gotVersion, changed)
			}
		})
	}
	for _, username := range []string{"disabled-owner", "ordinary-user", "inactive-owner", "missing-owner"} {
		result, err := store.ResetUserMFA(ctx, ResetUserMFAInput{
			OrgID: orgID, Username: username, Approved: true,
		})
		if err == nil || result != (UserMFAResetResult{}) {
			t.Fatalf("ineligible reset username=%s result=%+v err=%v", username, result, err)
		}
	}

	result, err := store.ResetUserMFA(ctx, ResetUserMFAInput{
		OrgID: orgID, Username: "LOCKED-OWNER", Approved: true,
	})
	if err != nil || result.ID != userID || result.AuthVersion != 2 || !result.Changed {
		t.Fatalf("reset result=(%+v,%v)", result, err)
	}
	var passwordHash, role string
	var active, mustChange, mfaEnabled bool
	var secret, nonce []byte
	var counter int64
	var recoveryCount, auditCount int
	if err := raw.QueryRow(ctx, `SELECT password_hash,role::text,is_active,must_change_password,
	      mfa_enabled,mfa_secret_ciphertext,mfa_secret_nonce,mfa_last_totp_counter,
	      cardinality(mfa_recovery_hashes)
	    FROM users WHERE id=$1::uuid`, userID).Scan(&passwordHash, &role, &active, &mustChange,
		&mfaEnabled, &secret, &nonce, &counter, &recoveryCount); err != nil {
		t.Fatalf("read reset owner: %v", err)
	}
	if passwordHash != validUserWriteHash || role != "owner" || !active || !mustChange ||
		mfaEnabled || secret != nil || nonce != nil || counter != -1 || recoveryCount != 0 {
		t.Fatalf("reset mutated unrelated facts or retained MFA material")
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
	    WHERE org_id=$1::uuid AND user_id IS NULL AND action='user.mfa_reset'
	      AND target_type='user' AND target_id=$2
	      AND detail->>'auth_version'='2'
	      AND detail->>'method'='adminctl_disaster_recovery'`, orgID, userID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
	replay, err := store.ResetUserMFA(ctx, ResetUserMFAInput{
		OrgID: orgID, Username: "locked-owner", Approved: true,
	})
	if err != nil || replay.ID != userID || replay.AuthVersion != 2 || replay.Changed {
		t.Fatalf("reset replay=(%+v,%v)", replay, err)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs
	    WHERE org_id=$1::uuid AND action='user.mfa_reset'`, orgID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("replay audit count=%d err=%v", auditCount, err)
	}
	var ineligibleMFA int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM users
	    WHERE id IN ($1::uuid,$2::uuid) AND mfa_enabled`, ordinaryUser, inactiveOwner).Scan(&ineligibleMFA); err != nil || ineligibleMFA != 2 {
		t.Fatalf("ineligible MFA count=%d err=%v", ineligibleMFA, err)
	}
}

func TestForcedPasswordChangeIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, apiIntegrationService)
	const (
		orgID         = "f2640000-0000-4000-8000-000000000001"
		actorID       = "f2640000-0000-4000-8000-000000000002"
		targetID      = "f2640000-0000-4000-8000-000000000003"
		replacementID = "f2640000-0000-4000-8000-000000000004"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4264')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active,must_change_password)
		VALUES ($1::uuid,$3::uuid,'owner',$4,'owner',TRUE,FALSE),
		       ($2::uuid,$3::uuid,'target',$4,'viewer',TRUE,FALSE)`,
		actorID, targetID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	temporaryHash := strings.Replace(validUserWriteHash, "t=1", "t=2", 1)
	reset, err := store.ResetManagedAccountPassword(ctx, ResetManagedAccountPasswordInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID,
		ExpectedAuthVersion: 1, PasswordHash: temporaryHash,
	})
	if err != nil || !reset.IsActive || reset.Role != "viewer" || !reset.MustChangePassword || reset.AuthVersion != 2 {
		t.Fatalf("reset=(%#v,%v)", reset, err)
	}
	var auditCount int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid
		AND action='user.password_reset' AND target_id=$2`, orgID, targetID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
	permanentHash := strings.Replace(validUserWriteHash, "t=1", "t=3", 1)
	if err := store.ChangeOwnPassword(ctx, orgID, targetID, temporaryHash, permanentHash); err != nil {
		t.Fatalf("complete forced change: %v", err)
	}
	var active, mustChange bool
	var role string
	var version int64
	if err := raw.QueryRow(ctx, `SELECT is_active,role::text,must_change_password,auth_version
		FROM users WHERE id=$1::uuid`, targetID).Scan(&active, &role, &mustChange, &version); err != nil {
		t.Fatalf("read completed target: %v", err)
	}
	if !active || role != "viewer" || mustChange || version != 3 {
		t.Fatalf("completed target active=%v role=%q must=%v version=%d", active, role, mustChange, version)
	}
	deleted, err := store.DeleteManagedAccount(ctx, DeleteManagedAccountInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: version,
	})
	if err != nil || deleted.ID != targetID || deleted.AuthVersion != 4 || deleted.DeletedAt.IsZero() {
		t.Fatalf("delete=(%#v,%v)", deleted, err)
	}
	var deletedAt *time.Time
	if err := raw.QueryRow(ctx, `SELECT is_active,auth_version,deleted_at FROM users WHERE id=$1::uuid`, targetID).
		Scan(&active, &version, &deletedAt); err != nil {
		t.Fatalf("read deleted target: %v", err)
	}
	if active || version != 4 || deletedAt == nil || !deletedAt.Equal(deleted.DeletedAt) {
		t.Fatalf("deleted target active=%v version=%d deleted=%v", active, version, deletedAt)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid
		AND action='user.deleted' AND target_id=$2`, orgID, targetID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("delete audit count=%d err=%v", auditCount, err)
	}
	replayed, err := store.DeleteManagedAccount(ctx, DeleteManagedAccountInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: 3,
	})
	if err != nil || replayed != deleted {
		t.Fatalf("delete replay=(%#v,%v), want %#v", replayed, err, deleted)
	}
	deletedPage, err := store.ListDeletedManagedAccounts(ctx, ManagedDeletedAccountQuery{
		OrgID: orgID, ActorUserID: actorID, Limit: 50,
	})
	if err != nil || len(deletedPage) != 1 || deletedPage[0].ID != targetID || deletedPage[0].AuthVersion != 4 {
		t.Fatalf("deleted directory=(%#v,%v)", deletedPage, err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'TARGET',$3,'viewer',TRUE)`, replacementID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed replacement identity: %v", err)
	}
	restoreHash := strings.Replace(validUserWriteHash, "t=1", "t=4", 1)
	if _, err := store.RestoreManagedAccount(ctx, RestoreManagedAccountInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID,
		ExpectedAuthVersion: 4, PasswordHash: restoreHash,
	}); !errors.Is(err, ErrAccountUsernameConflict) {
		t.Fatalf("restore with reused username error=%v", err)
	}
	if _, err := raw.Exec(ctx, `DELETE FROM users WHERE id=$1::uuid`, replacementID); err != nil {
		t.Fatalf("remove replacement identity: %v", err)
	}
	restored, err := store.RestoreManagedAccount(ctx, RestoreManagedAccountInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID,
		ExpectedAuthVersion: 4, PasswordHash: restoreHash,
	})
	if err != nil || restored.ID != targetID || restored.IsActive || !restored.MustChangePassword || restored.AuthVersion != 5 {
		t.Fatalf("restore=(%#v,%v)", restored, err)
	}
	var passwordHash string
	if err := raw.QueryRow(ctx, `SELECT is_active,must_change_password,auth_version,deleted_at,password_hash
		FROM users WHERE id=$1::uuid`, targetID).Scan(&active, &mustChange, &version, &deletedAt, &passwordHash); err != nil {
		t.Fatalf("read restored target: %v", err)
	}
	if active || !mustChange || version != 5 || deletedAt != nil || passwordHash != restoreHash {
		t.Fatalf("restored target active=%v must=%v version=%d deleted=%v hash_match=%v",
			active, mustChange, version, deletedAt, passwordHash == restoreHash)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid
		AND action='user.restored' AND target_id=$2`, orgID, targetID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("restore audit count=%d err=%v", auditCount, err)
	}
	restoredReplay, err := store.RestoreManagedAccount(ctx, RestoreManagedAccountInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID,
		ExpectedAuthVersion: 4, PasswordHash: restoreHash,
	})
	if err != nil || restoredReplay != restored {
		t.Fatalf("restore replay=(%#v,%v), want %#v", restoredReplay, err, restored)
	}
	actorVersion, err := store.RevokeOwnSessions(ctx, orgID, actorID, validUserWriteHash, 1)
	if err != nil || actorVersion != 2 {
		t.Fatalf("revoke own sessions=(%d,%v)", actorVersion, err)
	}
	revoked, err := store.RevokeManagedAccountSessions(ctx, RevokeManagedAccountSessionsInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: restored.AuthVersion,
	})
	if err != nil || revoked.ID != targetID || revoked.AuthVersion != 6 || revoked.IsActive ||
		!revoked.MustChangePassword || revoked.Role != restored.Role {
		t.Fatalf("revoke managed sessions=(%#v,%v)", revoked, err)
	}
	revokedReplay, err := store.RevokeManagedAccountSessions(ctx, RevokeManagedAccountSessionsInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: restored.AuthVersion,
	})
	if err != nil || revokedReplay != revoked {
		t.Fatalf("revoke managed replay=(%#v,%v), want %#v", revokedReplay, err, revoked)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid
		AND action='user.sessions_revoked' AND target_id IN ($2,$3)`, orgID, actorID, targetID).
		Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("session revocation audit count=%d err=%v", auditCount, err)
	}
	if _, err := raw.Exec(ctx, `UPDATE users
		SET mfa_secret_ciphertext=decode(repeat('11',36),'hex'),
		    mfa_secret_nonce=decode(repeat('22',12),'hex'),
		    mfa_enabled=TRUE,mfa_enabled_at=now(),mfa_last_totp_counter=9
		WHERE id=$1::uuid`, targetID); err != nil {
		t.Fatalf("seed enabled MFA: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT auth_version FROM users WHERE id=$1::uuid`, targetID).Scan(&version); err != nil {
		t.Fatalf("read MFA version: %v", err)
	}
	resetMFA, err := store.ResetManagedAccountMFA(ctx, ResetManagedAccountMFAInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: version,
	})
	if err != nil || resetMFA.ID != targetID || resetMFA.MFAEnabled || resetMFA.AuthVersion != version+1 ||
		resetMFA.IsActive != revoked.IsActive || resetMFA.Role != revoked.Role ||
		resetMFA.MustChangePassword != revoked.MustChangePassword {
		t.Fatalf("reset managed MFA=(%#v,%v)", resetMFA, err)
	}
	var secretCiphertext, secretNonce []byte
	var enabled bool
	var counter int64
	var recoveryCount int
	if err := raw.QueryRow(ctx, `SELECT mfa_enabled,mfa_secret_ciphertext,mfa_secret_nonce,
		mfa_last_totp_counter,cardinality(mfa_recovery_hashes) FROM users WHERE id=$1::uuid`, targetID).
		Scan(&enabled, &secretCiphertext, &secretNonce, &counter, &recoveryCount); err != nil {
		t.Fatalf("read reset MFA state: %v", err)
	}
	if enabled || secretCiphertext != nil || secretNonce != nil || counter != -1 || recoveryCount != 0 {
		t.Fatalf("reset MFA state enabled=%v cipher=%d nonce=%d counter=%d recovery=%d",
			enabled, len(secretCiphertext), len(secretNonce), counter, recoveryCount)
	}
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid
		AND action='user.mfa_reset' AND user_id=$2::uuid AND target_id=$3`, orgID, actorID, targetID).
		Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("MFA reset audit count=%d err=%v", auditCount, err)
	}
	resetMFAReplay, err := store.ResetManagedAccountMFA(ctx, ResetManagedAccountMFAInput{
		OrgID: orgID, ActorUserID: actorID, TargetUserID: targetID, ExpectedAuthVersion: version,
	})
	if err != nil || resetMFAReplay != resetMFA {
		t.Fatalf("reset MFA replay=(%#v,%v), want %#v", resetMFAReplay, err, resetMFA)
	}
}

// TestResolveAgentRejectsCrossTenantParentIntegration 用真实 PostgreSQL 锁定 Worker
// 冷缓存解析的谱系分类：真正缺失仍是 ErrNotFound；既有 Agent 的父 Server 跨组织
// 必须是可修复的固定 lineage error，修复后同一队列记录可正常重试。吊销/软删除
// 不在本轮改变已接受 backlog 的租户映射语义。
func TestResolveAgentRejectsCrossTenantParentIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgA        = "f1880000-0000-4000-8000-000000000001"
		orgB        = "f1880000-0000-4000-8000-000000000002"
		serverA     = "f1880000-0000-4000-8000-000000000003"
		serverB     = "f1880000-0000-4000-8000-000000000004"
		normalAgent = "f1880000-0000-4000-8000-000000000005"
		crossAgent  = "f1880000-0000-4000-8000-000000000006"
		missing     = "f1880000-0000-4000-8000-000000000099"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid)`, normalAgent, crossAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.188 resolve lineage A'),($2::uuid,'M4.188 resolve lineage B')`,
		orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4188-a','online'),
		 ($2::uuid,$4::uuid,'m4188-b','online')`,
		serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'normal','online'),
		 ($2::uuid,$4::uuid,$5::uuid,'cross','online')`,
		normalAgent, crossAgent, serverA, serverB, orgA,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	if ref, err := store.ResolveAgent(ctx, normalAgent); err != nil || ref != (AgentRef{OrgID: orgA, ServerID: serverA}) {
		t.Fatalf("normal resolve=(%+v,%v)", ref, err)
	}
	if ref, err := store.ResolveAgent(ctx, crossAgent); ref != (AgentRef{}) || !errors.Is(err, ErrInvalidAgentLineage) {
		t.Fatalf("cross-lineage resolve=(%+v,%v), want zero ErrInvalidAgentLineage", ref, err)
	}
	if ref, err := store.ResolveAgent(ctx, missing); ref != (AgentRef{}) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing resolve=(%+v,%v), want zero ErrNotFound", ref, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE agents SET org_id=$2::uuid WHERE id=$1::uuid`, crossAgent, orgB); err != nil {
		t.Fatalf("repair lineage: %v", err)
	}
	if ref, err := store.ResolveAgent(ctx, crossAgent); err != nil || ref != (AgentRef{OrgID: orgB, ServerID: serverB}) {
		t.Fatalf("repaired resolve=(%+v,%v)", ref, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE agents SET status='revoked' WHERE id=$1::uuid`, normalAgent); err != nil {
		t.Fatalf("mark accepted agent revoked: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`UPDATE servers SET status='revoked',deleted_at=now() WHERE id=$1::uuid`, serverA,
	); err != nil {
		t.Fatalf("mark accepted server revoked/deleted: %v", err)
	}
	if ref, err := store.ResolveAgent(ctx, normalAgent); err != nil || ref != (AgentRef{OrgID: orgA, ServerID: serverA}) {
		t.Fatalf("accepted backlog mapping changed=(%+v,%v)", ref, err)
	}
}

// TestInsertEventRejectsInvalidAgentLineageIntegration 用真实 PostgreSQL 证明最终事实
// 写入不信任 Processor 缓存或替代 EventStore 调用传入的 org/server。Agent 与父 Server
// 在事务内锁定；异常谱系既不能认领幂等键，也不能写入事件，恢复后原记录可重试。
func TestInsertEventRejectsInvalidAgentLineageIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	// M4.501a：InsertEvent 是 Worker 摄取写侧，被测调用全部经 Worker 槽；锁持有者、换绑
	// 写者与观察者仍是 owner，只负责制造/观察并发事实。
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	insertPool := openServiceIntegrationPool(t, ctx, workerIntegrationService, "auto")

	const (
		orgA        = "f1890000-0000-4000-8000-000000000001"
		orgB        = "f1890000-0000-4000-8000-000000000002"
		serverA     = "f1890000-0000-4000-8000-000000000003"
		serverB     = "f1890000-0000-4000-8000-000000000004"
		serverC     = "f1890000-0000-4000-8000-000000000005"
		normalAgent = "f1890000-0000-4000-8000-000000000006"
		crossAgent  = "f1890000-0000-4000-8000-000000000007"
		missing     = "f1890000-0000-4000-8000-000000000099"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE trace_key LIKE 'm4189-%'`)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id IN ($1::uuid,$2::uuid)`, normalAgent, crossAgent)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid,$3::uuid)`, serverA, serverB, serverC)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.189 event lineage A'),($2::uuid,'M4.189 event lineage B')`, orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$4::uuid,'m4189-a','online'),
		 ($2::uuid,$5::uuid,'m4189-b','online'),
		 ($3::uuid,$5::uuid,'m4189-c','online')`, serverA, serverB, serverC, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'normal','online'),
		 ($2::uuid,$4::uuid,$5::uuid,'cross','online')`, normalAgent, crossAgent, serverA, serverB, orgA,
	); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	normal := EventRow{
		AgentID: normalAgent, OrgID: orgA, ServerID: serverA, AgentSeq: 1,
		Type: "process", TraceKey: "m4189-normal", Data: map[string]any{"bounded": true},
	}
	normalResult, err := store.InsertEvent(ctx, normal)
	if err != nil || !normalResult.Inserted || normalResult.ID == 0 {
		t.Fatalf("normal InsertEvent=(%+v,%v)", normalResult, err)
	}
	if replay, err := store.InsertEvent(ctx, normal); err != nil || replay.Inserted || replay.ID != normalResult.ID || replay.SiteID != normalResult.SiteID {
		t.Fatalf("normal replay=(%+v,%v), want id/site from %+v", replay, err, normalResult)
	}

	invalidRows := []EventRow{
		{AgentID: normalAgent, OrgID: orgB, ServerID: serverC, AgentSeq: 2, Type: "process", TraceKey: "m4189-invalid-cache"},
		{AgentID: crossAgent, OrgID: orgA, ServerID: serverB, AgentSeq: 3, Type: "process", TraceKey: "m4189-invalid-parent"},
		{AgentID: missing, OrgID: orgA, ServerID: serverA, AgentSeq: 4, Type: "process", TraceKey: "m4189-invalid-missing"},
	}
	for i, row := range invalidRows {
		if result, err := store.InsertEvent(ctx, row); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
			t.Fatalf("invalid event %d=(%+v,%v)", i, result, err)
		}
	}
	var invalidEvents, invalidKeys int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM events WHERE trace_key LIKE 'm4189-invalid-%'`).Scan(&invalidEvents); err != nil {
		t.Fatalf("count invalid events: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM event_ingest_keys WHERE agent_seq IN (2,3,4)
		   AND agent_id IN ($1::uuid,$2::uuid,$3::uuid)`, normalAgent, crossAgent, missing,
	).Scan(&invalidKeys); err != nil {
		t.Fatalf("count invalid keys: %v", err)
	}
	if invalidEvents != 0 || invalidKeys != 0 {
		t.Fatalf("invalid lineage side effects events/keys=%d/%d", invalidEvents, invalidKeys)
	}

	if _, err := raw.Exec(ctx, `UPDATE agents SET org_id=$2::uuid WHERE id=$1::uuid`, crossAgent, orgB); err != nil {
		t.Fatalf("repair cross agent: %v", err)
	}
	repaired := invalidRows[1]
	repaired.OrgID = orgB
	repaired.TraceKey = "m4189-repaired"
	if result, err := store.InsertEvent(ctx, repaired); err != nil || !result.Inserted || result.ID == 0 {
		t.Fatalf("repaired InsertEvent=(%+v,%v)", result, err)
	}

	// 已完成幂等事实也须在当前映射下重验；热缓存持有旧 A/A 映射时，owner 把
	// Agent 换绑到 B/C 后不能直接返回旧 ID 并继续生成不一致 Finding。
	if _, err := raw.Exec(ctx,
		`UPDATE agents SET org_id=$2::uuid,server_id=$3::uuid WHERE id=$1::uuid`, normalAgent, orgB, serverC,
	); err != nil {
		t.Fatalf("move normal agent: %v", err)
	}
	if result, err := store.InsertEvent(ctx, normal); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
		t.Fatalf("stale cached replay=(%+v,%v)", result, err)
	}
	if _, err := raw.Exec(ctx,
		`UPDATE agents SET org_id=$2::uuid,server_id=$3::uuid WHERE id=$1::uuid`, normalAgent, orgA, serverA,
	); err != nil {
		t.Fatalf("restore normal agent: %v", err)
	}
	if replay, err := store.InsertEvent(ctx, normal); err != nil || replay.Inserted || replay.ID != normalResult.ID || replay.SiteID != normalResult.SiteID {
		t.Fatalf("restored replay=(%+v,%v), want id/site from %+v", replay, err, normalResult)
	}
	// 另一条全新 Worker 槽会话的首写同样成功（原以 owner SET ROLE 近似 capability）。
	workerRow := normal
	workerRow.AgentSeq = 11
	workerRow.TraceKey = "m4189-worker-role"
	if result, err := NewWithPool(insertPool, nil).InsertEvent(ctx, workerRow); err != nil || !result.Inserted || result.ID == 0 {
		t.Fatalf("worker capability InsertEvent=(%+v,%v)", result, err)
	}

	// 在幂等键表上制造一个可观察的后续阻塞点：InsertEvent 已取得 Agent/Server
	// 行锁后会等待表锁；此时 owner 换绑必须继续等待，直到事件事务提交原映射事实。
	lockerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(lockerPool)
	ownerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(ownerPool)
	observerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(observerPool)
	if _, err := insertPool.Exec(ctx, `SET application_name='sentineledr-m4189-insert'`); err != nil {
		t.Fatalf("set insert application name: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `SET application_name='sentineledr-m4189-owner'`); err != nil {
		t.Fatalf("set owner application name: %v", err)
	}
	var insertPID, ownerPID int
	if err := insertPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&insertPID); err != nil {
		t.Fatalf("read insert pid: %v", err)
	}
	if err := ownerPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatalf("read owner pid: %v", err)
	}
	locker, err := lockerPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin key-table locker: %v", err)
	}
	defer func() { _ = locker.Rollback(context.Background()) }()
	if _, err := locker.Exec(ctx, `LOCK TABLE event_ingest_keys IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock event_ingest_keys: %v", err)
	}

	type eventResult struct {
		result EventWriteResult
		err    error
	}
	raced := normal
	raced.AgentSeq = 10
	raced.TraceKey = "m4189-race"
	eventCh := make(chan eventResult, 1)
	go func() {
		result, insertErr := NewWithPool(insertPool, nil).InsertEvent(ctx, raced)
		eventCh <- eventResult{result: result, err: insertErr}
	}()
	waitForIntegrationLock(t, ctx, observerPool, insertPID, "%INSERT INTO event_ingest_keys%")

	ownerCh := make(chan error, 1)
	go func() {
		_, updateErr := ownerPool.Exec(ctx,
			`UPDATE agents SET org_id=$2::uuid,server_id=$3::uuid WHERE id=$1::uuid`, normalAgent, orgB, serverC,
		)
		ownerCh <- updateErr
	}()
	waitForIntegrationLock(t, ctx, observerPool, ownerPID, "%UPDATE agents SET org_id%")
	if err := locker.Commit(ctx); err != nil {
		t.Fatalf("release key-table locker: %v", err)
	}

	select {
	case result := <-eventCh:
		if result.err != nil || !result.result.Inserted || result.result.ID == 0 {
			t.Fatalf("locked InsertEvent=%+v", result)
		}
		var eventOrg, eventServer string
		if err := observerPool.QueryRow(ctx,
			`SELECT org_id::text,server_id::text FROM events WHERE id=$1`, result.result.ID,
		).Scan(&eventOrg, &eventServer); err != nil || eventOrg != orgA || eventServer != serverA {
			t.Fatalf("locked event lineage=%q/%q/%v", eventOrg, eventServer, err)
		}
	case <-ctx.Done():
		t.Fatal("locked InsertEvent did not finish")
	}
	select {
	case err := <-ownerCh:
		if err != nil {
			t.Fatalf("owner remap after event commit: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("owner remap did not finish")
	}
	if _, err := raw.Exec(ctx,
		`UPDATE agents SET org_id=$2::uuid,server_id=$3::uuid WHERE id=$1::uuid`, normalAgent, orgA, serverA,
	); err != nil {
		t.Fatalf("restore raced agent: %v", err)
	}
}

// TestInsertFindingRejectsInvalidEventLineageIntegration 用真实 PostgreSQL 证明派生
// Finding 在认领幂等键前必须精确继承唯一源 Event 的 org/server/site。测试还以
// Worker capability role 覆盖 Event 重放与 Finding 补偿所需的最小列级读取权限。
func TestInsertFindingRejectsInvalidEventLineageIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgA    = "f1900000-0000-4000-8000-000000000001"
		orgB    = "f1900000-0000-4000-8000-000000000002"
		serverA = "f1900000-0000-4000-8000-000000000003"
		serverB = "f1900000-0000-4000-8000-000000000004"
		agentA  = "f1900000-0000-4000-8000-000000000005"
		siteA   = "f1900000-0000-4000-8000-000000000006"
		siteB   = "f1900000-0000-4000-8000-000000000007"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx,
			`DELETE FROM finding_ingest_keys
			  WHERE event_id IN (SELECT id FROM events WHERE org_id IN ($1::uuid,$2::uuid))`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM event_ingest_keys WHERE agent_id=$1::uuid`, agentA)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id=$1::uuid`, agentA)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM sites WHERE id IN ($1::uuid,$2::uuid)`, siteA, siteB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.190 finding lineage A'),($2::uuid,'M4.190 finding lineage B')`, orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4190-a','online'),($2::uuid,$4::uuid,'m4190-b','online')`,
		serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'m4190','online')`, agentA, serverA, orgA,
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO sites (id,server_id,org_id,domain,doc_root) VALUES
		 ($1::uuid,$3::uuid,$5::uuid,'a.example','/www/a'),
		 ($2::uuid,$4::uuid,$6::uuid,'b.example','/www/b')`,
		siteA, siteB, serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert sites: %v", err)
	}

	insertSource := func(trace, orgID, serverID string, siteID any) int64 {
		t.Helper()
		var id int64
		if err := raw.QueryRow(ctx,
			`INSERT INTO events (org_id,server_id,site_id,type,data,trace_key)
			 VALUES ($1::uuid,$2::uuid,$3::uuid,'process','{}'::jsonb,$4)
			 RETURNING id`, orgID, serverID, siteID, trace,
		).Scan(&id); err != nil {
			t.Fatalf("insert source event %s: %v", trace, err)
		}
		return id
	}

	withoutSite := insertSource("m4190-no-site", orgA, serverA, nil)
	withoutSiteRow := FindingRow{
		OrgID: orgA, ServerID: serverA, EventID: withoutSite,
		Type: "process", Title: "m4190 no site", Severity: "high",
	}
	withoutSiteFinding, inserted, err := store.InsertFinding(ctx, withoutSiteRow)
	if err != nil || !inserted || withoutSiteFinding == "" {
		t.Fatalf("no-site finding=(%q,%v,%v)", withoutSiteFinding, inserted, err)
	}
	if replayID, replayed, err := store.InsertFinding(ctx, withoutSiteRow); err != nil || replayed || replayID != withoutSiteFinding {
		t.Fatalf("no-site finding replay=(%q,%v,%v), want (%q,false,nil)", replayID, replayed, err, withoutSiteFinding)
	}

	withSite := insertSource("m4190-site", orgA, serverA, siteA)
	withSiteRow := FindingRow{
		OrgID: orgA, ServerID: serverA, SiteID: siteA, EventID: withSite,
		Type: "process", Title: "m4190 site", Severity: "high",
	}
	if id, wrote, err := store.InsertFinding(ctx, withSiteRow); err != nil || !wrote || id == "" {
		t.Fatalf("site finding=(%q,%v,%v)", id, wrote, err)
	}
	const duplicateSource = int64(919000000000000001)
	if _, err := raw.Exec(ctx,
		`INSERT INTO events (id,org_id,server_id,type,data,trace_key,created_at)
		 OVERRIDING SYSTEM VALUE
		 VALUES
		 ($1,$2::uuid,$3::uuid,'process','{}'::jsonb,'m4190-duplicate-source-a',now()-interval '1 second'),
		 ($1,$2::uuid,$3::uuid,'process','{}'::jsonb,'m4190-duplicate-source-b',now())`,
		duplicateSource, orgA, serverA,
	); err != nil {
		t.Fatalf("insert duplicate source ids: %v", err)
	}

	var findingsBefore, keysBefore int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB).Scan(&findingsBefore); err != nil {
		t.Fatalf("count findings before invalid rows: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM finding_ingest_keys
		  WHERE event_id IN (SELECT id FROM events WHERE org_id IN ($1::uuid,$2::uuid))`, orgA, orgB,
	).Scan(&keysBefore); err != nil {
		t.Fatalf("count keys before invalid rows: %v", err)
	}
	invalidRows := []FindingRow{
		{OrgID: orgB, ServerID: serverA, SiteID: siteA, EventID: withSite, Type: "process", Title: "cross org"},
		{OrgID: orgA, ServerID: serverB, SiteID: siteA, EventID: withSite, Type: "process", Title: "cross server"},
		{OrgID: orgA, ServerID: serverA, EventID: withSite, Type: "process", Title: "missing site"},
		{OrgID: orgA, ServerID: serverA, SiteID: siteB, EventID: withSite, Type: "process", Title: "wrong site"},
		{OrgID: orgA, ServerID: serverA, SiteID: siteA, EventID: 9223372036854775000, Type: "process", Title: "missing event"},
		{OrgID: orgA, ServerID: serverA, EventID: duplicateSource, Type: "process", Title: "ambiguous event"},
	}
	for i, row := range invalidRows {
		if id, wrote, err := store.InsertFinding(ctx, row); id != "" || wrote || !errors.Is(err, ErrInvalidFindingLineage) {
			t.Fatalf("invalid finding %d=(%q,%v,%v)", i, id, wrote, err)
		}
	}
	var findingsAfter, keysAfter int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB).Scan(&findingsAfter); err != nil {
		t.Fatalf("count findings after invalid rows: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM finding_ingest_keys
		  WHERE event_id IN (SELECT id FROM events WHERE org_id IN ($1::uuid,$2::uuid))`, orgA, orgB,
	).Scan(&keysAfter); err != nil {
		t.Fatalf("count keys after invalid rows: %v", err)
	}
	if findingsAfter != findingsBefore || keysAfter != keysBefore {
		t.Fatalf("invalid lineage side effects findings/keys=%d/%d, want %d/%d", findingsAfter, keysAfter, findingsBefore, keysBefore)
	}

	// 分区主键允许不同 created_at 下出现相同 Event ID。幂等键若异常指向这种
	// 歧义身份，Event 重放必须失败，不能任取一行的 site_id 继续补偿 Finding。
	if _, err := raw.Exec(ctx,
		`INSERT INTO event_ingest_keys (agent_id,agent_seq,event_id) VALUES ($1::uuid,191,$2)`,
		agentA, duplicateSource,
	); err != nil {
		t.Fatalf("insert ambiguous event key: %v", err)
	}
	if result, err := store.InsertEvent(ctx, EventRow{
		AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 191, Type: "process",
	}); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
		t.Fatalf("ambiguous Event replay=(%+v,%v)", result, err)
	}

	corruptSource := insertSource("m4190-corrupt-replay", orgA, serverA, nil)
	var corruptFinding string
	if err := raw.QueryRow(ctx,
		`INSERT INTO findings (org_id,server_id,event_id,type,title,severity)
		 VALUES ($1::uuid,$2::uuid,$3,'process','m4190 corrupt replay','high')
		 RETURNING id::text`, orgB, serverB, corruptSource,
	).Scan(&corruptFinding); err != nil {
		t.Fatalf("insert corrupt finding: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO finding_ingest_keys (event_id,finding_id) VALUES ($1,$2::uuid)`, corruptSource, corruptFinding,
	); err != nil {
		t.Fatalf("insert corrupt finding key: %v", err)
	}
	if id, wrote, err := store.InsertFinding(ctx, FindingRow{
		OrgID: orgA, ServerID: serverA, EventID: corruptSource,
		Type: "process", Title: "m4190 expected replay", Severity: "high",
	}); id != "" || wrote || !errors.Is(err, ErrInvalidFindingLineage) {
		t.Fatalf("corrupt replay=(%q,%v,%v)", id, wrote, err)
	}

	// 新迁移只开放 Event 的 id/org/server/site 四个谱系列。Worker 必须能先完成
	// Event、在补偿重放中读取既有事实，再生成 Finding；事件正文仍由 ACL 测试拒绝。
	// M4.501a：改用全新 Worker 槽会话，不再在缺变量时回退 owner SET ROLE。
	workerStore := openServiceIntegrationStore(t, ctx, workerIntegrationService)
	workerEvent := EventRow{
		AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 190,
		Type: "process", TraceKey: "m4190-worker", SiteID: siteA, SiteMatchKind: EventSiteMatchID,
		Data: map[string]any{"bounded": true},
	}
	workerEventResult, err := workerStore.InsertEvent(ctx, workerEvent)
	if err != nil || !workerEventResult.Inserted || workerEventResult.ID == 0 || workerEventResult.SiteID != siteA {
		t.Fatalf("worker InsertEvent=(%+v,%v)", workerEventResult, err)
	}
	// 模拟 Event 已提交、Finding 尚未完成期间 resolver 把同一事件重新归到另一站点。
	// 幂等重放必须返回数据库首次冻结的 siteA，而不是本拍传入的 siteB。
	replayInput := workerEvent
	replayInput.SiteID = siteB
	replay, err := workerStore.InsertEvent(ctx, replayInput)
	if err != nil || replay.Inserted || replay.ID != workerEventResult.ID || replay.SiteID != siteA {
		t.Fatalf("worker Event replay=(%+v,%v), want id/site from %+v", replay, err, workerEventResult)
	}
	if id, wrote, err := workerStore.InsertFinding(ctx, FindingRow{
		OrgID: orgA, ServerID: serverA, SiteID: replay.SiteID, EventID: workerEventResult.ID,
		Type: "process", Title: "m4190 worker finding", Severity: "high",
	}); err != nil || !wrote || id == "" {
		t.Fatalf("worker InsertFinding=(%q,%v,%v)", id, wrote, err)
	}
}

// TestInsertEventSiteLineageIntegration 证明可选 Site 只在首次 Event 写入时按当前
// Org/Server/active 事实锁定；错谱系认领会完整回滚并可降级 NULL 重试，而历史重放
// 始终返回首次冻结 Site，不受后续软删除影响。
func TestInsertEventSiteLineageIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgA            = "f1930000-0000-4000-8000-000000000001"
		orgB            = "f1930000-0000-4000-8000-000000000002"
		serverA         = "f1930000-0000-4000-8000-000000000003"
		serverB         = "f1930000-0000-4000-8000-000000000004"
		agentA          = "f1930000-0000-4000-8000-000000000005"
		siteA           = "f1930000-0000-4000-8000-000000000006"
		siteCrossOrg    = "f1930000-0000-4000-8000-000000000007"
		siteCrossServer = "f1930000-0000-4000-8000-000000000008"
		siteDeleted     = "f1930000-0000-4000-8000-000000000009"
		siteRace        = "f1930000-0000-4000-8000-00000000000a"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM event_ingest_keys WHERE agent_id=$1::uuid`, agentA)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM sites WHERE id IN ($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid)`,
			siteA, siteCrossOrg, siteCrossServer, siteDeleted, siteRace)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id=$1::uuid`, agentA)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id IN ($1::uuid,$2::uuid)`, serverA, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()

	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.193 event site A'),($2::uuid,'M4.193 event site B')`, orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES
		 ($1::uuid,$3::uuid,'m4193-a','online'),($2::uuid,$4::uuid,'m4193-b','online')`,
		serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert servers: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'m4193','online')`, agentA, serverA, orgA,
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO sites (id,server_id,org_id,domain,doc_root,deleted_at) VALUES
		 ($1::uuid,$6::uuid,$8::uuid,'a.example','/www/a',NULL),
		 ($2::uuid,$6::uuid,$9::uuid,'cross-org.example','/www/cross-org',NULL),
		 ($3::uuid,$7::uuid,$9::uuid,'cross-server.example','/www/cross-server',NULL),
		 ($4::uuid,$6::uuid,$8::uuid,'deleted.example','/www/deleted',now()),
		 ($5::uuid,$6::uuid,$8::uuid,'race.example','/www/race',NULL)`,
		siteA, siteCrossOrg, siteCrossServer, siteDeleted, siteRace, serverA, serverB, orgA, orgB,
	); err != nil {
		t.Fatalf("insert sites: %v", err)
	}

	base := EventRow{
		AgentID: agentA, OrgID: orgA, ServerID: serverA,
		Type: "process", Data: map[string]any{"bounded": true},
	}
	active := base
	active.AgentSeq = 1
	active.TraceKey = "m4193-active"
	active.SiteID = siteA
	active.SiteMatchKind = EventSiteMatchID
	activeResult, err := store.InsertEvent(ctx, active)
	if err != nil || !activeResult.Inserted || activeResult.SiteID != siteA {
		t.Fatalf("active site InsertEvent=(%+v,%v)", activeResult, err)
	}

	invalid := []EventRow{
		{AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 2, Type: "process", TraceKey: "m4193-cross-org", SiteID: siteCrossOrg, SiteMatchKind: EventSiteMatchID},
		{AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 3, Type: "process", TraceKey: "m4193-cross-server", SiteID: siteCrossServer, SiteMatchKind: EventSiteMatchID},
		{AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 4, Type: "process", TraceKey: "m4193-deleted", SiteID: siteDeleted, SiteMatchKind: EventSiteMatchID},
		{AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 5, Type: "process", TraceKey: "m4193-missing", SiteID: "f1930000-0000-4000-8000-000000000099", SiteMatchKind: EventSiteMatchID},
		{AgentID: agentA, OrgID: orgA, ServerID: serverA, AgentSeq: 6, Type: "process", TraceKey: "m4193-malformed", SiteID: "not-a-uuid"},
	}
	for i, row := range invalid {
		if result, err := store.InsertEvent(ctx, row); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventSiteLineage) {
			t.Fatalf("invalid site event %d=(%+v,%v)", i, result, err)
		}
	}
	var invalidEvents, invalidKeys int
	if err := raw.QueryRow(ctx, `SELECT count(*) FROM events WHERE trace_key LIKE 'm4193-%' AND trace_key <> 'm4193-active'`).Scan(&invalidEvents); err != nil {
		t.Fatalf("count invalid events: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM event_ingest_keys WHERE agent_id=$1::uuid AND agent_seq BETWEEN 2 AND 6`, agentA,
	).Scan(&invalidKeys); err != nil {
		t.Fatalf("count invalid keys: %v", err)
	}
	if invalidEvents != 0 || invalidKeys != 0 {
		t.Fatalf("invalid site side effects events/keys=%d/%d", invalidEvents, invalidKeys)
	}

	// 同一 seq 在失败事务后可由 Processor 以 NULL Site 重试；列与 JSONB 都不留旧值。
	downgraded := invalid[0]
	downgraded.TraceKey = "m4193-downgraded"
	downgraded.SiteID = ""
	downgraded.SiteMatchKind = EventSiteMatchNone
	downgraded.SiteMatchValue = ""
	downgraded.Data = map[string]any{"bounded": true}
	downgradedResult, err := store.InsertEvent(ctx, downgraded)
	if err != nil || !downgradedResult.Inserted || downgradedResult.SiteID != "" {
		t.Fatalf("downgraded InsertEvent=(%+v,%v)", downgradedResult, err)
	}
	var storedSite *string
	var hasJSONSite bool
	if err := raw.QueryRow(ctx,
		`SELECT site_id::text, data ? 'site_id' FROM events WHERE id=$1`, downgradedResult.ID,
	).Scan(&storedSite, &hasJSONSite); err != nil || storedSite != nil || hasJSONSite {
		t.Fatalf("downgraded stored site/json=(%v,%v,%v)", storedSite, hasJSONSite, err)
	}

	if _, err := raw.Exec(ctx, `UPDATE sites SET deleted_at=NULL WHERE id=$1::uuid`, siteDeleted); err != nil {
		t.Fatalf("reactivate site: %v", err)
	}
	repaired := invalid[2]
	repaired.TraceKey = "m4193-repaired"
	if result, err := store.InsertEvent(ctx, repaired); err != nil || !result.Inserted || result.SiteID != siteDeleted {
		t.Fatalf("repaired site InsertEvent=(%+v,%v)", result, err)
	}

	// 重放读取历史事实，不再检查当前 Site；软删除后即使本拍候选畸形也必须返回 siteA。
	if _, err := raw.Exec(ctx, `UPDATE sites SET deleted_at=now() WHERE id=$1::uuid`, siteA); err != nil {
		t.Fatalf("soft-delete accepted site: %v", err)
	}
	replayInput := active
	replayInput.SiteID = "not-a-uuid"
	replay, err := store.InsertEvent(ctx, replayInput)
	if err != nil || replay.Inserted || replay.ID != activeResult.ID || replay.SiteID != siteA {
		t.Fatalf("historical site replay=(%+v,%v), want frozen %+v", replay, err, activeResult)
	}

	// 首写已锁定 Site 后，owner 软删除须等 Event 提交；用 events 表锁制造可观察窗口。
	lockerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(lockerPool)
	insertPool := openServiceIntegrationPool(t, ctx, workerIntegrationService, "auto")
	ownerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(ownerPool)
	observerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(observerPool)
	if _, err := insertPool.Exec(ctx, `SET application_name='sentineledr-m4193-insert'`); err != nil {
		t.Fatalf("set insert application name: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `SET application_name='sentineledr-m4193-owner'`); err != nil {
		t.Fatalf("set owner application name: %v", err)
	}
	var insertPID, ownerPID int
	if err := insertPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&insertPID); err != nil {
		t.Fatalf("read insert pid: %v", err)
	}
	if err := ownerPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatalf("read owner pid: %v", err)
	}
	locker, err := lockerPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin events locker: %v", err)
	}
	defer func() { _ = locker.Rollback(context.Background()) }()
	if _, err := locker.Exec(ctx, `LOCK TABLE events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock events: %v", err)
	}
	type siteEventResult struct {
		result EventWriteResult
		err    error
	}
	raced := base
	raced.AgentSeq = 10
	raced.TraceKey = "m4193-race"
	raced.SiteID = siteRace
	raced.SiteMatchKind = EventSiteMatchID
	eventCh := make(chan siteEventResult, 1)
	go func() {
		result, insertErr := NewWithPool(insertPool, nil).InsertEvent(ctx, raced)
		eventCh <- siteEventResult{result: result, err: insertErr}
	}()
	waitForIntegrationLock(t, ctx, observerPool, insertPID, "%INSERT INTO events%")
	ownerCh := make(chan error, 1)
	go func() {
		_, updateErr := ownerPool.Exec(ctx, `UPDATE sites SET deleted_at=now() WHERE id=$1::uuid`, siteRace)
		ownerCh <- updateErr
	}()
	waitForIntegrationLock(t, ctx, observerPool, ownerPID, "%UPDATE sites SET deleted_at%")
	if err := locker.Commit(ctx); err != nil {
		t.Fatalf("release events locker: %v", err)
	}
	select {
	case got := <-eventCh:
		if got.err != nil || !got.result.Inserted || got.result.SiteID != siteRace {
			t.Fatalf("locked site InsertEvent=%+v", got)
		}
	case <-ctx.Done():
		t.Fatal("locked site InsertEvent did not finish")
	}
	select {
	case err := <-ownerCh:
		if err != nil {
			t.Fatalf("site delete after Event commit: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("site delete did not finish")
	}
}

// TestInsertEventSiteMatchProofIntegration 证明同一 Site 身份仍活跃时，首次写入也必须
// 重新验证 resolver 实际使用的 doc_root/domain；显式 UUID 与已提交重放不依赖这些
// 可变元数据。失败事务可由 Processor 以 NULL Site 使用同一 seq 安全补偿。
func TestInsertEventSiteMatchProofIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgID    = "f1950000-0000-4000-8000-000000000001"
		serverID = "f1950000-0000-4000-8000-000000000002"
		agentID  = "f1950000-0000-4000-8000-000000000003"
		siteID   = "f1950000-0000-4000-8000-000000000004"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM event_ingest_keys WHERE agent_id=$1::uuid`, agentID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM events WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM sites WHERE id=$1::uuid`, siteID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM agents WHERE id=$1::uuid`, agentID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id=$1::uuid`, serverID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()

	if _, err := raw.Exec(ctx, `INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.195 site proof')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4195','online')`,
		serverID, orgID,
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO agents (id,server_id,org_id,version,status)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'m4195','online')`, agentID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO sites (id,server_id,org_id,domain,doc_root)
		 VALUES ($1::uuid,$2::uuid,$3::uuid,'Old.Example','/www/original')`, siteID, serverID, orgID,
	); err != nil {
		t.Fatalf("insert site: %v", err)
	}

	base := EventRow{
		AgentID: agentID, OrgID: orgID, ServerID: serverID,
		Type: "process", SiteID: siteID, Data: map[string]any{"bounded": true},
	}
	pathFirst := base
	pathFirst.AgentSeq = 1
	pathFirst.TraceKey = "m4195-path-first"
	pathFirst.SiteMatchKind = EventSiteMatchPath
	pathFirst.SiteMatchValue = "/www/original"
	first, err := store.InsertEvent(ctx, pathFirst)
	if err != nil || !first.Inserted || first.SiteID != siteID {
		t.Fatalf("initial path proof=(%+v,%v)", first, err)
	}

	if _, err := raw.Exec(ctx,
		`UPDATE sites SET doc_root='/www/moved',domain='New.Example' WHERE id=$1::uuid`, siteID,
	); err != nil {
		t.Fatalf("change site metadata: %v", err)
	}
	stalePath := base
	stalePath.AgentSeq = 2
	stalePath.TraceKey = "m4195-stale-path"
	stalePath.SiteMatchKind = EventSiteMatchPath
	stalePath.SiteMatchValue = "/www/original"
	if result, err := store.InsertEvent(ctx, stalePath); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventSiteLineage) {
		t.Fatalf("stale path proof=(%+v,%v)", result, err)
	}
	var staleKeys int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM event_ingest_keys WHERE agent_id=$1::uuid AND agent_seq=2`, agentID,
	).Scan(&staleKeys); err != nil || staleKeys != 0 {
		t.Fatalf("stale path key count=(%d,%v), want zero", staleKeys, err)
	}

	downgraded := stalePath
	downgraded.TraceKey = "m4195-downgraded"
	downgraded.SiteID = ""
	downgraded.SiteMatchKind = EventSiteMatchNone
	downgraded.SiteMatchValue = ""
	downgradedResult, err := store.InsertEvent(ctx, downgraded)
	if err != nil || !downgradedResult.Inserted || downgradedResult.SiteID != "" {
		t.Fatalf("NULL retry=(%+v,%v)", downgradedResult, err)
	}

	currentPath := base
	currentPath.AgentSeq = 3
	currentPath.TraceKey = "m4195-current-path"
	currentPath.SiteMatchKind = EventSiteMatchPath
	currentPath.SiteMatchValue = "/www/moved"
	if result, err := store.InsertEvent(ctx, currentPath); err != nil || !result.Inserted || result.SiteID != siteID {
		t.Fatalf("current path proof=(%+v,%v)", result, err)
	}

	domain := base
	domain.AgentSeq = 4
	domain.TraceKey = "m4195-domain"
	domain.SiteMatchKind = EventSiteMatchDomain
	domain.SiteMatchValue = "old.example"
	if result, err := store.InsertEvent(ctx, domain); result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventSiteLineage) {
		t.Fatalf("stale domain proof=(%+v,%v)", result, err)
	}
	domain.SiteMatchValue = "new.example"
	if result, err := store.InsertEvent(ctx, domain); err != nil || !result.Inserted || result.SiteID != siteID {
		t.Fatalf("case-compatible domain proof=(%+v,%v)", result, err)
	}

	explicit := base
	explicit.AgentSeq = 5
	explicit.TraceKey = "m4195-explicit"
	explicit.SiteMatchKind = EventSiteMatchID
	if result, err := store.InsertEvent(ctx, explicit); err != nil || !result.Inserted || result.SiteID != siteID {
		t.Fatalf("explicit ID proof=(%+v,%v)", result, err)
	}

	// 重放在 claim 冲突后读取首次冻结事实；当前候选及证明即使畸形也不得覆盖它。
	replayInput := pathFirst
	replayInput.SiteID = "not-a-uuid"
	replayInput.SiteMatchKind = EventSiteMatchKind(255)
	replayInput.SiteMatchValue = strings.Repeat("x", MaxSiteDocRootBytes+1)
	replay, err := store.InsertEvent(ctx, replayInput)
	if err != nil || replay.Inserted || replay.ID != first.ID || replay.SiteID != siteID {
		t.Fatalf("historical proof replay=(%+v,%v), want frozen %+v", replay, err, first)
	}
}

// TestReplaceVulnerabilitySiteProofIntegration 用真实 PostgreSQL 证明 CMS 漏洞事实的
// Site 只是可选富化：当前 doc_root 精确命中时保留；过期/缺失归属在同一完整快照
// 事务中降级为 NULL，但漏洞仍重开，未再出现的旧事实仍按 complete 语义关闭。
func TestReplaceVulnerabilitySiteProofIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgID       = "f1960000-0000-4000-8000-000000000001"
		serverID    = "f1960000-0000-4000-8000-000000000002"
		validSiteID = "f1960000-0000-4000-8000-000000000003"
		staleSiteID = "f1960000-0000-4000-8000-000000000004"
		source      = "osv-cms:wordpress-core"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM sites WHERE server_id=$1::uuid`, serverID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id=$1::uuid`, serverID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'M4.196 vulnerability site proof')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status) VALUES ($1::uuid,$2::uuid,'m4196','online')`, serverID, orgID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO sites(id,server_id,org_id,domain,doc_root) VALUES
		($1::uuid,$3::uuid,$4::uuid,'valid.example','/www/valid'),
		($2::uuid,$3::uuid,$4::uuid,'moved.example','/www/moved')`, validSiteID, staleSiteID, serverID, orgID); err != nil {
		t.Fatalf("insert sites: %v", err)
	}
	if _, err := raw.Exec(ctx, `INSERT INTO vulnerabilities
		(org_id,server_id,source,advisory_id,category,component,instance_key,severity,detail,fixed,last_seen_at)
		VALUES ($1::uuid,$2::uuid,$3,'WP-OLD','web','wordpress','/www/old','high','{}',FALSE,now())`, orgID, serverID, source); err != nil {
		t.Fatalf("insert old vulnerability: %v", err)
	}

	result, err := store.ReplaceVulnerabilities(ctx, orgID, serverID, source, true, []VulnerabilityFactInput{
		{AdvisoryID: "WP-VALID", Category: "web", Component: "wordpress", InstanceKey: "/www/valid/plugin", SiteID: validSiteID, SiteDocRootProof: "/www/valid", Version: "1", Severity: "high"},
		{AdvisoryID: "WP-STALE", Category: "web", Component: "wordpress", InstanceKey: "/www/stale", SiteID: staleSiteID, SiteDocRootProof: "/www/stale", Version: "1", Severity: "high"},
	})
	if err != nil || !result.SiteLineageDowngraded {
		t.Fatalf("ReplaceVulnerabilities=(%+v,%v)", result, err)
	}
	var validSite, staleSite string
	var oldFixed bool
	if err := raw.QueryRow(ctx, `SELECT COALESCE(site_id::text,'') FROM vulnerabilities
		WHERE org_id=$1::uuid AND advisory_id='WP-VALID'`, orgID).Scan(&validSite); err != nil {
		t.Fatalf("read valid site: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT COALESCE(site_id::text,'') FROM vulnerabilities
		WHERE org_id=$1::uuid AND advisory_id='WP-STALE'`, orgID).Scan(&staleSite); err != nil {
		t.Fatalf("read stale site: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT fixed FROM vulnerabilities
		WHERE org_id=$1::uuid AND advisory_id='WP-OLD'`, orgID).Scan(&oldFixed); err != nil {
		t.Fatalf("read old state: %v", err)
	}
	if validSite != validSiteID || staleSite != "" || !oldFixed {
		t.Fatalf("valid=%q stale=%q oldFixed=%v", validSite, staleSite, oldFixed)
	}
}

// TestReplaceVulnerabilityParentLineageIntegration 用真实 PostgreSQL 证明漏洞快照
// 不能以 org A 关闭或写入 org B 父 Server 的事实。父 Server 是强制谱系；与可选
// Site proof 不同，缺失或跨组织必须回滚并保留 PEL。吊销/软删除状态刻意不参与，
// 以保持吊销前已接受 inventory backlog 的完成语义。
func TestReplaceVulnerabilityParentLineageIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgA      = "f2010000-0000-4000-8000-000000000001"
		orgB      = "f2010000-0000-4000-8000-000000000002"
		serverB   = "f2010000-0000-4000-8000-000000000003"
		source    = "osv-m4201"
		oldID     = "M4201-OLD"
		invalidID = "M4201-CROSS"
		validID   = "M4201-VALID"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM vulnerabilities WHERE org_id IN ($1::uuid,$2::uuid)`, orgA, orgB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id=$1::uuid`, serverB)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`, orgA, orgB)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES
		 ($1::uuid,'M4.201 vulnerability lineage A'),
		 ($2::uuid,'M4.201 vulnerability lineage B')`, orgA, orgB,
	); err != nil {
		t.Fatalf("insert organizations: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status)
		 VALUES ($1::uuid,$2::uuid,'m4201-b','online')`, serverB, orgB,
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	// 当前 schema 刻意没有 vulnerabilities(server_id,org_id) 复合 FK，因此先构造
	// 一条历史/owner 异常事实，证明失败的完整快照不会把它误关闭。
	if _, err := raw.Exec(ctx,
		`INSERT INTO vulnerabilities
		 (org_id,server_id,source,advisory_id,category,component,instance_key,severity,detail,fixed,last_seen_at)
		 VALUES ($1::uuid,$2::uuid,$3,$4,'system','legacy','','high','{}',FALSE,now())`,
		orgA, serverB, source, oldID,
	); err != nil {
		t.Fatalf("insert cross-lineage historical fact: %v", err)
	}

	result, err := store.ReplaceVulnerabilities(ctx, orgA, serverB, source, true, []VulnerabilityFactInput{{
		AdvisoryID: invalidID, Component: "openssl", Version: "1", Severity: "high",
	}})
	if result != (VulnerabilityReplaceResult{}) || !errors.Is(err, ErrInvalidVulnerabilityLineage) {
		t.Fatalf("cross-lineage ReplaceVulnerabilities=(%+v,%v)", result, err)
	}
	var oldFixed bool
	var invalidCount int
	if err := raw.QueryRow(ctx,
		`SELECT fixed FROM vulnerabilities
		 WHERE org_id=$1::uuid AND server_id=$2::uuid AND advisory_id=$3`, orgA, serverB, oldID,
	).Scan(&oldFixed); err != nil {
		t.Fatalf("read historical fact: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities
		 WHERE org_id=$1::uuid AND server_id=$2::uuid AND advisory_id=$3`, orgA, serverB, invalidID,
	).Scan(&invalidCount); err != nil {
		t.Fatalf("count invalid fact: %v", err)
	}
	if oldFixed || invalidCount != 0 {
		t.Fatalf("cross-lineage side effects oldFixed=%v invalidCount=%d", oldFixed, invalidCount)
	}

	// 同组织的 revoked+soft-deleted Server 仍承载吊销前已接受的 backlog；本轮只
	// 证明租户谱系，不把授权状态混入补偿完成条件。
	if _, err := raw.Exec(ctx,
		`UPDATE servers SET status='revoked',deleted_at=now() WHERE id=$1::uuid`, serverB,
	); err != nil {
		t.Fatalf("revoke and soft-delete server: %v", err)
	}
	// M4.501a：改用全新 Worker 槽会话（原以 owner SET ROLE 近似 capability）。
	result, err = openServiceIntegrationStore(t, ctx, workerIntegrationService).ReplaceVulnerabilities(ctx, orgB, serverB, source, false, []VulnerabilityFactInput{{
		AdvisoryID: validID, Component: "openssl", Version: "1", Severity: "high",
	}})
	if err != nil || result != (VulnerabilityReplaceResult{}) {
		t.Fatalf("accepted backlog ReplaceVulnerabilities=(%+v,%v)", result, err)
	}
	var validCount int
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities
		 WHERE org_id=$1::uuid AND server_id=$2::uuid AND advisory_id=$3`, orgB, serverB, validID,
	).Scan(&validCount); err != nil || validCount != 1 {
		t.Fatalf("valid backlog fact count=%d err=%v", validCount, err)
	}

	// 在 vulnerabilities 表上制造一个可观察的后续阻塞点：Replace 已取得父
	// Server 行锁后会等待 INSERT；此时 owner 换绑 org 必须继续等待，直到快照按
	// 原组织提交。否则“检查后换绑、随后写入”的竞态仍会穿过边界。
	lockerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(lockerPool)
	replacePool := openServiceIntegrationPool(t, ctx, workerIntegrationService, "auto")
	ownerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(ownerPool)
	observerPool := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(observerPool)
	if _, err := replacePool.Exec(ctx, `SET application_name='sentineledr-m4201-replace'`); err != nil {
		t.Fatalf("set replace application name: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `SET application_name='sentineledr-m4201-owner'`); err != nil {
		t.Fatalf("set owner application name: %v", err)
	}
	var replacePID, ownerPID int
	if err := replacePool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&replacePID); err != nil {
		t.Fatalf("read replace pid: %v", err)
	}
	if err := ownerPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&ownerPID); err != nil {
		t.Fatalf("read owner pid: %v", err)
	}
	locker, err := lockerPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin vulnerability-table locker: %v", err)
	}
	defer func() { _ = locker.Rollback(context.Background()) }()
	if _, err := locker.Exec(ctx, `LOCK TABLE vulnerabilities IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock vulnerabilities: %v", err)
	}
	type vulnerabilityResult struct {
		result VulnerabilityReplaceResult
		err    error
	}
	replaceCh := make(chan vulnerabilityResult, 1)
	go func() {
		result, replaceErr := NewWithPool(replacePool, nil).ReplaceVulnerabilities(
			ctx, orgB, serverB, source+"-race", false,
			[]VulnerabilityFactInput{{AdvisoryID: "M4201-RACE", Component: "openssl", Version: "1", Severity: "high"}},
		)
		replaceCh <- vulnerabilityResult{result: result, err: replaceErr}
	}()
	waitForIntegrationLock(t, ctx, observerPool, replacePID, "%INSERT INTO vulnerabilities%")

	ownerCh := make(chan error, 1)
	go func() {
		_, updateErr := ownerPool.Exec(ctx,
			`UPDATE servers SET org_id=$2::uuid WHERE id=$1::uuid`, serverB, orgA,
		)
		ownerCh <- updateErr
	}()
	waitForIntegrationLock(t, ctx, observerPool, ownerPID, "%UPDATE servers SET org_id%")
	if err := locker.Commit(ctx); err != nil {
		t.Fatalf("release vulnerability-table locker: %v", err)
	}
	select {
	case got := <-replaceCh:
		if got.err != nil || got.result != (VulnerabilityReplaceResult{}) {
			t.Fatalf("locked ReplaceVulnerabilities=%+v", got)
		}
	case <-ctx.Done():
		t.Fatal("locked ReplaceVulnerabilities did not finish")
	}
	select {
	case err := <-ownerCh:
		if err != nil {
			t.Fatalf("owner remap after vulnerability commit: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("owner remap did not finish")
	}
	var raceOrg, currentServerOrg string
	if err := raw.QueryRow(ctx,
		`SELECT org_id::text FROM vulnerabilities
		 WHERE server_id=$1::uuid AND source=$2 AND advisory_id='M4201-RACE'`, serverB, source+"-race",
	).Scan(&raceOrg); err != nil {
		t.Fatalf("read raced vulnerability: %v", err)
	}
	if err := raw.QueryRow(ctx, `SELECT org_id::text FROM servers WHERE id=$1::uuid`, serverB).Scan(&currentServerOrg); err != nil {
		t.Fatalf("read remapped server: %v", err)
	}
	if raceOrg != orgB || currentServerOrg != orgA {
		t.Fatalf("raced lineage fact/server=%q/%q want %q/%q", raceOrg, currentServerOrg, orgB, orgA)
	}
}

// TestReplaceVulnerabilityDuplicateIdentityIntegration 用真实 PostgreSQL 数据状态
// 证明同一完整快照内的稳定身份重复会在 Begin 前失败：complete=true 不能先关闭
// 旧活动事实，也不能依赖 ON CONFLICT 的输入顺序写入 last-wins 结果。
func TestReplaceVulnerabilityDuplicateIdentityIntegration(t *testing.T) {
	rawURL := os.Getenv("TEST_DATABASE_URL")
	if rawURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := openRuntimeIntegrationPool(t, ctx, rawURL)
	defer ClosePool(raw)
	store := openServiceIntegrationStore(t, ctx, workerIntegrationService)

	const (
		orgID    = "f2020000-0000-4000-8000-000000000001"
		serverID = "f2020000-0000-4000-8000-000000000002"
		source   = "osv-m4202"
	)
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM vulnerabilities WHERE org_id=$1::uuid`, orgID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM servers WHERE id=$1::uuid`, serverID)
		_, _ = raw.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}()
	if _, err := raw.Exec(ctx,
		`INSERT INTO organizations (id,name) VALUES ($1::uuid,'M4.202 duplicate identity')`, orgID,
	); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO servers (id,org_id,hostname,status)
		 VALUES ($1::uuid,$2::uuid,'m4202','online')`, serverID, orgID,
	); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := raw.Exec(ctx,
		`INSERT INTO vulnerabilities
		 (org_id,server_id,source,advisory_id,category,component,instance_key,severity,detail,fixed,last_seen_at)
		 VALUES ($1::uuid,$2::uuid,$3,'M4202-OLD','system','legacy','','high','{}',FALSE,now())`,
		orgID, serverID, source,
	); err != nil {
		t.Fatalf("insert old vulnerability: %v", err)
	}
	first := VulnerabilityFactInput{
		Source: source, AdvisoryID: "M4202-DUP", Component: "openssl", Version: "1", Severity: "high",
		Summary: "first",
	}
	second := first
	second.Version = "2"
	second.Severity = "critical"
	second.Summary = "second"
	result, err := store.ReplaceVulnerabilities(
		ctx, orgID, serverID, source, true, []VulnerabilityFactInput{first, second},
	)
	if result != (VulnerabilityReplaceResult{}) || !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("duplicate ReplaceVulnerabilities=(%+v,%v)", result, err)
	}
	var oldFixed bool
	var duplicateCount int
	if err := raw.QueryRow(ctx,
		`SELECT fixed FROM vulnerabilities
		 WHERE org_id=$1::uuid AND server_id=$2::uuid AND advisory_id='M4202-OLD'`, orgID, serverID,
	).Scan(&oldFixed); err != nil {
		t.Fatalf("read old vulnerability: %v", err)
	}
	if err := raw.QueryRow(ctx,
		`SELECT count(*) FROM vulnerabilities
		 WHERE org_id=$1::uuid AND server_id=$2::uuid AND advisory_id='M4202-DUP'`, orgID, serverID,
	).Scan(&duplicateCount); err != nil {
		t.Fatalf("count duplicate vulnerability: %v", err)
	}
	if oldFixed || duplicateCount != 0 {
		t.Fatalf("duplicate side effects oldFixed=%v duplicateCount=%d", oldFixed, duplicateCount)
	}
}

func waitForIntegrationLock(t *testing.T, ctx context.Context, pool *pgxpool.Pool, pid int, queryPattern string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var blocked bool
		if err := pool.QueryRow(ctx,
			`SELECT EXISTS (
			   SELECT 1 FROM pg_stat_activity
			    WHERE pid=$1 AND wait_event_type='Lock' AND query LIKE $2
			 )`, pid, queryPattern,
		).Scan(&blocked); err != nil {
			t.Fatalf("observe blocked integration query: %v", err)
		}
		if blocked {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("backend %d did not block on query pattern %q", pid, queryPattern)
}

// cleanupFindingCollaborationOrg 按当前外键依赖逆序删除 Finding 协作夹具：通知同时
// 引用审计、Finding 与收件人，必须最先删除；审计行本身无外键，仍按组织一并删除以免
// 残留。只供隔离测试库使用，单条失败静默，由下一次建夹具前的清理兜底。
func cleanupFindingCollaborationOrg(ctx context.Context, pool *pgxpool.Pool, orgID string) {
	for _, statement := range []string{
		`DELETE FROM user_notifications WHERE org_id=$1::uuid`,
		`DELETE FROM audit_logs WHERE org_id=$1::uuid`,
		`DELETE FROM findings WHERE org_id=$1::uuid`,
		`DELETE FROM users WHERE org_id=$1::uuid`,
		`DELETE FROM organizations WHERE id=$1::uuid`,
	} {
		_, _ = pool.Exec(ctx, statement, orgID)
	}
}

func openRuntimeIntegrationPool(t *testing.T, ctx context.Context, rawURL string) *pgxpool.Pool {
	t.Helper()
	cfg, err := normalizePostgresConfig(rawURL, PostgresDialConfig{
		AllowPlaintext: os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		t.Fatalf("normalize test postgres config: %v", err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open runtime test pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping runtime test pool: %v", err)
	}
	return pool
}

func assertRuntimePoolHealthy(t *testing.T, pool storePool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var one int
	if err := pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("runtime pool health=(%d,%v)", one, err)
	}
}
