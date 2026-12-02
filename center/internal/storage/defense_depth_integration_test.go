//go:build postgresintegration

package storage

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/auth"
)

// M4.487a 三项纵深防御小修的真实 PostgreSQL 证明。夹具由 owner 写入，被测 Store 一律
// 经部署的 API LOGIN 槽执行，从而同时证明 SQL 语义与列/表级 ACL；pgxmock 无法证伪二者。

func openDefenseDepthPools(t *testing.T, ctx context.Context) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	t.Cleanup(func() { ClosePool(owner) })
	apiPool := openRuntimeIntegrationPool(t, ctx, apiURL)
	t.Cleanup(func() { ClosePool(apiPool) })
	var currentRole string
	if err := apiPool.QueryRow(ctx, `SELECT current_user`).Scan(&currentRole); err != nil ||
		currentRole != "sentineledr-api" {
		t.Fatalf("API pool current_user=%q err=%v, want sentineledr-api capability", currentRole, err)
	}
	return owner, apiPool
}

// TestAlertPolicyActorRoleIntegration 证明 D-06：策略写入存储层复检 owner/admin。
// analyst/viewer 即使绕过路由守卫直达 Store，也只能得到固定未授权且零写入、零审计。
func TestAlertPolicyActorRoleIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, apiPool := openDefenseDepthPools(t, ctx)
	store := NewWithPool(apiPool, nil)

	const (
		orgID     = "48700000-0000-4000-8000-000000000001"
		ownerID   = "48700000-0000-4000-8000-000000000011"
		adminID   = "48700000-0000-4000-8000-000000000012"
		analystID = "48700000-0000-4000-8000-000000000013"
		viewerID  = "48700000-0000-4000-8000-000000000014"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM alert_channels WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4487a-policy')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	for _, user := range []struct{ id, name, role string }{
		{ownerID, "m4487a-owner", "owner"},
		{adminID, "m4487a-admin", "admin"},
		{analystID, "m4487a-analyst", "analyst"},
		{viewerID, "m4487a-viewer", "viewer"},
	} {
		if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5::user_role_t,TRUE)`,
			user.id, orgID, user.name, validUserWriteHash, user.role); err != nil {
			t.Fatalf("seed %s: %v", user.role, err)
		}
	}
	facts := func() (policies, audits int, version int64) {
		t.Helper()
		if err := owner.QueryRow(ctx, `SELECT
			  (SELECT count(*) FROM alert_channels WHERE org_id=$1::uuid),
			  (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid),
			  COALESCE((SELECT max(version) FROM alert_channels WHERE org_id=$1::uuid),0)`, orgID).
			Scan(&policies, &audits, &version); err != nil {
			t.Fatalf("read policy facts: %v", err)
		}
		return policies, audits, version
	}
	input := AlertChannelPolicyInput{Name: "SOC", Kind: AlertChannelTelegram, MinSeverity: "high", Enabled: true}

	for _, actor := range []string{analystID, viewerID} {
		if got, err := store.UpsertAlertChannelPolicy(ctx, orgID, actor, input); !errors.Is(err, ErrAlertChannelPolicyActorUnauthorized) ||
			got != (AlertChannelPolicy{}) {
			t.Fatalf("non-admin create actor=%s got=%+v err=%v", actor, got, err)
		}
	}
	if policies, audits, _ := facts(); policies != 0 || audits != 0 {
		t.Fatalf("non-admin create left policies=%d audits=%d", policies, audits)
	}

	created, err := store.UpsertAlertChannelPolicy(ctx, orgID, adminID, input)
	if err != nil || created.Version != 1 {
		t.Fatalf("admin create=%+v err=%v", created, err)
	}
	update := input
	update.MinSeverity, update.ExpectedVersion = "critical", created.Version
	updated, err := store.UpsertAlertChannelPolicy(ctx, orgID, ownerID, update)
	if err != nil || updated.Version != 2 || updated.MinSeverity != "critical" {
		t.Fatalf("owner update=%+v err=%v", updated, err)
	}

	update.MinSeverity, update.ExpectedVersion = "low", updated.Version
	for _, actor := range []string{analystID, viewerID} {
		if got, err := store.UpsertAlertChannelPolicy(ctx, orgID, actor, update); !errors.Is(err, ErrAlertChannelPolicyActorUnauthorized) ||
			got != (AlertChannelPolicy{}) {
			t.Fatalf("non-admin update actor=%s got=%+v err=%v", actor, got, err)
		}
	}
	// 路由守卫之后才被降级的管理员同样必须在存储事务内被拒绝。
	if _, err := owner.Exec(ctx, `UPDATE users SET role='analyst' WHERE id=$1::uuid`, adminID); err != nil {
		t.Fatalf("demote admin: %v", err)
	}
	if got, err := store.UpsertAlertChannelPolicy(ctx, orgID, adminID, update); !errors.Is(err, ErrAlertChannelPolicyActorUnauthorized) ||
		got != (AlertChannelPolicy{}) {
		t.Fatalf("demoted admin update got=%+v err=%v", got, err)
	}
	if policies, audits, version := facts(); policies != 1 || audits != 2 || version != 2 {
		t.Fatalf("rejected updates changed facts policies=%d audits=%d version=%d", policies, audits, version)
	}
}

// TestChainTimelineTenantPredicateIntegration 证明 D-13：时间线 SQL 自身带链头组织谓词。
// 同组织结果与修复前完全一致；直接以他组织执行生产查询也只能得到空集，不依赖链头前置查询。
func TestChainTimelineTenantPredicateIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, apiPool := openDefenseDepthPools(t, ctx)
	store := NewWithPool(apiPool, nil)

	const (
		orgID    = "48700000-0000-4000-8000-000000000101"
		otherOrg = "48700000-0000-4000-8000-000000000102"
		serverID = "48700000-0000-4000-8000-000000000103"
		chainID  = "48700000-0000-4000-8000-000000000104"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM attack_chains WHERE id=$1::uuid`, chainID)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := owner.Exec(ctx, `INSERT INTO attack_chains
		(id,org_id,server_id,src_ip,title,stage,total_score,severity,status,started_at,last_at)
		VALUES ($1::uuid,$2::uuid,$3::uuid,'45.9.148.99','m4487a chain','execution',90,'high','open',now(),now())`,
		chainID, orgID, serverID); err != nil {
		t.Fatalf("seed chain: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO attack_chain_events
		(chain_id,seq,occurred_at,tactic,action,description,entity_before,entity_after)
		VALUES ($1::uuid,1,now(),'initial_access','upload','first','{"file":"/a.php"}'::jsonb,'{}'::jsonb),
		       ($1::uuid,2,now(),'execution','run','second','{}'::jsonb,'{"pid":"1"}'::jsonb)`, chainID); err != nil {
		t.Fatalf("seed chain events: %v", err)
	}

	detail, err := store.GetChain(ctx, orgID, chainID)
	if err != nil || detail.ID != chainID || detail.EventCount != 2 || len(detail.Timeline) != 2 ||
		detail.Timeline[0].Seq != 1 || detail.Timeline[1].Seq != 2 ||
		detail.Timeline[0].EntityBefore["file"] != "/a.php" || detail.Timeline[1].EntityAfter["pid"] != "1" {
		t.Fatalf("same-org detail=%+v err=%v", detail, err)
	}
	if got, err := store.GetChain(ctx, otherOrg, chainID); !errors.Is(err, ErrNotFound) || got.Timeline != nil {
		t.Fatalf("cross-org detail=%+v err=%v, want ErrNotFound", got, err)
	}

	timelineRows := func(org string) int {
		t.Helper()
		rows, err := apiPool.Query(ctx, chainTimelineQuery, chainID, MaxChainStageBytes, MaxChainActionBytes,
			MaxChainDescriptionBytes, MaxChainEntitiesJSONBytes, MaxChainTimelineEvents+1, org)
		if err != nil {
			t.Fatalf("timeline query org=%s: %v", org, err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			count++
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("timeline rows org=%s: %v", org, err)
		}
		return count
	}
	if got := timelineRows(orgID); got != 2 {
		t.Fatalf("same-org timeline rows=%d, want 2", got)
	}
	if got := timelineRows(otherOrg); got != 0 {
		t.Fatalf("cross-org timeline rows=%d, want 0 (tenant predicate missing)", got)
	}
}

// TestListOwnSessionsHidesStaleAuthorizationVersionIntegration 证明会话清单只展示
// 与 VerifySession 同一版本条件下仍有效的槽位：改密或撤销全部会话后旧槽不再列出，
// 新登录会话（当前会话）照常列出，撤销其它会话的语义保持不变。
func TestListOwnSessionsHidesStaleAuthorizationVersionIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, apiPool := openDefenseDepthPools(t, ctx)
	store := NewWithPool(apiPool, nil)

	const (
		orgID   = "48700000-0000-4000-8000-000000000201"
		userID  = "48700000-0000-4000-8000-000000000202"
		staleA  = "48700000-0000-4000-8000-000000000211"
		staleB  = "48700000-0000-4000-8000-000000000212"
		afterPW = "48700000-0000-4000-8000-000000000213"
		current = "48700000-0000-4000-8000-000000000214"
		other   = "48700000-0000-4000-8000-000000000215"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM audit_logs WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM user_login_history WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(c, `DELETE FROM user_sessions WHERE user_id=$1::uuid`, userID)
		_, _ = owner.Exec(c, `DELETE FROM users WHERE id=$1::uuid`, userID)
		_, _ = owner.Exec(c, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4487a-sessions')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'m4487a-session-user',$3,'viewer',TRUE)`, userID, orgID, validUserWriteHash); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	login := func(sessionID string, authVersion int64) AccountSession {
		t.Helper()
		result, err := store.CreateLoginSession(ctx, LoginSessionInput{
			LoginHistoryInput: LoginHistoryInput{OrgID: orgID, UserID: userID, ExpectedAuthVersion: authVersion,
				Method: LoginMethodPassword, SessionKind: LoginSessionFull},
			SessionID: sessionID, AccessTTL: 15 * time.Minute,
		})
		if err != nil {
			t.Fatalf("login %s at auth_version %d: %v", sessionID, authVersion, err)
		}
		return result.Session
	}
	listed := func() []string {
		t.Helper()
		values, err := store.ListOwnSessions(ctx, orgID, userID, MaxAccountSessionLimit)
		if err != nil {
			t.Fatalf("list own sessions: %v", err)
		}
		ids := make([]string, len(values))
		for index, value := range values {
			ids[index] = value.ID
		}
		return ids
	}
	verify := func(session AccountSession, authVersion int64) error {
		t.Helper()
		return store.VerifySession(ctx, auth.SessionIdentity{UserID: userID, OrgID: orgID, Role: "viewer",
			AuthVersion: authVersion, SessionID: session.ID, IssuedAt: session.CreatedAt.UTC(),
			NotBefore: session.CreatedAt.UTC(), ExpiresAt: session.ExpiresAt.UTC()})
	}
	unrevokedRows := func() int {
		t.Helper()
		var count int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM user_sessions
			WHERE user_id=$1::uuid AND revoked_at IS NULL AND COALESCE(refresh_expires_at,expires_at)>now()`,
			userID).Scan(&count); err != nil {
			t.Fatalf("count unrevoked sessions: %v", err)
		}
		return count
	}
	same := func(got []string, want ...string) bool {
		return strings.Join(got, ",") == strings.Join(want, ",")
	}

	sessionA := login(staleA, 1)
	login(staleB, 1)
	if got := listed(); !same(got, staleB, staleA) {
		t.Fatalf("initial sessions=%v", got)
	}

	// 改密由触发器推进 auth_version 1→2：旧槽位在鉴权侧失效，清单同步隐藏。
	secondHash := strings.Replace(validUserWriteHash, "t=1", "t=2", 1)
	if err := store.ChangeOwnPassword(ctx, orgID, userID, validUserWriteHash, secondHash); err != nil {
		t.Fatalf("change own password: %v", err)
	}
	if err := verify(sessionA, 1); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("stale session verify err=%v, want ErrSessionInvalid", err)
	}
	if got := listed(); len(got) != 0 {
		t.Fatalf("sessions after password change=%v, want none", got)
	}
	if got := unrevokedRows(); got != 2 {
		t.Fatalf("unrevoked stale rows=%d, want 2 (filter must hide, not delete)", got)
	}
	fresh := login(afterPW, 2)
	if err := verify(fresh, 2); err != nil {
		t.Fatalf("fresh session verify: %v", err)
	}
	if got := listed(); !same(got, afterPW) {
		t.Fatalf("sessions after re-login=%v, want only %s", got, afterPW)
	}

	// 撤销全部会话推进 session_generation 并使 auth_version 2→3，同理隐藏旧槽。
	if next, err := store.RevokeOwnSessions(ctx, orgID, userID, secondHash, 2); err != nil || next != 3 {
		t.Fatalf("revoke all own sessions next=%d err=%v", next, err)
	}
	if got := listed(); len(got) != 0 {
		t.Fatalf("sessions after revoke-all=%v, want none", got)
	}
	currentSession := login(current, 3)
	login(other, 3)
	if err := verify(currentSession, 3); err != nil {
		t.Fatalf("current session verify: %v", err)
	}
	if got := listed(); !same(got, other, current) {
		t.Fatalf("sessions before revoke-others=%v", got)
	}
	if err := store.RevokeOtherOwnSessions(ctx, orgID, userID, current); err != nil {
		t.Fatalf("revoke other own sessions: %v", err)
	}
	if got := listed(); !same(got, current) {
		t.Fatalf("sessions after revoke-others=%v, want only current %s", got, current)
	}
	if err := verify(currentSession, 3); err != nil {
		t.Fatalf("current session after revoke-others: %v", err)
	}
}
