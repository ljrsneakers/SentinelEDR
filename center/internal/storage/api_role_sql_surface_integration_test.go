//go:build postgresintegration

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sentineledr/center/internal/rules"
)

// M4.496a：API 进程可达 SQL 与 sentineledr-api capability 权限一致性的真实 LOGIN 槽回归。
//
// 既有集成用例多以 bootstrap owner 池执行被测 Store（owner 绕过全部 ACL），M4.491a 的
// RETURNING 42501 即因此长期未暴露。本文件只用 owner 写入夹具，被测 Store 一律经部署的
// API LOGIN 槽（认证后 SET ROLE 到 capability）执行，并要求每个调用得到其业务预期结果：
// 成功、或只有在 SQL 已真正执行后才可能出现的固定哨兵（例如无行→ErrNotFound）。
// 这样既覆盖动态拼接的 WHERE/ORDER/游标变体，也覆盖 EXPLAIN 无法发现的运行期检查
// （nextval、SECURITY DEFINER 内部逻辑、条件 UPDATE 实际命中）。任何 SQLSTATE 42 类
// （权限不足、对象/列不可见）都被单独报告，避免被 Store 的错误映射掩盖成业务哨兵。

const (
	m4496OrgID      = "f4960000-0000-4000-8000-000000000001"
	m4496OwnerID    = "f4960000-0000-4000-8000-000000000002"
	m4496AnalystID  = "f4960000-0000-4000-8000-000000000003"
	m4496TargetID   = "f4960000-0000-4000-8000-000000000004"
	m4496RefreshID  = "f4960000-0000-4000-8000-000000000005"
	m4496ServerA    = "f4960000-0000-4000-8000-000000000011"
	m4496ServerB    = "f4960000-0000-4000-8000-000000000012"
	m4496ServerC    = "f4960000-0000-4000-8000-000000000013"
	m4496AgentA     = "f4960000-0000-4000-8000-000000000021"
	m4496AgentB     = "f4960000-0000-4000-8000-000000000022"
	m4496AgentC     = "f4960000-0000-4000-8000-000000000023"
	m4496SiteID     = "f4960000-0000-4000-8000-000000000031"
	m4496FindingID  = "f4960000-0000-4000-8000-000000000041"
	m4496SessionID  = "f4960000-0000-4000-8000-000000000051"
	m4496RefreshSID = "f4960000-0000-4000-8000-000000000052"
	m4496CommentReq = "f4960000-0000-4000-8000-000000000061"
	m4496ReportReq  = "f4960000-0000-4000-8000-000000000071"
	m4496Installer  = "f4960000-0000-4000-8000-000000000081"
	m4496UnknownID  = "f4960000-0000-4000-8000-0000000000ff"
	m4496Hostname   = "m4496a-api-surface"
	m4496ReleaseID  = "m4496a-agent-release"
	m4496ConfigID   = "m4496a-agent-config"
	m4496MaintID    = "m4496a-maintenance-release"
)

// apiSQLPrivilegeError 只识别 SQLSTATE 42 类（含 42501 insufficient_privilege）。
func apiSQLPrivilegeError(err error) (string, bool) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "42") {
		return pgErr.Code, true
	}
	return "", false
}

func cleanupM4496APISurface(ctx context.Context, owner *pgxpool.Pool) {
	statements := []string{
		`DELETE FROM user_notifications WHERE org_id=$1::uuid`,
		`DELETE FROM finding_comments WHERE org_id=$1::uuid`,
		`DELETE FROM user_notification_preferences WHERE org_id=$1::uuid`,
		`DELETE FROM user_sessions WHERE org_id=$1::uuid`,
		`DELETE FROM user_login_history WHERE org_id=$1::uuid`,
		`DELETE FROM agent_installers WHERE org_id=$1::uuid`,
		`DELETE FROM api_tokens WHERE org_id=$1::uuid`,
		`DELETE FROM agent_config_jobs WHERE org_id=$1::uuid`,
		`DELETE FROM agent_maintenance_upgrade_jobs WHERE org_id=$1::uuid`,
		`DELETE FROM agent_upgrade_jobs WHERE org_id=$1::uuid`,
		`DELETE FROM agent_commands WHERE org_id=$1::uuid`,
		`DELETE FROM reports WHERE org_id=$1::uuid`,
		`DELETE FROM security_rules WHERE org_id=$1::uuid`,
		`DELETE FROM alert_channels WHERE org_id=$1::uuid`,
		`DELETE FROM audit_logs WHERE org_id=$1::uuid`,
		`DELETE FROM findings WHERE org_id=$1::uuid`,
		`DELETE FROM sites WHERE org_id=$1::uuid`,
		`DELETE FROM agents WHERE org_id=$1::uuid`,
		`DELETE FROM servers WHERE org_id=$1::uuid`,
		`DELETE FROM users WHERE org_id=$1::uuid`,
		`DELETE FROM organizations WHERE id=$1::uuid`,
	}
	for _, statement := range statements {
		_, _ = owner.Exec(ctx, statement, m4496OrgID)
	}
	_, _ = owner.Exec(ctx, `DELETE FROM agent_releases WHERE id=$1`, m4496ReleaseID)
	_, _ = owner.Exec(ctx, `DELETE FROM agent_config_bundles WHERE id=$1`, m4496ConfigID)
	_, _ = owner.Exec(ctx, `DELETE FROM agent_maintenance_releases WHERE id=$1`, m4496MaintID)
}

// TestAPIRoleSQLSurfaceIntegration 经真实 API LOGIN 槽执行 API 进程可达、但既有集成
// 用例从未经 API 槽执行过的 Store 方法，以及全部动态拼接 SQL 的分支变体。整套调用在
// 默认（前 5 次定制计划）与 force_generic_plan 两种会话下各跑一遍：带
// `$N IS NULL OR EXISTS(...)` 可选分支的语句在定制计划下会被常量折叠而跳过子查询表的
// 权限检查，"跑一次能过"不能证明权限正确（M4.497a）。
func TestAPIRoleSQLSurfaceIntegration(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	for _, mode := range []string{"auto", "force_generic_plan"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
			t.Cleanup(func() { ClosePool(owner) })
			apiPool := openPlanModeIntegrationPool(t, ctx, apiURL, mode, "sentineledr-api")
			runAPIRoleSQLSurface(t, ctx, owner, NewWithPool(apiPool, nil))
		})
	}
}

func runAPIRoleSQLSurface(t *testing.T, ctx context.Context, owner *pgxpool.Pool, store *Postgres) {
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		cleanupM4496APISurface(c, owner)
	}
	cleanup()
	t.Cleanup(cleanup)

	digest := func(label string) string {
		sum := sha256.Sum256([]byte("m4496a:" + label))
		return hex.EncodeToString(sum[:])
	}
	signature := strings.Repeat("A", 86)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4496a-api-surface')`, []any{m4496OrgID}},
		{`INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
		  ($1::uuid,$5::uuid,'m4496a-owner',$6,'owner',TRUE),
		  ($2::uuid,$5::uuid,'m4496a-analyst',$6,'analyst',TRUE),
		  ($3::uuid,$5::uuid,'m4496a-target',$6,'viewer',TRUE),
		  ($4::uuid,$5::uuid,'m4496a-refresh',$6,'viewer',TRUE)`,
			[]any{m4496OwnerID, m4496AnalystID, m4496TargetID, m4496RefreshID, m4496OrgID, validUserWriteHash}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES
		  ($1::uuid,$4::uuid,$5,'offline'),($2::uuid,$4::uuid,$5||'-b','offline'),($3::uuid,$4::uuid,$5||'-c','offline')`,
			[]any{m4496ServerA, m4496ServerB, m4496ServerC, m4496OrgID, m4496Hostname}},
		// Agent 夹具刻意为 offline，不影响全库离线扫描计数。
		{`INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version) VALUES
		  ($1::uuid,$4::uuid,$7::uuid,'offline',$8,'m4496a-v1'),
		  ($2::uuid,$5::uuid,$7::uuid,'offline',$9,'m4496a-v1'),
		  ($3::uuid,$6::uuid,$7::uuid,'offline',$10,'m4496a-v1')`,
			[]any{m4496AgentA, m4496AgentB, m4496AgentC, m4496ServerA, m4496ServerB, m4496ServerC, m4496OrgID,
				digest("cert-a"), digest("cert-b"), digest("cert-c")}},
		{`INSERT INTO sites(id,server_id,org_id,domain,doc_root) VALUES ($1::uuid,$2::uuid,$3::uuid,'m4496a.example','/www/m4496a')`,
			[]any{m4496SiteID, m4496ServerA, m4496OrgID}},
		{`INSERT INTO findings(id,org_id,server_id,type,title,score,confidence,severity,status) VALUES
		  ($1::uuid,$2::uuid,$3::uuid,'process','m4496a-api-surface',80,0.8,'high','open')`,
			[]any{m4496FindingID, m4496OrgID, m4496ServerA}},
		// refresh family 夹具直接写入，避免依赖并改写全局 refresh 密钥身份绑定。
		{`INSERT INTO user_sessions
		  (user_id,org_id,slot,id,generation,auth_version,session_kind,auth_method,created_at,expires_at,
		   refresh_generation,refresh_current_hash,refresh_expires_at,refresh_csrf_hash)
		  VALUES ($1::uuid,$2::uuid,1,$3::uuid,1,1,'full','password',
		   statement_timestamp()-interval '1 minute',statement_timestamp()+interval '15 minutes',
		   1,$4,statement_timestamp()+interval '1 day',$5)`,
			[]any{m4496RefreshID, m4496OrgID, m4496RefreshSID, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}

	// 必须成功或命中业务哨兵；42 类一律视为 API 权限与 SQL 不一致。
	check := func(name string, err error, accepted ...error) {
		t.Helper()
		if code, ok := apiSQLPrivilegeError(err); ok {
			t.Errorf("%s: API LOGIN slot SQLSTATE %s: %v", name, code, err)
			return
		}
		if err == nil {
			return
		}
		for _, want := range accepted {
			if errors.Is(err, want) {
				return
			}
		}
		t.Errorf("%s: unexpected error %v", name, err)
	}

	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	falseValue, trueValue := false, true

	// --- Finding 协作写读：负责人锁定读、评论→通知、通知读写、偏好 CAS。---
	assigned, err := store.UpdateFindingAssignment(ctx, FindingAssignmentUpdate{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, FindingID: m4496FindingID,
		AssigneeUserID: m4496AnalystID, ExpectedAssignmentVersion: 1,
	})
	check("UpdateFindingAssignment(lock)", err)
	if err == nil && assigned.AssignmentVersion != 2 {
		t.Errorf("assignment version=%d, want 2", assigned.AssignmentVersion)
	}
	_, err = store.GetFindingAssignment(ctx, m4496OrgID, m4496FindingID)
	check("GetFindingAssignment", err)
	_, err = store.GetFinding(ctx, m4496OrgID, m4496FindingID)
	check("GetFinding", err)
	_, err = store.GetFindingWorkload(ctx, m4496OrgID, m4496AnalystID)
	check("GetFindingWorkload", err)
	_, err = store.ListAssignableFindingUsers(ctx, m4496OrgID)
	check("ListAssignableFindingUsers", err)
	_, err = store.CreateFindingComment(ctx, FindingCommentCreate{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, FindingID: m4496FindingID,
		RequestID: m4496CommentReq, Body: "m4496a api slot comment",
	})
	check("CreateFindingComment", err)
	_, err = store.ListFindingComments(ctx, FindingCommentQuery{OrgID: m4496OrgID, FindingID: m4496FindingID})
	check("ListFindingComments", err)
	_, err = store.ListFindingStatusHistory(ctx, FindingStatusHistoryQuery{OrgID: m4496OrgID, FindingID: m4496FindingID})
	check("ListFindingStatusHistory", err)
	notifications, err := store.ListNotifications(ctx, NotificationQuery{OrgID: m4496OrgID, RecipientUserID: m4496AnalystID})
	check("ListNotifications", err)
	if err == nil && len(notifications) != 2 {
		t.Errorf("analyst notifications=%d, want assigned+comment", len(notifications))
	}
	unread, err := store.GetNotificationUnreadCount(ctx, m4496OrgID, m4496AnalystID)
	check("GetNotificationUnreadCount", err)
	if err == nil && unread.Unread != 2 {
		t.Errorf("unread=%d, want 2", unread.Unread)
	}
	if len(notifications) == 2 {
		first, parseErr := strconv.ParseInt(notifications[len(notifications)-1].ID, 10, 64)
		if parseErr != nil {
			t.Fatalf("notification id=%q", notifications[len(notifications)-1].ID)
		}
		_, err = store.MarkNotificationRead(ctx, NotificationRead{
			OrgID: m4496OrgID, RecipientUserID: m4496AnalystID, NotificationID: first,
		})
		check("MarkNotificationRead", err)
		last, parseErr := strconv.ParseInt(notifications[0].ID, 10, 64)
		if parseErr != nil {
			t.Fatalf("notification id=%q", notifications[0].ID)
		}
		_, err = store.MarkNotificationsReadThrough(ctx, NotificationReadThrough{
			OrgID: m4496OrgID, RecipientUserID: m4496AnalystID, ThroughID: last,
		})
		check("MarkNotificationsReadThrough", err)
	}
	preferences, err := store.GetNotificationPreferences(ctx, m4496OrgID, m4496AnalystID)
	check("GetNotificationPreferences", err)
	_, err = store.UpdateNotificationPreferences(ctx, NotificationPreferencesUpdate{
		OrgID: m4496OrgID, RecipientUserID: m4496AnalystID, StatusChanged: false, CommentAdded: true,
		ExpectedVersion: preferences.Version,
	})
	check("UpdateNotificationPreferences", err)

	// --- Finding 列表：全部动态过滤与游标分支。---
	for name, q := range map[string]FindingQuery{
		"plain":      {OrgID: m4496OrgID},
		"filters":    {OrgID: m4496OrgID, ServerID: m4496ServerA, Severity: []string{"high"}, Status: []string{"open"}, AssigneeUserID: m4496AnalystID},
		"unassigned": {OrgID: m4496OrgID, Unassigned: true},
		"before":     {OrgID: m4496OrgID, Before: now},
		"cursor":     {OrgID: m4496OrgID, Before: now, BeforeID: m4496UnknownID},
	} {
		_, err = store.ListFindings(ctx, q)
		check("ListFindings/"+name, err)
	}

	// --- 资产与站点读：动态过滤、复合游标与旧 OFFSET。---
	for name, q := range map[string]AssetQuery{
		"plain":  {OrgID: m4496OrgID},
		"filter": {OrgID: m4496OrgID, Status: []string{"offline"}, ServerID: m4496ServerA, Offset: 1},
		"cursor": {OrgID: m4496OrgID, Status: []string{"offline"}, ServerID: m4496ServerA, Before: now, BeforeID: m4496UnknownID},
	} {
		_, err = store.ListServers(ctx, q)
		check("ListServers/"+name, err)
		_, err = store.ListAgents(ctx, q)
		check("ListAgents/"+name, err)
	}
	_, err = store.GetServer(ctx, m4496OrgID, m4496ServerA)
	check("GetServer", err)
	_, err = store.GetAgent(ctx, m4496OrgID, m4496AgentA)
	check("GetAgent", err)
	for name, q := range map[string]SiteAssetQuery{
		"plain":  {OrgID: m4496OrgID},
		"offset": {OrgID: m4496OrgID, ServerID: m4496ServerA, Offset: 1},
		"cursor": {OrgID: m4496OrgID, ServerID: m4496ServerA, Before: now, BeforeID: m4496UnknownID},
	} {
		_, err = store.ListSiteAssets(ctx, q)
		check("ListSiteAssets/"+name, err)
	}
	_, err = store.GetSiteAsset(ctx, m4496OrgID, m4496SiteID)
	check("GetSiteAsset", err)

	// --- 原始事件安全索引与 17 类专项证据（未知复合身份 → ErrNotFound 证明 SQL 已执行）。---
	for name, q := range map[string]EventAssetQuery{
		"plain":   {OrgID: m4496OrgID},
		"filters": {OrgID: m4496OrgID, ServerID: m4496ServerA, SiteID: m4496SiteID, Type: "ssh", From: past, Until: now},
		"cursor":  {OrgID: m4496OrgID, Before: now, BeforeID: "1"},
	} {
		_, err = store.ListEventAssets(ctx, q)
		check("ListEventAssets/"+name, err)
	}
	_, err = store.GetEventAsset(ctx, m4496OrgID, "1", past)
	check("GetEventAsset", err, ErrNotFound)
	evidence := map[string]func() error{
		"SSH":                func() error { _, e := store.GetSSHEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"Process":            func() error { _, e := store.GetProcessEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"Network":            func() error { _, e := store.GetNetworkEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"FIM":                func() error { _, e := store.GetFIMEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"Honeypot":           func() error { _, e := store.GetHoneypotEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"WebShell":           func() error { _, e := store.GetWebShellEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"WebLog":             func() error { _, e := store.GetWebLogEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"Persistence":        func() error { _, e := store.GetPersistenceEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"SSHResidency":       func() error { _, e := store.GetSSHResidencyEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"CMSCoreIntegrity":   func() error { _, e := store.GetCMSCoreIntegrityEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"CMSDBAudit":         func() error { _, e := store.GetCMSDBAuditEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"WordPressIntegrity": func() error { _, e := store.GetWordPressIntegrityEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"EyouCMSIntegrity":   func() error { _, e := store.GetEyouCMSIntegrityEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"SecurityBaseline":   func() error { _, e := store.GetSecurityBaselineEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"SiteIsolation":      func() error { _, e := store.GetSiteIsolationEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"PrivilegeSurface":   func() error { _, e := store.GetPrivilegeSurfaceEventEvidence(ctx, m4496OrgID, "1", past); return e },
		"InventorySnapshot":  func() error { _, e := store.GetInventorySnapshotEventEvidence(ctx, m4496OrgID, "1", past); return e },
	}
	for name, call := range evidence {
		check("Get"+name+"EventEvidence", call(), ErrNotFound)
	}

	// --- 攻击链、漏洞、命令、录像与报告窗口的动态变体。---
	for name, q := range map[string]ChainQuery{
		"plain":   {OrgID: m4496OrgID},
		"filters": {OrgID: m4496OrgID, ServerID: m4496ServerA, Severity: []string{"high"}, Status: []string{"open"}, Offset: 1},
	} {
		_, err = store.ListChains(ctx, q)
		check("ListChains/"+name, err)
	}
	_, err = store.GetChain(ctx, m4496OrgID, m4496UnknownID)
	check("GetChain", err, ErrNotFound)
	for name, q := range map[string]VulnerabilityQuery{
		"plain":   {OrgID: m4496OrgID},
		"open":    {OrgID: m4496OrgID, ServerID: m4496ServerA, Severity: []string{"high"}, Fixed: &falseValue, Offset: 1},
		"fixed":   {OrgID: m4496OrgID, Fixed: &trueValue},
		"serverO": {OrgID: m4496OrgID, ServerID: m4496ServerA},
	} {
		_, err = store.ListVulnerabilities(ctx, q)
		check("ListVulnerabilities/"+name, err)
	}
	for name, q := range map[string]RecordingListQuery{
		"plain":  {OrgID: m4496OrgID},
		"offset": {OrgID: m4496OrgID, ServerID: m4496ServerA, TraceKey: "m4496a", SessionKind: "ssh_pty", Offset: 1},
		"cursor": {OrgID: m4496OrgID, ServerID: m4496ServerA, TraceKey: "m4496a", SessionKind: "ssh_pty", Before: now, BeforeID: m4496UnknownID},
	} {
		_, err = store.ListRecordings(ctx, q)
		check("ListRecordings/"+name, err)
	}
	_, err = store.GetRecording(ctx, m4496OrgID, m4496UnknownID)
	check("GetRecording", err, ErrNotFound)
	for name, q := range map[string]ReportWindowQuery{
		"org":    {OrgID: m4496OrgID, From: past, To: now},
		"server": {OrgID: m4496OrgID, ServerID: m4496ServerA, From: past, To: now},
	} {
		_, err = store.FindingsInWindow(ctx, q)
		check("FindingsInWindow/"+name, err)
		_, err = store.ChainsInWindow(ctx, q)
		check("ChainsInWindow/"+name, err)
	}

	// --- 报告：经 SECURITY DEFINER 保存（42501 会被映射为 actor 未授权，故必须要求成功）。---
	fingerprint := digest("report-request")
	stored, err := store.SaveReport(ctx, ReportRow{
		OrgID: m4496OrgID, ActorUserID: m4496AnalystID, GenerationSource: ReportGenerationManual,
		RequestID: m4496ReportReq, RequestFingerprint: fingerprint, ServerID: m4496ServerA,
		Kind: "security_summary", Format: ReportFormatMarkdown, PeriodFrom: past, PeriodTo: now,
		Content: "# m4496a",
	})
	check("SaveReport", err)
	if err == nil {
		_, err = store.GetReport(ctx, m4496OrgID, stored.ID)
		check("GetReport", err)
	}
	_, err = store.GetReportByRequest(ctx, ReportRequestLookup{
		OrgID: m4496OrgID, ActorUserID: m4496AnalystID, RequestID: m4496ReportReq, Fingerprint: fingerprint,
	})
	check("GetReportByRequest", err)
	for name, q := range map[string]ReportListQuery{
		"plain":  {OrgID: m4496OrgID},
		"offset": {OrgID: m4496OrgID, ServerID: m4496ServerA, Kind: "security_summary", Offset: 1},
		"cursor": {OrgID: m4496OrgID, ServerID: m4496ServerA, Kind: "security_summary", Before: now.Add(time.Hour), BeforeID: m4496UnknownID},
	} {
		_, err = store.ListReports(ctx, q)
		check("ListReports/"+name, err)
	}

	// --- 手工命令与历史列表变体。---
	_, err = store.EnqueueCommand(ctx, CommandRow{
		OrgID: m4496OrgID, AgentID: m4496AgentA, ActorUserID: m4496AnalystID,
		Action: "block_ip", IP: "45.9.148.99", Reason: "m4496a api slot", TTLSec: 60,
	})
	check("EnqueueCommand/manual", err)
	// 无 JWT 开发直通模式没有 actor，同一 API 进程会走自动入队语句。
	_, err = store.EnqueueCommand(ctx, CommandRow{
		OrgID: m4496OrgID, AgentID: m4496AgentA, Action: "block_ip", IP: "45.9.148.98",
		Reason: "m4496a api slot automated", TTLSec: 60, SourceFinding: m4496FindingID,
	})
	check("EnqueueCommand/automated", err)
	for name, q := range map[string]CommandQuery{
		"plain":  {OrgID: m4496OrgID},
		"offset": {OrgID: m4496OrgID, AgentID: m4496AgentA, Action: []string{"block_ip"}, Status: []string{"pending"}, Offset: 1},
		"cursor": {OrgID: m4496OrgID, AgentID: m4496AgentA, Action: []string{"block_ip"}, Status: []string{"pending"}, Before: now.Add(time.Hour), BeforeID: m4496UnknownID},
	} {
		_, err = store.ListCommands(ctx, q)
		check("ListCommands/"+name, err)
	}

	// --- 租户规则：创建（占用启用容量）后版本化更新，并分页读回。---
	rule, err := store.CreateSecurityRule(ctx, m4496OrgID, m4496OwnerID, rules.Input{
		Name: "m4496a-rule", Category: "process", Score: 60, Severity: "high", Enabled: true,
		Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60},
	})
	check("CreateSecurityRule", err)
	if err == nil {
		_, err = store.UpdateSecurityRule(ctx, m4496OrgID, m4496OwnerID, rule.ID, rule.Version, rules.Input{
			Name: "m4496a-rule", Category: "process", Score: 70, Severity: "high", Enabled: true,
			Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60},
		})
		check("UpdateSecurityRule", err)
	}
	_, err = store.ListSecurityRules(ctx, SecurityRuleQuery{OrgID: m4496OrgID, Offset: 1})
	check("ListSecurityRules", err)

	// --- 告警通道：策略、加密凭据 CAS 与投递历史/重试读面。---
	policy, err := store.UpsertAlertChannelPolicy(ctx, m4496OrgID, m4496OwnerID, AlertChannelPolicyInput{
		Name: "m4496a-webhook", Kind: AlertChannelWebhook, MinSeverity: "high", Enabled: true,
	})
	check("UpsertAlertChannelPolicy", err)
	if err == nil {
		_, err = store.UpdateAlertChannelCredential(ctx, AlertChannelCredentialWrite{
			OrgID: m4496OrgID, Kind: AlertChannelWebhook, Ciphertext: bytes.Repeat([]byte{0x51}, 48),
			Nonce: bytes.Repeat([]byte{0x52}, 12), ActorUserID: m4496OwnerID, ExpectedVersion: policy.Version,
		})
		check("UpdateAlertChannelCredential", err)
		_, err = store.GetAlertChannelCredential(ctx, m4496OrgID, AlertChannelWebhook, policy.Version+1)
		check("GetAlertChannelCredential", err)
	}
	_, err = store.ListAlertChannelPolicies(ctx, m4496OrgID)
	check("ListAlertChannelPolicies", err)
	for name, q := range map[string]AlertDeliveryHistoryQuery{
		"plain":    {OrgID: m4496OrgID},
		"unknown":  {OrgID: m4496OrgID, Kind: AlertChannelWebhook, Status: AlertDeliveryUnknown},
		"running":  {OrgID: m4496OrgID, Kind: AlertChannelEmail, Status: AlertDeliveryRunning},
		"accepted": {OrgID: m4496OrgID, Kind: AlertChannelTelegram, Status: AlertDeliveryAccepted, Before: now, BeforeID: m4496UnknownID},
	} {
		_, err = store.ListAlertDeliveryHistory(ctx, q)
		check("ListAlertDeliveryHistory/"+name, err)
	}
	_, err = store.CreateAlertDeliveryRetry(ctx, AlertDeliveryRetryInput{
		RequestID: m4496UnknownID, OrgID: m4496OrgID, ActorUserID: m4496OwnerID, SourceAttemptID: m4496FindingID,
	})
	check("CreateAlertDeliveryRetry", err, ErrAlertDeliveryRetryNotFound)
	_, err = store.GetAlertDeliveryRetry(ctx, m4496OrgID, m4496UnknownID)
	check("GetAlertDeliveryRetry", err, ErrAlertDeliveryRetryNotFound, ErrNotFound)

	// --- Owner 资产控制面：发行/配置/维护三条控制轨道分别落在不同 Agent，安装器签发。---
	check("RegisterAgentRelease", store.RegisterAgentRelease(ctx, AgentRelease{
		ID: m4496ReleaseID, Version: "m4496a-v2", Architecture: "amd64", SHA256: digest("release"),
		Size: 1, Signature: signature,
	}))
	_, err = store.ListAgentReleases(ctx)
	check("ListAgentReleases", err)
	_, err = store.EnqueueAgentUpgrade(ctx, AgentUpgradeRequest{
		OrgID: m4496OrgID, AgentID: m4496AgentA, ReleaseID: m4496ReleaseID, ActorUserID: m4496OwnerID,
	})
	check("EnqueueAgentUpgrade", err)
	_, err = store.ListAgentUpgrades(ctx, m4496OrgID)
	check("ListAgentUpgrades", err)
	check("RegisterAgentConfig", store.RegisterAgentConfig(ctx, AgentConfigBundle{
		ID: m4496ConfigID, Revision: 1, SHA256: digest("config"), Size: 1, Signature: signature,
	}))
	_, err = store.ListAgentConfigs(ctx)
	check("ListAgentConfigs", err)
	_, err = store.EnqueueAgentConfig(ctx, AgentConfigRequest{
		OrgID: m4496OrgID, AgentID: m4496AgentB, ConfigID: m4496ConfigID, ActorUserID: m4496OwnerID,
	})
	check("EnqueueAgentConfig", err)
	_, err = store.ListAgentConfigJobs(ctx, m4496OrgID)
	check("ListAgentConfigJobs", err)
	check("RegisterMaintenanceRelease", store.RegisterMaintenanceRelease(ctx, MaintenanceRelease{
		ID: m4496MaintID, Version: "m4496a-tool-v2", Tool: MaintenanceToolQuarantineKeyctl, Architecture: "amd64",
		SHA256: digest("maintenance"), Size: 1, Signature: signature,
	}))
	_, err = store.ListMaintenanceReleases(ctx)
	check("ListMaintenanceReleases", err)
	_, err = store.EnqueueMaintenanceUpgrade(ctx, MaintenanceUpgradeRequest{
		OrgID: m4496OrgID, AgentID: m4496AgentC, ReleaseID: m4496MaintID, ActorUserID: m4496OwnerID,
	})
	check("EnqueueMaintenanceUpgrade", err)
	_, err = store.ListMaintenanceUpgrades(ctx, m4496OrgID)
	check("ListMaintenanceUpgrades", err)
	_, err = store.CreateAgentInstaller(ctx, AgentInstallerCreate{
		ID: m4496Installer, OrgID: m4496OrgID, ActorUserID: m4496OwnerID, Hostname: "m4496a-installer",
		Architecture: "amd64", TokenHash: digest("installer-token"), ExpiresAt: now.Add(time.Hour),
	})
	check("CreateAgentInstaller", err)
	_, err = store.ListAgentInstallers(ctx, m4496OrgID)
	check("ListAgentInstallers", err)

	// --- 主机响应：SECURITY DEFINER 入口以未知身份执行，P0002 → ErrNotFound 证明 EXECUTE 生效。---
	_, err = store.GetHostResponseCandidate(ctx, m4496OrgID, 1)
	check("GetHostResponseCandidate", err, ErrNotFound)
	_, err = store.PrepareHostResponse(ctx, HostResponsePrepare{
		RequestID: m4496UnknownID, OrgID: m4496OrgID, SourceEventID: 1, ActorUserID: m4496OwnerID,
		Action: HostResponseQuarantineFile, ApprovalTTLSeconds: 60,
	})
	check("PrepareHostResponse", err, ErrNotFound, ErrHostResponseConflict)
	_, err = store.PrepareHostRestore(ctx, HostRestorePrepare{
		RequestID: m4496UnknownID, OrgID: m4496OrgID, QuarantineRequestID: m4496FindingID,
		ActorUserID: m4496OwnerID, ApprovalTTLSeconds: 60,
	})
	check("PrepareHostRestore", err, ErrNotFound, ErrHostResponseConflict)
	_, err = store.ApproveHostResponse(ctx, HostResponseApproval{
		OrgID: m4496OrgID, RequestID: m4496UnknownID, ActorUserID: m4496OwnerID, ConfirmHostname: m4496Hostname,
	})
	check("ApproveHostResponse", err, ErrNotFound, ErrHostResponseConflict)
	_, err = store.GetHostResponse(ctx, m4496OrgID, m4496UnknownID)
	check("GetHostResponse", err, ErrNotFound)

	// --- 本人会话：创建、命名、单项撤销与 refresh 登出。---
	_, err = store.CreateLoginSession(ctx, LoginSessionInput{
		LoginHistoryInput: LoginHistoryInput{OrgID: m4496OrgID, UserID: m4496AnalystID, ExpectedAuthVersion: 1,
			Method: LoginMethodPassword, SessionKind: LoginSessionFull},
		SessionID: m4496SessionID, AccessTTL: 15 * time.Minute,
	})
	check("CreateLoginSession", err)
	check("SetOwnSessionDisplayName", store.SetOwnSessionDisplayName(ctx, m4496OrgID, m4496AnalystID, m4496SessionID, "m4496a"))
	_, err = store.ListOwnSessions(ctx, m4496OrgID, m4496AnalystID, 16)
	check("ListOwnSessions", err)
	_, err = store.ListOwnLoginHistory(ctx, m4496OrgID, m4496AnalystID, 0, 10)
	check("ListOwnLoginHistory", err)
	check("RevokeOwnSession", store.RevokeOwnSession(ctx, m4496OrgID, m4496AnalystID, m4496SessionID))
	check("RevokeRefreshSession", store.RevokeRefreshSession(ctx, m4496RefreshSID, bytes.Repeat([]byte{0x42}, 32)))

	// --- MFA 证明与停用：未启用 MFA 的账户使条件 UPDATE 执行但零行命中。---
	check("UseMFAProof/totp", store.UseMFAProof(ctx, MFAProofInput{
		OrgID: m4496OrgID, UserID: m4496AnalystID, ExpectedAuthVersion: 1, TOTPCounter: 1,
	}), ErrMFAInvalidProof)
	check("UseMFAProof/recovery", store.UseMFAProof(ctx, MFAProofInput{
		OrgID: m4496OrgID, UserID: m4496AnalystID, ExpectedAuthVersion: 1, TOTPCounter: -1,
		RecoveryHash: bytes.Repeat([]byte{0x61}, 32), UseRecovery: true,
	}), ErrMFAInvalidProof)
	_, err = store.DisableMFA(ctx, MFADisableInput{MFAProofInput: MFAProofInput{
		OrgID: m4496OrgID, UserID: m4496AnalystID, ExpectedAuthVersion: 1, TOTPCounter: 1,
	}, ExpectedPasswordHash: validUserWriteHash})
	check("DisableMFA/totp", err, ErrMFAConflict)
	_, err = store.DisableMFA(ctx, MFADisableInput{MFAProofInput: MFAProofInput{
		OrgID: m4496OrgID, UserID: m4496AnalystID, ExpectedAuthVersion: 1, TOTPCounter: -1,
		RecoveryHash: bytes.Repeat([]byte{0x61}, 32), UseRecovery: true,
	}, ExpectedPasswordHash: validUserWriteHash})
	check("DisableMFA/recovery", err, ErrMFAConflict)
	_, err = store.UserByID(ctx, m4496OrgID, m4496AnalystID)
	check("UserByID", err)
	_, err = store.CurrentMFAVerificationTime(ctx)
	check("CurrentMFAVerificationTime", err)

	// --- Owner 账户目录：纯创建、版本化角色变更与两个目录的游标变体。---
	_, err = store.CreateManagedAccount(ctx, CreateManagedAccountInput{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, Username: "m4496a-created",
		PasswordHash: validUserWriteHash, Role: "viewer",
	})
	check("CreateManagedAccount", err)
	_, err = store.UpdateManagedAccount(ctx, UpdateManagedAccountInput{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, TargetUserID: m4496TargetID,
		ExpectedAuthVersion: 1, Role: "analyst", ChangeRole: true,
	})
	check("UpdateManagedAccount", err)
	for name, q := range map[string]ManagedAccountQuery{
		"plain":  {OrgID: m4496OrgID, ActorUserID: m4496OwnerID},
		"cursor": {OrgID: m4496OrgID, ActorUserID: m4496OwnerID, Before: now.Add(time.Hour), BeforeID: m4496UnknownID},
	} {
		_, err = store.ListManagedAccounts(ctx, q)
		check("ListManagedAccounts/"+name, err)
	}
	_, err = store.ListDeletedManagedAccounts(ctx, ManagedDeletedAccountQuery{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, Before: now.Add(time.Hour), BeforeID: m4496UnknownID,
	})
	check("ListDeletedManagedAccounts/cursor", err)

	// --- Owner 永久吊销 Agent（最后执行，避免影响上面的控制轨道夹具）。---
	_, err = store.RevokeAgent(ctx, RevokeAgentInput{
		OrgID: m4496OrgID, ActorUserID: m4496OwnerID, AgentID: m4496AgentA, ExpectedLifecycleVersion: 1,
	})
	check("RevokeAgent", err)
}
