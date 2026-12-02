package storage

// commands_postgres.go 的单元测试。复用 postgres_test.go 里的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数映射与行扫描,无需真实数据库。默认 regexp 匹配器把期望串当正则去匹配
// 实际 SQL,故只锚定稳定子串(如 "INSERT INTO agent_commands")。可空文本/inet/uuid 列的空
// 值经 nullStr 映射为 nil,在 WithArgs 里以 nil 匹配。

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// cmdViewCols 是 ListCommands 命令历史投影的列名(顺序须与 SELECT/Scan 一致)。
var cmdViewCols = []string{
	"id", "agent_id", "action", "ip", "reason", "status", "ttl_sec",
	"source_finding", "detail", "created_at", "delivered_at", "acked_at", "fields_ok",
}

const (
	testCommandID       = "11111111-1111-1111-1111-111111111111"
	testCommandID2      = "22222222-2222-2222-2222-222222222222"
	testCommandAgentID  = "33333333-3333-3333-3333-333333333333"
	testCommandFinding  = "44444444-4444-4444-4444-444444444444"
	testUnknownCommand  = "55555555-5555-5555-5555-555555555555"
	testCommandOrgID    = "66666666-6666-6666-6666-666666666666"
	testOtherAgentID    = "77777777-7777-7777-7777-777777777777"
	testOtherOrgID      = "88888888-8888-8888-8888-888888888888"
	testUpperCommandID  = "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"
	testCommandPublicIP = "45.9.148.99"
)

func TestEnqueueCommand(t *testing.T) {
	mock, pg := newMock(t)

	// 全字段:target_ip/reason/source_finding 非空 -> 原样;RETURNING id::text 命中一行。
	mock.ExpectQuery(`(?s)WITH target AS.*FROM agents a.*JOIN servers s ON s.id=a.server_id.*`+
		`s.org_id=a.org_id.*a.status <> 'revoked'.*s.status <> 'revoked'.*s.deleted_at IS NULL.*`+
		`\$7::uuid IS NULL OR EXISTS.*FROM findings f.*`+
		`f.id=\$7::uuid.*f.org_id=a.org_id.*f.server_id=a.server_id`).
		WithArgs(testCommandOrgID, testCommandAgentID, "block_ip", "1.2.3.4", "ssh brute", 3600, testCommandFinding).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testCommandID))

	id, err := pg.EnqueueCommand(context.Background(), CommandRow{
		OrgID:         testCommandOrgID,
		AgentID:       testCommandAgentID,
		Action:        CmdBlockIP,
		IP:            "1.2.3.4",
		Reason:        "ssh brute",
		TTLSec:        3600,
		SourceFinding: testCommandFinding,
	})
	if err != nil {
		t.Fatalf("EnqueueCommand: %v", err)
	}
	if id != testCommandID {
		t.Fatalf("id = %q, want %s", id, testCommandID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueManualCommandWritesAtomicSealedAudit(t *testing.T) {
	mock, pg := newMock(t)
	row := validCommandRow()
	row.SourceFinding = ""
	row.ActorUserID = testLoginUserID
	mock.ExpectQuery(`(?s)WITH target AS.*\$8::uuid IS NULL OR EXISTS.*FROM users u.*`+
		`u.id=\$8::uuid AND u.org_id=a.org_id.*u.is_active=true AND u.deleted_at IS NULL.*`+
		`INSERT INTO agent_commands.*audited AS.*INSERT INTO audit_logs.*command.enqueued.*`+
		`jsonb_build_object\('version',1,'command_action',\$3::text,'agent_id',\$2::text\).*`+
		`SELECT inserted.id FROM inserted LEFT JOIN audited ON true`).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, nil, row.ActorUserID).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testCommandID))

	id, err := pg.EnqueueCommand(context.Background(), row)
	if err != nil || id != testCommandID {
		t.Fatalf("EnqueueCommand()=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

// TestEnqueueAutomatedCommandSQLStaysWithinWorkerPrivileges 锁定 M4.497a W-1 的修复：
// actor 为空的自动入队语句只能触达 Worker capability 已有的权限（agent_commands INSERT
// + SELECT(id)、agents/servers/findings 读），不得引用 users 或 audit_logs，不得带冲突
// 推断目标/谓词，RETURNING 只取 id；同时保留 target 的全部资产与来源谱系谓词。
func TestEnqueueAutomatedCommandSQLStaysWithinWorkerPrivileges(t *testing.T) {
	sql := strings.ToLower(enqueueAutomatedCommandSQL)
	for _, forbidden := range []string{"users", "audit_logs", "on conflict (", "on conflict on constraint",
		"$8", "do update", "returning *", "returning id::text,"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("automated enqueue SQL contains forbidden %q", forbidden)
		}
	}
	if strings.Count(sql, "insert into") != 1 || !strings.Contains(sql, "insert into agent_commands (") {
		t.Fatal("automated enqueue SQL must insert into agent_commands only")
	}
	if strings.Count(sql, "on conflict") != 1 || !strings.Contains(sql, "on conflict do nothing") {
		t.Fatal("automated enqueue SQL must use target-less ON CONFLICT DO NOTHING")
	}
	if strings.Count(sql, "returning") != 1 || !strings.Contains(sql, "returning id::text\n") {
		t.Fatal("automated enqueue SQL must return only the command id")
	}
	for _, required := range []string{
		"join servers s on s.id=a.server_id and s.org_id=a.org_id",
		"where a.id=$2::uuid and a.org_id=$1::uuid",
		"a.status <> 'revoked'", "s.status <> 'revoked'", "s.deleted_at is null",
		"$7::uuid is null or exists", "f.id=$7::uuid", "f.org_id=a.org_id", "f.server_id=a.server_id",
		"select '' from target where not exists (select 1 from inserted)",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("automated enqueue SQL lost predicate %q", required)
		}
	}
}

func TestEnqueueAutomatedCommandUsesWorkerSafeStatement(t *testing.T) {
	mock, pg := newMock(t)
	row := validCommandRow()
	mock.ExpectQuery(regexp.QuoteMeta(enqueueAutomatedCommandSQL)).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testCommandID))

	id, err := pg.EnqueueCommand(context.Background(), row)
	if err != nil || id != testCommandID {
		t.Fatalf("EnqueueCommand()=(%q,%v)", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandDedup(t *testing.T) {
	mock, pg := newMock(t)

	// target 存在但冲突 -> inserted 无行,UNION 的 target 分支返回空 id:幂等 no-op。
	// 空 reason/source_finding -> nullStr => nil。
	mock.ExpectQuery("WITH target AS").
		WithArgs(testCommandOrgID, testCommandAgentID, "block_ip", "1.2.3.4", nil, 0, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(""))

	id, err := pg.EnqueueCommand(context.Background(), CommandRow{
		OrgID:   testCommandOrgID,
		AgentID: testCommandAgentID,
		Action:  CmdBlockIP,
		IP:      "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("EnqueueCommand dedup err = %v, want nil", err)
	}
	if id != "" {
		t.Fatalf("id = %q, want empty (idempotent no-op)", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRejectsCrossTenantAgent(t *testing.T) {
	mock, pg := newMock(t)

	// target CTE 同时按 agent id + org 匹配。无行意味着不存在或跨租户,统一 ErrNotFound。
	mock.ExpectQuery("WITH target AS").
		WithArgs(testOtherOrgID, testOtherAgentID, "block_ip", "1.2.3.4", nil, 0, nil).
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.EnqueueCommand(context.Background(), CommandRow{
		OrgID: testOtherOrgID, AgentID: testOtherAgentID, Action: CmdBlockIP, IP: "1.2.3.4",
	})
	if err != ErrNotFound {
		t.Fatalf("EnqueueCommand cross-tenant error = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRequiresAuthorizedAsset(t *testing.T) {
	row := validCommandRow()
	mock, pg := newMock(t)

	// 同一 target CTE 必须在 INSERT 前复用心跳/待发通道的当前资产授权语义；
	// 父 Server 跨组织、revoked Agent、revoked/deleted 父 Server 都统一表现为 target 无行。
	mock.ExpectQuery(`(?s)WITH target AS.*FROM agents a.*JOIN servers s ON s.id=a.server_id.*`+
		`s.org_id=a.org_id.*a.status <> 'revoked'.*s.status <> 'revoked'.*s.deleted_at IS NULL`).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnError(pgx.ErrNoRows)

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrNotFound", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRejectsCrossTenantSourceFinding(t *testing.T) {
	row := validCommandRow()
	mock, pg := newMock(t)

	// target CTE 必须把可选 Finding 与命令组织绑定；缺失或跨租户来源和未知 Agent
	// 共用 ErrNotFound，不泄露另一租户 Finding 是否存在。
	mock.ExpectQuery(`(?s)WITH target AS.*JOIN servers s ON s.id=a.server_id.*`+
		`s.org_id=a.org_id.*a.status <> 'revoked'.*s.status <> 'revoked'.*s.deleted_at IS NULL.*`+
		`\$7::uuid IS NULL OR EXISTS.*FROM findings f.*`+
		`f.id=\$7::uuid.*f.org_id=a.org_id.*f.server_id=a.server_id`).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnError(pgx.ErrNoRows)

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrNotFound", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRejectsCrossServerSourceFinding(t *testing.T) {
	row := validCommandRow()
	mock, pg := newMock(t)

	// 同租户仍不足以证明来源属于目标资产；Finding 的 server_id 必须等于 Agent
	// 的唯一 server_id。跨 Server 与 missing/cross-tenant 共用固定 not found。
	mock.ExpectQuery(`(?s)WITH target AS.*FROM findings f.*f.id=\$7::uuid.*`+
		`f.org_id=a.org_id.*f.server_id=a.server_id`).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnError(pgx.ErrNoRows)

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrNotFound", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRejectsCrossTenantParentServer(t *testing.T) {
	row := validCommandRow()
	mock, pg := newMock(t)

	// agents 同时保存 server_id/org_id，旧 schema 没有复合外键；命令目标必须在同一
	// 写语句内证明父 Server 与 Agent 同组织，不能仅凭两个单列外键放行异常 lineage。
	mock.ExpectQuery(`(?s)WITH target AS.*JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id`).
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnError(pgx.ErrNoRows)

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrNotFound", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestEnqueueCommandRejectsInvalidRowBeforeSQL(t *testing.T) {
	row := validCommandRow()
	row.Reason = "poison\treason"
	mock, pg := newMock(t)

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrInvalidCommandRow) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrInvalidCommandRow", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("invalid row reached SQL: %v", err)
	}
}

func TestEnqueueCommandRejectsInvalidSuccessID(t *testing.T) {
	row := validCommandRow()
	mock, pg := newMock(t)
	mock.ExpectQuery("WITH target AS").
		WithArgs(row.OrgID, row.AgentID, row.Action, row.IP, row.Reason, row.TTLSec, row.SourceFinding).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("secret-store-id"))

	id, err := pg.EnqueueCommand(context.Background(), row)
	if id != "" || !errors.Is(err, ErrInvalidCommandEnqueueResult) {
		t.Fatalf("EnqueueCommand()=(%q,%v), want empty ErrInvalidCommandEnqueueResult", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPendingCommands(t *testing.T) {
	mock, pg := newMock(t)
	firstAt := time.Date(2026, 8, 18, 3, 0, 0, 0, time.UTC)
	secondAt := firstAt.Add(time.Second)

	// selected/delivered 两层 CTE 原子更新，最终 SELECT 必须重新按 enqueue_seq 排序；
	// 不能依赖 UPDATE RETURNING 的未定义行序。
	pattern := `(?s)WITH selected AS MATERIALIZED.*JOIN agents a ON a.id=q.agent_id AND a.org_id=q.org_id AND a.status <> 'revoked'.*` +
		`JOIN servers s ON s.id=a.server_id AND s.org_id=a.org_id.*s.status <> 'revoked' AND s.deleted_at IS NULL.*` +
		`q.agent_id = \$1::uuid.*ORDER BY q.enqueue_seq ASC.*UPDATE agent_commands c.*` +
		`delivered_at = COALESCE\(c.delivered_at, now\(\)\).*` +
		`WHERE c.id = s.id.*c.status IN \('pending','delivered'\).*` +
		`RETURNING c.id.*SELECT id::text.*CASE WHEN octet_length.*fields_ok.*ORDER BY enqueue_seq ASC`
	mock.ExpectQuery(pattern).
		WithArgs(testCommandAgentID, 10, MaxCommandReasonBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "action", "ip", "reason", "ttl_sec", "enqueue_seq", "created_at", "fields_ok"}).
			AddRow(testCommandID, "block_ip", "1.2.3.4", "ssh brute", 3600, int64(101), firstAt, true).
			AddRow(testCommandID2, "unblock_ip", "5.6.7.8", "", 0, int64(102), secondAt, true))

	got, err := pg.PendingCommands(context.Background(), testCommandAgentID, 10)
	if err != nil {
		t.Fatalf("PendingCommands: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d commands, want 2", len(got))
	}
	if got[0].ID != testCommandID || got[0].Action != "block_ip" || got[0].IP != "1.2.3.4" ||
		got[0].Reason != "ssh brute" || got[0].TTLSec != 3600 || got[0].EnqueueSeq != 101 ||
		!got[0].CreatedAt.Equal(firstAt) {
		t.Fatalf("commands[0] = %+v", got[0])
	}
	if got[1].ID != testCommandID2 || got[1].Action != "unblock_ip" || got[1].IP != "5.6.7.8" ||
		got[1].Reason != "" || got[1].TTLSec != 0 || got[1].EnqueueSeq != 102 ||
		!got[1].CreatedAt.Equal(secondAt) {
		t.Fatalf("commands[1] = %+v", got[1])
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPendingCommandsEmpty(t *testing.T) {
	mock, pg := newMock(t)

	// 无待发命令:空结果集须返回非 nil 空切片。
	mock.ExpectQuery("WITH selected AS MATERIALIZED").
		WithArgs(testCommandAgentID, 5, MaxCommandReasonBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "action", "ip", "reason", "ttl_sec", "enqueue_seq", "created_at", "fields_ok"}))

	got, err := pg.PendingCommands(context.Background(), testCommandAgentID, 5)
	if err != nil {
		t.Fatalf("PendingCommands: %v", err)
	}
	if got == nil {
		t.Fatal("PendingCommands returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d commands, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPendingCommandsRejectsInvalidRequestBeforeSQL(t *testing.T) {
	for _, tc := range []struct {
		agentID string
		limit   int
	}{
		{"agent-1", 1},
		{"ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF", 1},
		{testCommandAgentID, 0},
		{testCommandAgentID, -1},
		{testCommandAgentID, MaxPendingCommands + 1},
	} {
		mock, pg := newMock(t)
		got, err := pg.PendingCommands(context.Background(), tc.agentID, tc.limit)
		if got != nil || !errors.Is(err, ErrInvalidPendingCommands) {
			t.Fatalf("PendingCommands(%q,%d)=(%v,%v)", tc.agentID, tc.limit, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unexpected SQL: %v", err)
		}
	}
}

func TestPendingCommandsRejectsOversizedReasonBeforeMaterialization(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)CASE WHEN octet_length.*fields_ok`).
		WithArgs(testCommandAgentID, 1, MaxCommandReasonBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "action", "ip", "reason", "ttl_sec", "enqueue_seq", "created_at", "fields_ok"}).
			AddRow(testCommandID, CmdBlockIP, testCommandPublicIP, "", 60, int64(1), time.Now().UTC(), false))

	got, err := pg.PendingCommands(context.Background(), testCommandAgentID, 1)
	if got != nil || !errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("PendingCommands()=(%v,%v), want nil ErrInvalidPendingCommands", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAckCommand(t *testing.T) {
	mock, pg := newMock(t)

	// acked 终态:空 detail -> nullStr => nil;命中 1 行。
	pattern := `(?s)UPDATE agent_commands c.*FROM agents a.*JOIN servers s ON s.id=a.server_id ` +
		`AND s.org_id=a.org_id.*s.status <> 'revoked' AND s.deleted_at IS NULL.*c.agent_id = \$1::uuid.*` +
		`a.org_id = c.org_id.*a.status <> 'revoked'`
	mock.ExpectExec(pattern).
		WithArgs(testCommandAgentID, "acked", nil, testCommandID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	err := pg.AckCommand(context.Background(), testCommandAgentID, CommandResult{
		ID:     testCommandID,
		Status: CmdAcked,
	})
	if err != nil {
		t.Fatalf("AckCommand: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAckCommandFailedStatus(t *testing.T) {
	mock, pg := newMock(t)

	// failed 终态:status "failed" 原样透传;非空 detail -> 原样。命中 1 行。
	mock.ExpectExec("UPDATE agent_commands").
		WithArgs(testCommandAgentID, "failed", "iptables missing", testUpperCommandID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	err := pg.AckCommand(context.Background(), testCommandAgentID, CommandResult{
		ID:     testUpperCommandID,
		Status: CmdFailed,
		Detail: "iptables missing",
	})
	if err != nil {
		t.Fatalf("AckCommand: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAckCommandUnknownIDNoError(t *testing.T) {
	mock, pg := newMock(t)

	// 未知 id 或已终态:影响 0 行不是错误(使重复 ack 不致卡死)=> 返回 nil。
	mock.ExpectExec("UPDATE agent_commands").
		WithArgs(testCommandAgentID, "acked", nil, testUnknownCommand).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))

	err := pg.AckCommand(context.Background(), testCommandAgentID, CommandResult{
		ID:     testUnknownCommand,
		Status: CmdAcked,
	})
	if err != nil {
		t.Fatalf("AckCommand unknown id err = %v, want nil", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAckCommandCrossAgentIsNoOp(t *testing.T) {
	mock, pg := newMock(t)

	// 证书 agent 与命令 agent 不匹配时 WHERE c.agent_id=$1 命中 0 行;安全幂等 no-op。
	mock.ExpectExec(`(?s)UPDATE agent_commands c.*c.agent_id = \$1::uuid`).
		WithArgs(testOtherAgentID, "acked", nil, testCommandID2).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))

	err := pg.AckCommand(context.Background(), testOtherAgentID, CommandResult{
		ID: testCommandID2, Status: CmdAcked,
	})
	if err != nil {
		t.Fatalf("AckCommand cross-agent err = %v, want nil no-op", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAckCommandRejectsInvalidAgentBeforeSQL(t *testing.T) {
	for _, agentID := range []string{
		"",
		"agent-1",
		"ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF",
		"11111111-1111-1111-1111-11111111111g",
		"11111111_1111-1111-1111-111111111111",
	} {
		t.Run(agentID, func(t *testing.T) {
			mock, pg := newMock(t)
			err := pg.AckCommand(context.Background(), agentID, CommandResult{
				ID: testCommandID, Status: CmdAcked,
			})
			if !errors.Is(err, ErrInvalidCommandResult) {
				t.Fatalf("AckCommand() error = %v, want ErrInvalidCommandResult", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("invalid agent reached SQL: %v", err)
			}
		})
	}
}

func TestAckCommandRejectsInvalidResultBeforeSQL(t *testing.T) {
	tests := []struct {
		name   string
		result CommandResult
	}{
		{name: "empty id", result: CommandResult{Status: CmdAcked}},
		{name: "short id", result: CommandResult{ID: "bad", Status: CmdAcked}},
		{name: "non hex id", result: CommandResult{ID: "11111111-1111-1111-1111-11111111111g", Status: CmdAcked}},
		{name: "wrong hyphen", result: CommandResult{ID: "11111111_1111-1111-1111-111111111111", Status: CmdAcked}},
		{name: "empty status", result: CommandResult{ID: testCommandID}},
		{name: "pending status", result: CommandResult{ID: testCommandID, Status: CmdPending}},
		{name: "delivered status", result: CommandResult{ID: testCommandID, Status: CmdDelivered}},
		{name: "unknown status", result: CommandResult{ID: testCommandID, Status: "success"}},
		{name: "invalid detail utf8", result: CommandResult{ID: testCommandID, Status: CmdFailed, Detail: string([]byte{0xff})}},
		{name: "detail nul", result: CommandResult{ID: testCommandID, Status: CmdFailed, Detail: "bad\x00detail"}},
		{name: "detail newline", result: CommandResult{ID: testCommandID, Status: CmdFailed, Detail: "bad\ndetail"}},
		{name: "detail unicode control", result: CommandResult{ID: testCommandID, Status: CmdFailed, Detail: "bad\u0085detail"}},
		{name: "detail oversized", result: CommandResult{ID: testCommandID, Status: CmdFailed, Detail: strings.Repeat("x", MaxCommandDetailBytes+1)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			err := pg.AckCommand(context.Background(), testCommandAgentID, tc.result)
			if !errors.Is(err, ErrInvalidCommandResult) {
				t.Fatalf("AckCommand() error = %v, want ErrInvalidCommandResult", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("invalid result reached SQL: %v", err)
			}
		})
	}
}

func TestListCommandsAllFilters(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	delivered := time.Date(2026, 8, 5, 10, 1, 0, 0, time.UTC)
	acked := time.Date(2026, 8, 5, 10, 2, 0, 0, time.UTC)

	// 带全部过滤:agent_id(=$2)、action ANY($3)、status ANY($4),再 ORDER/LIMIT/OFFSET。
	// action/status 分属不同枚举,各自转型;可空 *time.Time 列在 AddRow 里传指针(pgxmock 反射
	// 赋值不像真实 pgx 会自动取址),NULL 传 nil。
	pattern := `(?s)CASE WHEN reason IS NULL OR octet_length\(reason\)<=\$2.*` +
		`CASE WHEN detail IS NULL OR octet_length\(detail\)<=\$3.*fields_ok.*` +
		`FROM agent_commands WHERE org_id=\$1::uuid AND agent_id=\$4::uuid ` +
		`AND action = ANY\(\$5::response_type_t\[\]\) AND status = ANY\(\$6::agent_command_status\[\]\).*` +
		`ORDER BY created_at DESC, id DESC LIMIT \$7 OFFSET \$8`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxCommandReasonBytes, MaxCommandDetailBytes, testCommandAgentID,
			[]string{"block_ip"}, []string{"acked"}, 10, 5).
		WillReturnRows(pgxmock.NewRows(cmdViewCols).
			// delivered_at/acked_at 非空 -> *time.Time 传指针。
			AddRow(testCommandID, testCommandAgentID, "block_ip", testCommandPublicIP, "ssh brute", "acked", 3600,
				testCommandFinding, "done", created, &delivered, &acked, true).
			// delivered_at/acked_at 为 NULL -> 传 nil;可空文本/inet 列 COALESCE 成空串。
			AddRow(testCommandID2, testCommandAgentID, "block_ip", testCommandPublicIP, "", "pending", 0,
				"", "", created.Add(-time.Second), nil, nil, true))

	got, err := pg.ListCommands(context.Background(), CommandQuery{
		OrgID:   "org-1",
		AgentID: testCommandAgentID,
		Action:  []string{"block_ip"},
		Status:  []string{"acked"},
		Limit:   10,
		Offset:  5,
	})
	if err != nil {
		t.Fatalf("ListCommands: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d commands, want 2", len(got))
	}
	if got[0].ID != testCommandID || got[0].IP != testCommandPublicIP || got[0].TTLSec != 3600 {
		t.Fatalf("commands[0] = %+v", got[0])
	}
	if got[0].Status != "acked" || got[0].SourceFinding != testCommandFinding || got[0].Detail != "done" {
		t.Fatalf("commands[0] = %+v", got[0])
	}
	if got[0].DeliveredAt == nil || !got[0].DeliveredAt.Equal(delivered) {
		t.Fatalf("commands[0].DeliveredAt = %v, want %v", got[0].DeliveredAt, delivered)
	}
	if got[0].AckedAt == nil || !got[0].AckedAt.Equal(acked) {
		t.Fatalf("commands[0].AckedAt = %v, want %v", got[0].AckedAt, acked)
	}
	// NULL delivered_at/acked_at 必须扫成 nil 指针,而非零值时间。
	if got[1].DeliveredAt != nil || got[1].AckedAt != nil {
		t.Fatalf("commands[1] nullable times = %v/%v, want nil/nil", got[1].DeliveredAt, got[1].AckedAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListCommandsNoFilterEmpty(t *testing.T) {
	mock, pg := newMock(t)

	// 无过滤时占位符收缩为 $1(org)、$2(limit)、$3(offset)。Limit=0 -> DefaultCommandLimit;
	// Offset<0 -> 0。空结果集须返回非 nil 空切片。
	pattern := `FROM agent_commands WHERE org_id=\$1::uuid ` +
		`ORDER BY created_at DESC, id DESC LIMIT \$4 OFFSET \$5`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxCommandReasonBytes, MaxCommandDetailBytes, DefaultCommandLimit, 0).
		WillReturnRows(pgxmock.NewRows(cmdViewCols))

	got, err := pg.ListCommands(context.Background(), CommandQuery{OrgID: "org-1", Offset: -3})
	if err != nil {
		t.Fatalf("ListCommands: %v", err)
	}
	if got == nil {
		t.Fatal("ListCommands returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d commands, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListCommandsCompositeCursor(t *testing.T) {
	mock, pg := newMock(t)
	before := time.Date(2026, 8, 18, 2, 3, 4, 500000000, time.UTC)
	pattern := `(?s)FROM agent_commands WHERE org_id=\$1::uuid AND agent_id=\$4::uuid ` +
		`AND action = ANY\(\$5::response_type_t\[\]\) AND status = ANY\(\$6::agent_command_status\[\]\) ` +
		`AND \(created_at < \$7 OR \(created_at = \$7 AND id < \$8::uuid\)\) ` +
		`ORDER BY created_at DESC, id DESC LIMIT \$9`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxCommandReasonBytes, MaxCommandDetailBytes, testCommandAgentID,
			[]string{CmdBlockIP}, []string{CmdAcked}, before, testCommandID2, 2).
		WillReturnRows(pgxmock.NewRows(cmdViewCols).
			AddRow(testCommandID, testCommandAgentID, CmdBlockIP, testCommandPublicIP, "", CmdAcked, 1,
				"", "", before.Add(-time.Second), nil, nil, true))

	got, err := pg.ListCommands(context.Background(), CommandQuery{
		OrgID: "org-1", AgentID: testCommandAgentID, Action: []string{CmdBlockIP},
		Status: []string{CmdAcked}, Limit: 2, Before: before, BeforeID: testCommandID2,
	})
	if err != nil || len(got) != 1 || got[0].ID != testCommandID {
		t.Fatalf("commands=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListCommandsRejectsInvalidCursorBeforeQuery(t *testing.T) {
	tests := []CommandQuery{
		{OrgID: "org-1", Before: time.Now()},
		{OrgID: "org-1", BeforeID: testCommandID},
		{OrgID: "org-1", Before: time.Now(), BeforeID: "bad-id"},
		{OrgID: "org-1", Before: time.Now(), BeforeID: testCommandID, Offset: 1},
	}
	for i, query := range tests {
		mock, pg := newMock(t)
		got, err := pg.ListCommands(context.Background(), query)
		if !errors.Is(err, ErrInvalidCommandList) || got != nil {
			t.Fatalf("case %d commands=%#v err=%v", i, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("case %d unexpected query: %v", i, err)
		}
	}
}

func TestListCommandsRejectsInvalidProjectedRow(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery("FROM agent_commands WHERE org_id=\\$1::uuid").
		WithArgs("org-1", MaxCommandReasonBytes, MaxCommandDetailBytes, DefaultCommandLimit, 0).
		WillReturnRows(pgxmock.NewRows(cmdViewCols).
			AddRow(testCommandID, testCommandAgentID, CmdBlockIP, testCommandPublicIP, "", CmdPending, 0,
				"", "", created, nil, nil, true).
			AddRow(testCommandID2, testCommandAgentID, CmdBlockIP, testCommandPublicIP, "", CmdPending, 0,
				"", "", created, nil, nil, false))

	got, err := pg.ListCommands(context.Background(), CommandQuery{OrgID: "org-1"})
	if !errors.Is(err, ErrInvalidCommandList) || got != nil {
		t.Fatalf("commands=%#v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
