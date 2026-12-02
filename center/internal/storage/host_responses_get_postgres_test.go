package storage

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/pashagolub/pgxmock/v4"
)

// hostResponseViewColumns mirrors the 16-column projection returned by
// public.sentineledr_get_host_response，其中 source_request_id / restore_request_id
// 为可空 UUID 列。
var hostResponseViewColumns = []string{
	"id", "source_event_id", "server_id", "agent_id", "hostname", "action", "escalate",
	"status", "created_at", "approval_expires_at", "approved_at", "delivered_at",
	"executing_at", "completed_at", "source_request_id", "restore_request_id",
}

// hostResponseViewRow 构造一条 prepared 状态的视图行，四个可选时间戳恒 NULL，
// 两个 linkage UUID 列由入参决定 NULL(nil)或具体值。
func hostResponseViewRow(action string, sourceRequestID, restoreRequestID any) *pgxmock.Rows {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return pgxmock.NewRows(hostResponseViewColumns).AddRow(
		testHostResponseID, int64(95), testHostResponseServer, testHostResponseAgent,
		testHostResponseHost, action, false, HostResponsePrepared, now, now.Add(5*time.Minute),
		nil, nil, nil, nil, sourceRequestID, restoreRequestID,
	)
}

// TestGetHostResponseAcceptsNullLinkageColumns 锁定回归:可空 UUID linkage 列返回
// SQL NULL 时,GetHostResponse 必须成功并把对应字段呈现为 ""(而非因 pgx
// "cannot scan NULL into *string" 报错→整个管理面 500)。覆盖三种可达 NULL 组合。
func TestGetHostResponseAcceptsNullLinkageColumns(t *testing.T) {
	restoreUUID := "95000000-0000-4000-8000-0000000000aa"
	cases := []struct {
		name        string
		action      string
		source      any
		restore     any
		wantSource  string
		wantRestore string
	}{
		{
			name:   "quarantine prepared both null",
			action: HostResponseQuarantineFile,
			source: nil, restore: nil, wantSource: "", wantRestore: "",
		},
		{
			name:   "restore file source set restore null",
			action: HostResponseRestoreFile,
			source: testHostResponseSource, restore: nil,
			wantSource: testHostResponseSource, wantRestore: "",
		},
		{
			name:   "quarantine with descended restore",
			action: HostResponseQuarantineFile,
			source: nil, restore: restoreUUID,
			wantSource: "", wantRestore: restoreUUID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery(`sentineledr_get_host_response`).
				WithArgs(testHostResponseOrg, testHostResponseID).
				WillReturnRows(hostResponseViewRow(tc.action, tc.source, tc.restore))
			view, err := pg.GetHostResponse(context.Background(), testHostResponseOrg, testHostResponseID)
			if err != nil {
				t.Fatalf("GetHostResponse errored on NULL linkage columns: %v", err)
			}
			if view.SourceRequestID != tc.wantSource || view.RestoreRequestID != tc.wantRestore {
				t.Fatalf("linkage = (%q,%q), want (%q,%q)",
					view.SourceRequestID, view.RestoreRequestID, tc.wantSource, tc.wantRestore)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("expectations: %v", err)
			}
		})
	}
}

// TestPgxNullUUIDScanSemantics 是本修复的**真正 falsifying 回归守卫**:上面的 pgxmock
// 测试对本 bug 不可证伪(pgxmock 不复现真实 pgx 的 NULL-scan 语义,这正是 bug 当初得以
// 上线的原因)。此测试直接用 pgx 的 pgtype.Map 对 UUID 列的两种 wire 格式(text/binary)
// 断言底层真值:把 SQL NULL 扫进裸 *string 必然报 "cannot scan NULL into *string"
// (→GetHostResponse 整读 500),而扫进 pgtype.Text 成功且 Valid=false。若未来 pgx 升级
// 改变此语义、或有人依赖(不可证伪的)pgxmock 测试把承接类型"简化"回 *string,此测试即失败。
func TestPgxNullUUIDScanSemantics(t *testing.T) {
	m := pgtype.NewMap()
	formats := []struct {
		name string
		code int16
	}{
		{"text", pgtype.TextFormatCode},
		{"binary", pgtype.BinaryFormatCode},
	}
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			// 裸 *string 承接 NULL → 必然报错(生产旧代码的崩溃根因)。
			var s string
			if err := m.Scan(pgtype.UUIDOID, f.code, nil, &s); err == nil {
				t.Fatalf("scanning NULL uuid into *string unexpectedly succeeded (s=%q); "+
					"pgx NULL-scan semantics changed — the GetHostResponse fix may be moot", s)
			} else if !strings.Contains(err.Error(), "cannot scan NULL") {
				t.Fatalf("unexpected error scanning NULL into *string: %v", err)
			}
			// pgtype.Text 承接 NULL → 成功,Valid=false(修复采用的承接类型)。
			var txt pgtype.Text
			if err := m.Scan(pgtype.UUIDOID, f.code, nil, &txt); err != nil {
				t.Fatalf("scanning NULL uuid into pgtype.Text errored: %v", err)
			}
			if txt.Valid {
				t.Fatalf("pgtype.Text.Valid = true for NULL, want false")
			}
			if txt.String != "" {
				t.Fatalf("pgtype.Text.String = %q for NULL, want empty", txt.String)
			}
		})
	}
}
