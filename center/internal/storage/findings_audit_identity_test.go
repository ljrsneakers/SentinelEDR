package storage

import (
	"regexp"
	"strings"
	"testing"
)

// pgxmock 以正则匹配 SQL（空白先折叠为单个空格）。两条模式锁定 M4.493a 的写侧形态：
// 先从 audit_logs 的 identity 序列预分配 id，OVERRIDING SYSTEM VALUE 写入同一值，
// RETURNING 只返回常量，结果行只来自预分配值与插入完成的连接。
const (
	findingStatusAuditInsertPattern = `^WITH allocated AS MATERIALIZED \( SELECT nextval\(pg_get_serial_sequence\('public\.audit_logs','id'\)\) AS id \), ` +
		`audited AS \( INSERT INTO audit_logs \(id,org_id,user_id,action,target_type,target_id,detail\) OVERRIDING SYSTEM VALUE ` +
		`SELECT allocated\.id,.*'finding\.status_changed','finding',.* FROM allocated RETURNING 1 AS committed \) ` +
		`SELECT allocated\.id FROM allocated CROSS JOIN audited$`
	findingAssignmentAuditInsertPattern = `^WITH allocated AS MATERIALIZED \( SELECT nextval\(pg_get_serial_sequence\('public\.audit_logs','id'\)\) AS id \), ` +
		`audited AS \( INSERT INTO audit_logs \(id,org_id,user_id,action,target_type,target_id,detail\) OVERRIDING SYSTEM VALUE ` +
		`SELECT allocated\.id,.*'finding\.assignee_changed','finding',.* FROM allocated RETURNING 1 AS committed \) ` +
		`SELECT allocated\.id FROM allocated CROSS JOIN audited$`
)

// TestFindingAuditInsertsNeverReadAuditColumns 锁定 M4.493a：0069 起 API capability 不具备
// audit_logs 任何列的 SELECT，而 RETURNING 引用列需要 SELECT 权限。两条会派生通知的审计写入
// 只能预分配 identity，整条语句只允许一个 RETURNING 且它不得引用任何审计列；也不得退回依赖
// 会话状态的 currval/lastval。detail 的键集合与 JSON null 写入格式保持不变（0105 据此校验）。
func TestFindingAuditInsertsNeverReadAuditColumns(t *testing.T) {
	cases := map[string]struct {
		sql     string
		pattern string
		detail  string
	}{
		"status": {
			sql:     findingStatusAuditInsertSQL,
			pattern: findingStatusAuditInsertPattern,
			detail: "jsonb_build_object( 'from_status',$4::text,'to_status',$5::text, " +
				"'from_version',$6::bigint,'to_version',$7::bigint )",
		},
		"assignment": {
			sql:     findingAssignmentAuditInsertSQL,
			pattern: findingAssignmentAuditInsertPattern,
			detail: "jsonb_build_object( 'from_assignee_user_id',$4::text,'to_assignee_user_id',$5::text, " +
				"'from_assignment_version',$6::bigint,'to_assignment_version',$7::bigint )",
		},
	}
	returning := regexp.MustCompile(`(?i)\bRETURNING\b`)
	for name, tc := range cases {
		compact := strings.Join(strings.Fields(tc.sql), " ")
		if !regexp.MustCompile(tc.pattern).MatchString(compact) {
			t.Fatalf("%s audit insert does not match the preallocated identity contract: %s", name, compact)
		}
		if got := returning.FindAllStringIndex(compact, -1); len(got) != 1 ||
			!strings.Contains(compact, " FROM allocated RETURNING 1 AS committed )") {
			t.Fatalf("%s audit insert must RETURNING only the constant committed marker: %s", name, compact)
		}
		if !strings.Contains(compact, tc.detail) {
			t.Fatalf("%s audit detail shape changed: %s", name, compact)
		}
		lower := strings.ToLower(compact)
		for _, forbidden := range []string{"returning id", "returning *", "returning audit", "currval", "lastval"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s audit insert reads back audit identity via %q: %s", name, forbidden, compact)
			}
		}
	}
}
