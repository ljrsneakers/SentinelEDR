package storage

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// findingAssignmentLockPattern 是 pgxmock（空白折叠为单个空格）匹配加锁负责人投影的模式：
// 行锁只能出现在仅读 findings 的 MATERIALIZED CTE 内，users 关联只能在外层（M4.500a）。
const findingAssignmentLockPattern = `^WITH locked AS MATERIALIZED \( SELECT id,org_id,assignee_user_id,assignee_version ` +
	`FROM findings WHERE id=\$1::uuid AND org_id=\$2::uuid FOR UPDATE \) SELECT f\.id::text,.* ` +
	`FROM locked f LEFT JOIN users u ON u\.id=f\.assignee_user_id AND u\.org_id=f\.org_id$`

// TestFindingAssignmentLockQueryLocksBeforeJoiningUsers 锁定 D-40 修复的 SQL 形态：
// `LEFT JOIN users … FOR UPDATE OF f` 在等锁唤醒后由 EvalPlanQual 沿用 users 旧匹配行，
// 新负责人被空扩展而 fields_ok=false。加锁路径必须先在物化 CTE 中只锁 findings，
// 外层再以锁后最新行关联 users；投影与 fields_ok 校验必须与无锁读取逐字共用。
func TestFindingAssignmentLockQueryLocksBeforeJoiningUsers(t *testing.T) {
	lock := strings.Join(strings.Fields(findingAssignmentLockSQL), " ")
	read := strings.Join(strings.Fields(findingAssignmentReadSQL), " ")
	projection := strings.Join(strings.Fields(findingAssignmentProjectionSQL), " ")

	if !regexp.MustCompile(findingAssignmentLockPattern).MatchString(lock) {
		t.Fatalf("lock query does not lock findings inside a materialized CTE before joining users: %s", lock)
	}
	upper := strings.ToUpper(lock)
	if strings.Count(upper, "FOR UPDATE") != 1 || strings.Contains(upper, "FOR UPDATE OF") ||
		strings.Contains(upper, "FOR SHARE") || strings.Contains(upper, "FOR NO KEY") {
		t.Fatalf("lock query must take exactly one unqualified findings row lock inside the CTE: %s", lock)
	}
	cteEnd := strings.Index(lock, " ) SELECT ")
	lockAt := strings.Index(lock, "FOR UPDATE")
	joinAt := strings.Index(lock, "LEFT JOIN users")
	if cteEnd < 0 || lockAt < 0 || joinAt < 0 || lockAt > cteEnd || joinAt < cteEnd ||
		strings.Contains(lock[:cteEnd], "users") {
		t.Fatalf("users must only be joined after the materialized findings lock: %s", lock)
	}
	if !strings.Contains(lock, projection) || !strings.Contains(read, projection) {
		t.Fatalf("lock and read paths must share the bounded projection verbatim")
	}

	// 无锁读取（GetFindingAssignment）保持 M4.248a 以来的既有语句逐字节不变。
	const legacyRead = `SELECT f.id::text,COALESCE(f.assignee_user_id::text,''),
       CASE WHEN f.assignee_user_id IS NULL THEN ''
            WHEN u.id IS NOT NULL AND octet_length(u.username) BETWEEN 1 AND $3 THEN u.username
            ELSE '' END,
       CASE WHEN f.assignee_user_id IS NULL THEN false
            ELSE COALESCE(u.is_active AND u.deleted_at IS NULL,false) END,
       f.assignee_version,
       (f.assignee_user_id IS NULL OR
         (u.id IS NOT NULL AND u.org_id=f.org_id AND octet_length(u.username) BETWEEN 1 AND $3))
  FROM findings f
  LEFT JOIN users u ON u.id=f.assignee_user_id AND u.org_id=f.org_id
 WHERE f.id=$1::uuid AND f.org_id=$2::uuid`
	if findingAssignmentReadSQL != legacyRead {
		t.Fatalf("read query drifted:\n got %s\nwant %s", findingAssignmentReadSQL, legacyRead)
	}

	// 两条路径必须分别发出上述常量，不能在调用处拼回 `… FOR UPDATE OF f`。
	for _, tc := range []struct {
		lock bool
		want string
	}{{lock: false, want: findingAssignmentReadSQL}, {lock: true, want: findingAssignmentLockSQL}} {
		capture := &assignmentSQLCapture{}
		_, err := queryFindingAssignment(context.Background(), capture, assignmentOrgID, assignmentFindingID, tc.lock)
		if !errors.Is(err, pgx.ErrNoRows) || capture.sql != tc.want || len(capture.args) != 3 ||
			capture.args[0] != assignmentFindingID || capture.args[1] != assignmentOrgID ||
			capture.args[2] != MaxLoginUsernameBytes {
			t.Fatalf("lock=%v issued sql=%q args=%v err=%v", tc.lock, capture.sql, capture.args, err)
		}
	}
}

// assignmentSQLCapture 记录 queryFindingAssignment 实际发出的语句与参数。
type assignmentSQLCapture struct {
	sql  string
	args []any
}

func (c *assignmentSQLCapture) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	c.sql, c.args = sql, args
	return assignmentNoRows{}
}

type assignmentNoRows struct{}

func (assignmentNoRows) Scan(...any) error { return pgx.ErrNoRows }
