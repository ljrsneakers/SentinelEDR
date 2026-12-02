//go:build postgresintegration

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
)

// TestFindingNoOpForgedVersionHTTPIntegration 以真实 API LOGIN 槽 + 真实 Handler 证明 D-45 第 1 项：
// 目标状态/负责人已成立时，伪造的更大 expected 版本在单条与批量四个写入口都得到 409（修复前为
// 500），批量中同批其它真实变更不被部分提交；expected 等于当前版本的幂等重放仍为 200。
func TestFindingNoOpForgedVersionHTTPIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	owner, store := openAPIIntegrationStores(t, ctx)
	const (
		orgID      = "f5061000-0000-4000-8000-000000000001"
		actorID    = "f5061000-0000-4000-8000-000000000002"
		assigneeID = "f5061000-0000-4000-8000-000000000003"
		serverID   = "f5061000-0000-4000-8000-000000000004"
		findingA   = "f5061000-0000-4000-8000-00000000000a"
		findingB   = "f5061000-0000-4000-8000-00000000000b"
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupAPIIntegrationOrg(cleanupCtx, owner, orgID)
	}
	cleanup()
	defer cleanup()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4506-http')`, []any{orgID}},
		{`INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
			($1::uuid,$3::uuid,'m4506-http-actor','$argon2id$bounded','analyst',true),
			($2::uuid,$3::uuid,'m4506-http-assignee','$argon2id$bounded','analyst',true)`,
			[]any{actorID, assigneeID, orgID}},
		{`INSERT INTO findings
			(id,org_id,server_id,type,title,score,confidence,severity,status,version,assignee_user_id,assignee_version)
			VALUES ($1::uuid,$3::uuid,$4::uuid,'process','m4506-http-a',80,0.8,'high','investigating',4,$5::uuid,3),
			       ($2::uuid,$3::uuid,$4::uuid,'process','m4506-http-b',80,0.8,'high','open',1,NULL,1)`,
			[]any{findingA, findingB, orgID, serverID, assigneeID}},
	} {
		if _, err := owner.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	handler := NewFindingsHandler(store, discardLogger()).WithStatusWriter(store).WithBatchStatusWriter(store).
		WithAssignmentStore(store).WithBatchAssignmentWriter(store)
	mux := http.NewServeMux()
	handler.RegisterWrite(mux)
	handler.RegisterBatchWrite(mux)
	handler.RegisterAssignmentWrite(mux)
	issuer := newTestIssuer(t)
	serve := func(path, body string) (int, string) {
		t.Helper()
		rec := serveIntegrationJSON(t, mux, issuer, actorID, orgID, string(auth.RoleAnalyst),
			http.MethodPatch, path, body)
		return rec.Code, rec.Body.String()
	}

	for _, tc := range []struct {
		name, path, body string
		want             int
	}{
		{"single status forged", "/api/v1/findings/" + findingA + "/status",
			`{"status":"investigating","expected_version":5}`, http.StatusConflict},
		{"batch status forged", "/api/v1/findings/status/batch",
			`{"status":"investigating","items":[{"id":"` + findingA + `","expected_version":5},{"id":"` + findingB + `","expected_version":1}]}`,
			http.StatusConflict},
		{"single assignment forged", "/api/v1/findings/" + findingA + "/assignment",
			`{"assignee_user_id":"` + assigneeID + `","expected_assignment_version":4}`, http.StatusConflict},
		{"batch assignment forged", "/api/v1/findings/assignment/batch",
			`{"assignee_user_id":"` + assigneeID + `","items":[{"id":"` + findingA + `","expected_assignment_version":4},{"id":"` + findingB + `","expected_assignment_version":1}]}`,
			http.StatusConflict},
		{"single status equal replay", "/api/v1/findings/" + findingA + "/status",
			`{"status":"investigating","expected_version":4}`, http.StatusOK},
		{"single assignment equal replay", "/api/v1/findings/" + findingA + "/assignment",
			`{"assignee_user_id":"` + assigneeID + `","expected_assignment_version":3}`, http.StatusOK},
	} {
		if code, body := serve(tc.path, tc.body); code != tc.want {
			t.Fatalf("%s: status=%d body=%s want=%d", tc.name, code, body, tc.want)
		}
	}

	var statusB string
	var versionB, assigneeVersionB, versionA, assigneeVersionA, audits int64
	if err := owner.QueryRow(ctx, `SELECT
	       (SELECT status::text FROM findings WHERE id=$2::uuid),
	       (SELECT version FROM findings WHERE id=$2::uuid),
	       (SELECT assignee_version FROM findings WHERE id=$2::uuid),
	       (SELECT version FROM findings WHERE id=$3::uuid),
	       (SELECT assignee_version FROM findings WHERE id=$3::uuid),
	       (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid)`, orgID, findingB, findingA).
		Scan(&statusB, &versionB, &assigneeVersionB, &versionA, &assigneeVersionA, &audits); err != nil {
		t.Fatalf("observe: %v", err)
	}
	if statusB != "open" || versionB != 1 || assigneeVersionB != 1 || versionA != 4 || assigneeVersionA != 3 || audits != 0 {
		t.Fatalf("persisted B=(%s,v%d,av%d) A=(v%d,av%d) audits=%d; forged requests must commit nothing",
			statusB, versionB, assigneeVersionB, versionA, assigneeVersionA, audits)
	}
}
