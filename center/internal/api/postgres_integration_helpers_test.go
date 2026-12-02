//go:build postgresintegration

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// API 包的真实 PostgreSQL 集成测试（M4.506a）。变量约定与 storage 包一致：TEST_DATABASE_URL
// 为 bootstrap owner，仅写夹具/清理/观察；被测 Store 一律经 TEST_API_DATABASE_URL（部署
// sentineledr-api-a/-b LOGIN 槽）连接，并以生产 OpenPool 规范化，绝不回退 owner 池。
func openAPIIntegrationStores(t *testing.T, ctx context.Context) (storage.PgxPool, *storage.Postgres) {
	t.Helper()
	ownerURL, apiURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_API_DATABASE_URL")
	if ownerURL == "" || apiURL == "" {
		t.Fatal("TEST_DATABASE_URL and TEST_API_DATABASE_URL are required for postgresintegration")
	}
	cfg := storage.PostgresDialConfig{AllowPlaintext: os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") == "1"}
	owner, err := storage.OpenPool(ctx, ownerURL, cfg)
	if err != nil {
		t.Fatalf("open owner pool: %v", err)
	}
	t.Cleanup(func() { storage.ClosePool(owner) })
	apiPool, err := storage.OpenPool(ctx, apiURL, cfg)
	if err != nil {
		t.Fatalf("open api pool: %v", err)
	}
	t.Cleanup(func() { storage.ClosePool(apiPool) })
	var currentUser, sessionUser string
	if err := apiPool.QueryRow(ctx, `SELECT current_user, session_user`).Scan(&currentUser, &sessionUser); err != nil ||
		currentUser != "sentineledr-api" ||
		(sessionUser != "sentineledr-api-a" && sessionUser != "sentineledr-api-b") {
		t.Fatalf("api pool current_user=%q session_user=%q err=%v, want the deployed API LOGIN slot",
			currentUser, sessionUser, err)
	}
	return owner, storage.NewWithPool(apiPool, nil)
}

// serveIntegrationJSON 以真实 JWT 中间件签发的 claims 驱动一条 JSON 写请求。
func serveIntegrationJSON(t *testing.T, mux http.Handler, issuer *auth.Issuer, userID, orgID, role,
	method, path, body string,
) *httptest.ResponseRecorder {
	t.Helper()
	token, _, err := issuer.Issue(userID, orgID, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	auth.Middleware(issuer)(mux).ServeHTTP(rec, req)
	return rec
}

func cleanupAPIIntegrationOrg(ctx context.Context, owner storage.PgxPool, orgID string) {
	for _, statement := range []string{
		`DELETE FROM user_notifications WHERE org_id=$1::uuid`,
		`DELETE FROM audit_logs WHERE org_id=$1::uuid`,
		`DELETE FROM findings WHERE org_id=$1::uuid`,
		`DELETE FROM security_rules WHERE org_id=$1::uuid`,
		`DELETE FROM users WHERE org_id=$1::uuid`,
		`DELETE FROM organizations WHERE id=$1::uuid`,
	} {
		_, _ = owner.Exec(ctx, statement, orgID)
	}
}
