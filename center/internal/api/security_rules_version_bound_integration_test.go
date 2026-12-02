//go:build postgresintegration

package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/rules"
	"github.com/sentineledr/center/internal/storage"
)

// TestSecurityRuleVersionInt4BoundIntegration 以真实 API LOGIN 槽证明 D-45 第 7 项：
// security_rules.version 为 INT（int4），expected≥2^31 直接交给 Store 时在 pgx 参数编码处
// 失败、且不是任何受控 sentinel（Handler 必然映射 500）；API 边界修复后同一请求固定 400、零写入，
// 2147483647 仍到达 Store 并得到版本冲突 409，诚实版本照常 200。
func TestSecurityRuleVersionInt4BoundIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	owner, store := openAPIIntegrationStores(t, ctx)
	const (
		orgID   = "f5067000-0000-4000-8000-000000000001"
		adminID = "f5067000-0000-4000-8000-000000000002"
		ruleID  = "f5067000-0000-4000-8000-00000000000a"
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		cleanupAPIIntegrationOrg(cleanupCtx, owner, orgID)
	}
	cleanup()
	defer cleanup()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4506-rules')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
		VALUES ($1::uuid,$2::uuid,'m4506-rules-admin','$argon2id$bounded','admin',true)`, adminID, orgID); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO security_rules(id,org_id,name,category,conditions,score,severity,enabled)
		VALUES ($1::uuid,$2::uuid,'m4506-rule','ssh','{"schema":"event-v1","min_source_score":60}'::jsonb,85,'high',true)`,
		ruleID, orgID); err != nil {
		t.Fatalf("seed rule: %v", err)
	}

	// 根因：直接 Store 调用（绕过 API 边界）得到非受控错误，Handler 的 writeStoreError 只能落入 500。
	input, err := rules.NormalizeAndValidate(rules.Input{
		Name: "m4506-rule", Category: "ssh", Score: 85, Severity: "high", Enabled: true,
		Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, storeErr := store.UpdateSecurityRule(ctx, orgID, adminID, ruleID, 1<<31, input)
	for _, sentinel := range []error{storage.ErrSecurityRuleNameConflict, storage.ErrSecurityRuleVersionConflict,
		storage.ErrSecurityRuleEnabledCapacity, storage.ErrSecurityRuleActorUnauthorized} {
		if storeErr == nil || errors.Is(storeErr, sentinel) {
			t.Fatalf("direct store expected=2^31 err=%v; want an uncontrolled (500-class) error", storeErr)
		}
	}

	mux := http.NewServeMux()
	NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
	issuer := newTestIssuer(t)
	body := func(version string) string {
		return `{"name":"m4506-rule","category":"ssh","conditions":{"min_source_score":60},"score":85,` +
			`"severity":"high","enabled":true,"version":` + version + `}`
	}
	for _, tc := range []struct {
		version string
		want    int
	}{
		{"2147483648", http.StatusBadRequest},
		{"9007199254740991", http.StatusBadRequest},
		{"2147483647", http.StatusConflict},
		{"1", http.StatusOK},
	} {
		rec := serveIntegrationJSON(t, mux, issuer, adminID, orgID, string(auth.RoleAdmin),
			http.MethodPut, "/api/v1/rules/"+ruleID, body(tc.version))
		if rec.Code != tc.want {
			t.Fatalf("version=%s status=%d body=%s want=%d", tc.version, rec.Code, rec.Body.String(), tc.want)
		}
	}
	var version, audits int64
	if err := owner.QueryRow(ctx, `SELECT version,
	       (SELECT count(*) FROM audit_logs WHERE org_id=$1::uuid AND action='security_rule.updated')
	  FROM security_rules WHERE id=$2::uuid`, orgID, ruleID).Scan(&version, &audits); err != nil {
		t.Fatalf("observe rule: %v", err)
	}
	if version != 2 || audits != 1 {
		t.Fatalf("rule version=%d audits=%d, want exactly one honest update", version, audits)
	}
}
