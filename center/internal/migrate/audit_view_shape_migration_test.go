package migrate

import (
	"strings"
	"testing"
)

// migrationDollarConstant 取出 `$tag$...$tag$` 美元引号常量的正文；同名定界符必须恰好两个。
func migrationDollarConstant(t *testing.T, sql, tag string) string {
	t.Helper()
	delimiter := "$" + tag + "$"
	if n := strings.Count(sql, delimiter); n != 2 {
		t.Fatalf("migration 0106 fragment delimiter %s count=%d, want 2", delimiter, n)
	}
	start := strings.Index(sql, delimiter) + len(delimiter)
	end := strings.Index(sql[start:], delimiter)
	return sql[start : start+end]
}

// TestAuditViewDefaultOrgAndUpgradeFinalizeShapeMigration 锁定 0106 的静态契约（M4.494a）：
// 只按 pg_get_viewdef 的确切片段改写私有 v5 的 ai_setting 分支与私有 v7 的 agent_upgrade
// 分支；前者只把 target_id 形状正则放宽为规范小写任意版本 UUID、保留 target_id=org_id 绑定，
// 后者新增 finalize 的独立 7 键路径且不改动系统终态路径；不改写入格式、不放宽任何审计读权限。
func TestAuditViewDefaultOrgAndUpgradeFinalizeShapeMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0106_audit_view_default_org_and_upgrade_finalize_shape.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	if strings.Contains(sql, "\r") {
		t.Fatal("migration 0106 must use LF only; CR would break exact pg_get_viewdef fragments")
	}
	for required, want := range map[string]int{
		"pg_get_viewdef('public.api_audit_activity_v5'::regclass, true)":                  2,
		"pg_get_viewdef('public.api_audit_activity_v7'::regclass, true)":                  2,
		"'CREATE OR REPLACE VIEW public.api_audit_activity_v5 '":                          1,
		"'CREATE OR REPLACE VIEW public.api_audit_activity_v7 '":                          1,
		"'WITH (security_barrier=true) AS '":                                              2,
		"ERRCODE='55000'":                                                                 4,
		"current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE": 2,
		"COALESCE('security_barrier=true'=ANY(c.reloptions), false)":                      2,
		`REVOKE ALL ON api_audit_activity_v5 FROM PUBLIC;`:                                1,
		`REVOKE ALL ON api_audit_activity_v5 FROM "sentineledr-api";`:                     1,
		`REVOKE ALL ON api_audit_activity_v7 FROM PUBLIC;`:                                1,
		`REVOKE ALL ON api_audit_activity_v7 FROM "sentineledr-api";`:                     1,
		`REVOKE ALL ON api_audit_activity FROM PUBLIC;`:                                   1,
		`GRANT SELECT ON api_audit_activity TO "sentineledr-api";`:                        1,
	} {
		if n := strings.Count(sql, required); n != want {
			t.Fatalf("migration 0106 contains %q %d times, want %d", required, n, want)
		}
	}
	if n := strings.Count(strings.ToUpper(sql), "GRANT "); n != 1 {
		t.Fatalf("migration 0106 GRANT count=%d, want only the restated outer-view SELECT", n)
	}

	// D-32：只改形状正则（版本位/变体位），target_id=org_id::text 的组织绑定逐字保留。
	aiOld := migrationDollarConstant(t, sql, "ai_old")
	aiNew := migrationDollarConstant(t, sql, "ai_new")
	const rfcVersionedUUID = `'^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text`
	const canonicalUUID = `'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text`
	if !strings.Contains(aiOld, rfcVersionedUUID) || aiNew != strings.Replace(aiOld, rfcVersionedUUID, canonicalUUID, 1) {
		t.Fatalf("migration 0106 ai_setting fragment must change only the UUID shape regex:\nold=%s\nnew=%s", aiOld, aiNew)
	}
	for _, fragment := range []string{aiOld, aiNew} {
		if !strings.HasPrefix(fragment, "al.target_id = al.org_id::text AND al.target_id ~ ") {
			t.Fatalf("migration 0106 ai_setting fragment lost the target_id=org_id binding: %s", fragment)
		}
	}

	// D-33：键数只对“有操作者的 succeeded/rolled_back”改为 7，其余仍为 5。
	oldCount := migrationDollarConstant(t, sql, "old_count")
	newCount := migrationDollarConstant(t, sql, "new_count")
	if !strings.Contains(oldCount, "))) = 5 AND jsonb_typeof(al.detail -> 'version'::text)") {
		t.Fatalf("migration 0106 old key-count fragment=%s", oldCount)
	}
	for _, required := range []string{
		"WHEN al.user_id IS NOT NULL AND (al.action = ANY (ARRAY['agent_upgrade.succeeded'::text, 'agent_upgrade.rolled_back'::text])) THEN 7",
		"ELSE 5",
		"END AND jsonb_typeof(al.detail -> 'version'::text) = 'number'::text",
	} {
		if !strings.Contains(newCount, required) {
			t.Fatalf("migration 0106 new key-count fragment missing %q", required)
		}
	}

	// 系统终态析取项必须原样保留为新片段前缀；finalize 路径只能追加，不得引入 user_id IS NULL。
	oldTail := migrationDollarConstant(t, sql, "old_tail")
	newTail := migrationDollarConstant(t, sql, "new_tail")
	const systemRolledBack = "OR al.action = 'agent_upgrade.rolled_back'::text AND al.user_id IS NULL AND target_job.status = 'rolled_back'::agent_upgrade_status"
	if oldTail != systemRolledBack+") AS fields_ok," || !strings.HasPrefix(newTail, systemRolledBack+" OR ") ||
		!strings.HasSuffix(newTail, ") AS fields_ok,") {
		t.Fatalf("migration 0106 system terminal disjunct was not preserved verbatim:\nold=%s\nnew=%s", oldTail, newTail)
	}
	finalize := strings.TrimPrefix(newTail, systemRolledBack+" OR ")
	if strings.Contains(finalize, "IS NULL") {
		t.Fatalf("migration 0106 finalize path must require a non-NULL operator: %s", finalize)
	}
	for _, required := range []string{
		"al.user_id IS NOT NULL AND actor.id IS NOT NULL AND octet_length(actor.username) >= 1 AND octet_length(actor.username) <= 4096",
		"al.action = 'agent_upgrade.succeeded'::text AND target_job.status = 'succeeded'::agent_upgrade_status",
		"al.action = 'agent_upgrade.rolled_back'::text AND target_job.status = 'rolled_back'::agent_upgrade_status",
		"jsonb_typeof(al.detail -> 'claim_epoch'::text) = 'number'::text",
		"(al.detail -> 'claim_epoch'::text) = to_jsonb(target_job.claim_epoch)",
		"jsonb_typeof(al.detail -> 'observation_id'::text) = 'string'::text",
		"FROM agent_upgrade_reconciliation_observations target_observation",
		"target_observation.id::text = (al.detail ->> 'observation_id'::text)",
		"target_observation.job_id = target_job.id",
		"target_observation.org_id = al.org_id",
		"target_observation.agent_id = target_job.agent_id",
		"target_observation.claim_epoch = target_job.claim_epoch",
		"target_observation.outcome = target_job.status::text",
		"target_observation.state_schema = 'sentineledr-agent-release-state-v2'::text",
		"target_observation.state_status = target_job.status::text",
		"(target_observation.current_fact ->> 'sha256'::text) = target_observation.release_sha256",
		"(target_observation.current_fact ->> 'sha256'::text) = target_observation.known_good_sha256",
	} {
		if !strings.Contains(finalize, required) {
			t.Fatalf("migration 0106 finalize path missing %q", required)
		}
	}

	lower := strings.ToLower(sql)
	for _, forbidden := range []string{
		"on audit_logs", "grant select (", "drop view", "alter view", "rename", "insert into",
		"update audit_logs", "delete from", "create or replace function", "grant execute", " to public",
		"sentineledr_finalize_agent_upgrade_reconciliation(", "security_invoker",
		"api_audit_activity_v1", "api_audit_activity_v2", "api_audit_activity_v3",
		"api_audit_activity_v4", "api_audit_activity_v6",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("migration 0106 touches forbidden object, branch or authority %q", forbidden)
		}
	}
}
