package migrate

import (
	"fmt"
	"strings"
	"testing"
)

// m4509aEvidenceViews 是 0107 逐一改写的 11 个专项证据 View（0058 WebLog 与 0066 站点隔离只在
// Go 读侧修正，View 不得被触碰）。
var m4509aEvidenceViews = []string{
	"ssh", "fim", "honeypot", "webshell", "persistence", "ssh_residency", "security_baseline",
	"privilege_surface", "wordpress_integrity", "eyoucms_integrity", "inventory_snapshot",
}

// m4509aFragment 取出 0107 中 `$<view>_<kind>_<n>$...$<view>_<kind>_<n>$` 常量；定界符必须恰好两个。
func m4509aFragment(t *testing.T, sql, view, kind string, n int) (string, bool) {
	t.Helper()
	delimiter := fmt.Sprintf("$%s_%s_%d$", view, kind, n)
	switch strings.Count(sql, delimiter) {
	case 0:
		return "", false
	case 2:
	default:
		t.Fatalf("migration 0107 fragment delimiter %s count=%d, want 2", delimiter, strings.Count(sql, delimiter))
	}
	start := strings.Index(sql, delimiter) + len(delimiter)
	end := strings.Index(sql[start:], delimiter)
	return sql[start : start+end], true
}

// TestEventEvidenceProducerShapeMigration 锁定 0107 的静态契约（M4.509a）：每个 View 独立按
// pg_get_viewdef 的确切片段替换、幂等、其它形态 55000、逐字复读并核对 security_barrier；
// 只按原样重申 PUBLIC 撤销与 API SELECT；每个新片段相对旧片段只做本里程碑声明的改动。
func TestEventEvidenceProducerShapeMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0107_event_evidence_producer_shape_alignment.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	if strings.Contains(sql, "\r") {
		t.Fatal("migration 0107 must use LF only; CR would break exact pg_get_viewdef fragments")
	}
	if n := strings.Count(sql, "DO $migration$"); n != len(m4509aEvidenceViews) {
		t.Fatalf("migration 0107 DO block count=%d, want one per view (%d)", n, len(m4509aEvidenceViews))
	}
	for required, want := range map[string]int{
		"ERRCODE='55000'":                    4 * len(m4509aEvidenceViews),
		"'WITH (security_barrier=true) AS '": len(m4509aEvidenceViews),
		"current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE": len(m4509aEvidenceViews),
		"COALESCE('security_barrier=true'=ANY(c.reloptions), false)":                      len(m4509aEvidenceViews),
		"IF applied = cardinality(olds) THEN\n    RETURN;":                                len(m4509aEvidenceViews),
		"IF applied <> 0 THEN":                        len(m4509aEvidenceViews),
		"position(olds[i] IN current_definition) = 0": len(m4509aEvidenceViews),
		"length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])": len(m4509aEvidenceViews),
	} {
		if n := strings.Count(sql, required); n != want {
			t.Fatalf("migration 0107 contains %q %d times, want %d", required, n, want)
		}
	}
	if n := strings.Count(strings.ToUpper(sql), "GRANT "); n != len(m4509aEvidenceViews) {
		t.Fatalf("migration 0107 GRANT count=%d, want only the restated API SELECTs", n)
	}
	if n := strings.Count(strings.ToUpper(sql), "REVOKE "); n != len(m4509aEvidenceViews) {
		t.Fatalf("migration 0107 REVOKE count=%d, want only the restated PUBLIC revocations", n)
	}

	fragments := map[string][][2]string{}
	for _, view := range m4509aEvidenceViews {
		target := "api_event_" + view + "_evidence"
		for required, want := range map[string]int{
			"pg_get_viewdef('public." + target + "'::regclass, true)":    2,
			"'CREATE OR REPLACE VIEW public." + target + " '":            1,
			"WHERE c.oid='public." + target + "'::regclass;":             1,
			"REVOKE ALL ON " + target + " FROM PUBLIC;":                  1,
			"GRANT SELECT ON " + target + " TO \"sentineledr-api\";":     1,
			"MESSAGE='" + view + " event evidence projection fragment":   1,
			"MESSAGE='" + view + " event evidence projection is partial": 1,
		} {
			if n := strings.Count(sql, required); n != want {
				t.Fatalf("migration 0107 view %s contains %q %d times, want %d", view, required, n, want)
			}
		}
		for n := 1; ; n++ {
			oldFragment, hasOld := m4509aFragment(t, sql, view, "old", n)
			newFragment, hasNew := m4509aFragment(t, sql, view, "new", n)
			if !hasOld && !hasNew {
				break
			}
			if !hasOld || !hasNew || oldFragment == "" || newFragment == "" || oldFragment == newFragment {
				t.Fatalf("migration 0107 view %s fragment %d is not a complete old/new pair", view, n)
			}
			// 已应用判定要求“旧片段消失且新片段恰一次”，两者互相包含会让幂等与失败关闭判定失真。
			if strings.Contains(newFragment, oldFragment) || strings.Contains(oldFragment, newFragment) {
				t.Fatalf("migration 0107 view %s fragment %d old/new contain each other", view, n)
			}
			fragments[view] = append(fragments[view], [2]string{oldFragment, newFragment})
		}
		if len(fragments[view]) == 0 {
			t.Fatalf("migration 0107 view %s has no fragments", view)
		}
		// 每个 DO 块只能改写自身 View，且必须把本块声明的全部片段纳入替换与已应用判定。
		block := m4509aBlock(t, sql, target)
		for _, required := range []string{
			fmt.Sprintf("olds CONSTANT TEXT[] := ARRAY[%s];", m4509aArrayList("old", len(fragments[view]))),
			fmt.Sprintf("news CONSTANT TEXT[] := ARRAY[%s];", m4509aArrayList("new", len(fragments[view]))),
			"$" + view + "_old_1$",
		} {
			if !strings.Contains(block, required) {
				t.Fatalf("migration 0107 view %s block does not cover every fragment: missing %q", view, required)
			}
		}
		if n := strings.Count(block, "_evidence"); n != 4 {
			t.Fatalf("migration 0107 view %s block references %d evidence views, want only its own 4 references", view, n)
		}
	}

	// 每个新片段只能是旧片段上本里程碑声明的确切改动。
	replaced := func(view string, index int, from, to string) {
		t.Helper()
		pair := fragments[view][index]
		if !strings.Contains(pair[0], from) || pair[1] != strings.Replace(pair[0], from, to, 1) {
			t.Fatalf("migration 0107 %s fragment %d must only replace %q with %q:\nold=%s\nnew=%s",
				view, index+1, from, to, pair[0], pair[1])
		}
	}
	contains := func(view string, index int, needles ...string) {
		t.Helper()
		for _, needle := range needles {
			if !strings.Contains(fragments[view][index][1], needle) {
				t.Fatalf("migration 0107 %s fragment %d missing %q", view, index+1, needle)
			}
		}
	}
	m4509aCount(t, fragments, map[string]int{
		"ssh": 2, "fim": 5, "honeypot": 4, "webshell": 3, "persistence": 1, "ssh_residency": 3,
		"security_baseline": 4, "privilege_surface": 2, "wordpress_integrity": 1,
		"eyoucms_integrity": 6, "inventory_snapshot": 3,
	})

	// A1 SSH：投影 16→64 字节；成功登录方法只追加 keyboard-interactive 与小写子方式正则。
	replaced("ssh", 0, "<= 16 THEN", "<= 64 THEN")
	replaced("ssh", 1, "(projected.auth_method = ANY (ARRAY['password'::text, 'publickey'::text]))",
		"((projected.auth_method = ANY (ARRAY['password'::text, 'publickey'::text, 'keyboard-interactive'::text])) OR projected.auth_method ~ '^keyboard-interactive/[a-z][a-z0-9_-]{0,31}$'::text)")

	// A2 FIM：op 集合与“无 old_hash”分支只追加 attributes；新条件 NULL 安全；映射逐行固定。
	replaced("fim", 0, "'deleted'::text]))", "'deleted'::text, 'attributes'::text]))")
	contains("fim", 1, "ARRAY['added'::text, 'deleted'::text, 'attributes'::text]",
		"COALESCE(projected.operation <> 'attributes'::text OR jsonb_typeof((e.data -> 'detail'::text) -> 'old_mode'::text) = 'number'::text",
		"-> 'old_uid'::text) = 'number'::text", "-> 'old_gid'::text) = 'number'::text, false) AND")
	contains("fim", 2, "COALESCE(NOT (e.data -> 'detail'::text) ? 'gained_setid'::text OR jsonb_typeof((e.data -> 'detail'::text) -> 'gained_setid'::text) = 'boolean'::text AND ((e.data -> 'detail'::text) ->> 'gained_setid'::text) = 'true'::text",
		"-> 'old_mode'::text) = 'number'::text, false) AND")
	contains("fim", 3, "THEN ((e.data -> 'detail'::text) ->> 'gained_setid'::text)::boolean", "ELSE false", "END AS gained_setid) projected")
	oldRows := fragments["fim"][4][0]
	for _, row := range []string{
		"('added'::text,false,'New file created'::text,'low'::text,20)",
		"('added'::text,true,'New sensitive file created'::text,'high'::text,80)",
		"('modified'::text,false,'File modified'::text,'low'::text,15)",
		"('modified'::text,true,'Sensitive file modified'::text,'high'::text,70)",
		"('deleted'::text,false,'File removed'::text,'low'::text,10)",
		"('deleted'::text,true,'File removed'::text,'low'::text,10)",
	} {
		if !strings.Contains(oldRows, row) {
			t.Fatalf("migration 0107 FIM old mapping missing %s", row)
		}
		// 原六行以 gained_setid=false 逐字保留（插在敏感度之后）。
		sensitivity := "::text,false,'"
		if strings.Contains(row, "::text,true,'") {
			sensitivity = "::text,true,'"
		}
		contains("fim", 4, strings.Replace(row, sensitivity, strings.TrimSuffix(sensitivity, "'")+"false,'", 1))
	}
	contains("fim", 4,
		"('modified'::text,false,true,'File modified and gained setuid/setgid bit'::text,'high'::text,75)",
		"('modified'::text,true,true,'File modified and gained setuid/setgid bit'::text,'high'::text,75)",
		"('attributes'::text,false,false,'File permissions or ownership changed'::text,'low'::text,15)",
		"('attributes'::text,true,false,'Sensitive file permissions or ownership changed'::text,'high'::text,65)",
		"('attributes'::text,false,true,'File gained setuid/setgid bit'::text,'high'::text,75)",
		"('attributes'::text,true,true,'File gained setuid/setgid bit'::text,'high'::text,75)",
		"expected(operation, sensitive, gained_setid, title, severity, score)",
		"AND expected.gained_setid = projected.gained_setid")
	if n := strings.Count(fragments["fim"][4][1], "('"); n != 12 {
		t.Fatalf("migration 0107 FIM mapping rows=%d, want 12", n)
	}

	// A3 蜜罐：capacity_exceeded 独立分支，既有分支前缀/后缀逐字保留，新列只追加在末尾。
	contains("honeypot", 0, "WHEN a.title = 'Honeypot discovery capacity exceeded'::text THEN 'capacity_exceeded'::text")
	contains("honeypot", 1, "projected.kind = 'capacity_exceeded'::text AND a.title = 'Honeypot discovery capacity exceeded'::text AND a.severity = 'medium'::text AND a.score = 50",
		"jsonb_object_keys(jsonb_object_keys))) = 6 AND projected.rule = 'hp_capacity_exceeded'::text AND projected.category = 'operational'::text AND projected.attack_type = 'honeypot_tripwire'::text AND dirs_check.baseline_dirs_ok AND NOT e.data ? 'entities'::text AND e.trace_key IS NULL",
		"projected.max_entries::numeric >= 1::numeric AND projected.max_entries::numeric <= 4096::numeric",
		"projected.max_decoys::numeric >= 1::numeric AND projected.max_decoys::numeric <= 256::numeric")
	for _, edge := range []string{"e.trace_key IS NULL OR ", " OR expected.rule IS NOT NULL AND a.title = expected.title"} {
		if !strings.Contains(fragments["honeypot"][1][0], edge) || !strings.Contains(fragments["honeypot"][1][1], edge) {
			t.Fatalf("migration 0107 honeypot branch lost existing boundary %q", edge)
		}
	}
	contains("honeypot", 2, "END AS max_entries,", "END AS max_decoys) projected")
	if !strings.HasPrefix(fragments["honeypot"][3][1], "END) AS fields_ok,\n") ||
		!strings.HasSuffix(fragments["honeypot"][3][1], "END AS max_decoys\n   FROM events e") {
		t.Fatalf("migration 0107 honeypot new columns must be appended after fields_ok: %s", fragments["honeypot"][3][1])
	}

	// A4 WebShell：上限两处 20→24；白名单只追加 4 个 AST 规则 ID。
	replaced("webshell", 0, "<= 20", "<= 24")
	replaced("webshell", 1, "<= 20", "<= 24")
	replaced("webshell", 2, "'silenced_errors'::text]", "'silenced_errors'::text, 'ast_tainted_eval'::text, 'ast_tainted_command'::text, 'ast_tainted_include'::text, 'ast_user_callable'::text]")

	// B5 提权面：两处 ORDER BY 显式字节序。
	replaced("privilege_surface", 0, "ORDER BY cap.cap)", `ORDER BY (cap.cap COLLATE "C"))`)
	replaced("privilege_surface", 1, "ORDER BY cap.cap)", `ORDER BY (cap.cap COLLATE "C"))`)

	// B6 持久化：账户名与 0060 同一取值域。
	replaced("persistence", 0, `'^[a-z_][a-z0-9_.-]{0,126}\$?$'`, `'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'`)

	// B7 SSH 驻留：服务名两处与 detail 正则一处只加入 ~。
	for i := range fragments["ssh_residency"] {
		replaced("ssh_residency", i, "[A-Za-z0-9_.@-]", "[A-Za-z0-9_.@~-]")
	}

	// B8 安全基线：四处路径段加入 ~ 与 @，ssh_host_key 长度 >22 → >20。
	for i := range fragments["security_baseline"] {
		pair := fragments["security_baseline"][i]
		want := strings.Replace(pair[0], "[A-Za-z0-9._+-]", "[A-Za-z0-9._+~@-]", 1)
		if i == 2 {
			want = strings.Replace(want, "length(projected.target_path) > 22", "length(projected.target_path) > 20", 1)
		}
		if pair[1] != want || pair[1] == pair[0] {
			t.Fatalf("migration 0107 security_baseline fragment %d drift:\nold=%s\nnew=%s", i+1, pair[0], pair[1])
		}
	}

	// C10 WordPress：伪装 token 与采集器 uplPHPTokens 九项同步。
	replaced("wordpress_integrity", 0, "ARRAY['.php'::text, '.phtml'::text, '.phar'::text, '.pht'::text]",
		"ARRAY['.php'::text, '.php3'::text, '.php4'::text, '.php5'::text, '.php7'::text, '.phtml'::text, '.phar'::text, '.pht'::text, '.phps'::text]")

	// C11 EyouCMS：六处扩展正则末尾只追加 [. ]*。
	for i := range fragments["eyoucms_integrity"] {
		replaced("eyoucms_integrity", i, "phps)$'::text", "phps)[. ]*$'::text")
	}

	// C12 清单：8 MiB；Debian/Ubuntu 沿用原版本正则，其它生态改 RPM EVR；projected 加 OFFSET 0。
	replaced("inventory_snapshot", 0, "<= 1048576 AND", "<= 8388608 AND")
	contains("inventory_snapshot", 1,
		"WHEN projected.ecosystem ~~ 'Debian:%'::text OR projected.ecosystem ~~ 'Ubuntu:%'::text THEN (item.value ->> 'version'::text) !~ '^[A-Za-z0-9][A-Za-z0-9._:+~^-]*$'::text",
		"ELSE (item.value ->> 'version'::text) !~ '^([0-9]{1,20}:)?[A-Za-z0-9._+~^]*[A-Za-z0-9][A-Za-z0-9._+~^]*(-[A-Za-z0-9._+~^]*[A-Za-z0-9][A-Za-z0-9._+~^]*)?$'::text")
	replaced("inventory_snapshot", 2, "END AS component_values) projected", "END AS component_values\n         OFFSET 0) projected")

	lower := strings.ToLower(sql)
	for _, forbidden := range []string{
		"drop view", "alter view", "rename", "grant select (", "grant execute", " to public", "insert into",
		"update events", "delete from", "create or replace function", "security_invoker", "sentineledr-worker",
		"sentineledr-ingest", "api_event_weblog_evidence", "api_event_site_isolation_evidence",
		"api_event_assets", "api_event_process_evidence", "api_event_network_evidence",
		"api_event_cms_core_integrity_evidence", "api_event_cms_db_audit_evidence",
		"api_host_response_candidates", "pg_temp",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("migration 0107 touches forbidden object or authority %q", forbidden)
		}
	}
}

// m4509aBlock 返回改写 target 的那个 DO 块（从 `DO $migration$` 到 `$migration$;`）。
func m4509aBlock(t *testing.T, sql, target string) string {
	t.Helper()
	var found []string
	for _, part := range strings.Split(sql, "DO $migration$")[1:] {
		end := strings.Index(part, "\n$migration$;")
		if end < 0 {
			t.Fatal("migration 0107 DO block is not terminated")
		}
		if strings.Contains(part[:end], "'CREATE OR REPLACE VIEW public."+target+" '") {
			found = append(found, part[:end])
		}
	}
	if len(found) != 1 {
		t.Fatalf("migration 0107 has %d DO blocks for %s, want 1", len(found), target)
	}
	return found[0]
}

func m4509aArrayList(kind string, n int) string {
	items := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		items = append(items, fmt.Sprintf("%s_%d", kind, i))
	}
	return strings.Join(items, ", ")
}

func m4509aCount(t *testing.T, fragments map[string][][2]string, want map[string]int) {
	t.Helper()
	for view, n := range want {
		if len(fragments[view]) != n {
			t.Fatalf("migration 0107 view %s fragments=%d, want %d", view, len(fragments[view]), n)
		}
	}
}
