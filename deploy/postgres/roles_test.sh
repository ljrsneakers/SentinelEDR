#!/bin/sh
set -eu

# 在隔离 PostgreSQL 16 中运行。调用方先执行 roles.sh 与全部迁移，并提供与 dbroles
# 相同的 PG*/POSTGRES_* 环境。任何失败只输出固定测试类别，不回显口令或服务端正文。

fail() {
	printf 'postgres role test failed: %s\n' "$1" >&2
	exit 1
}

owner_password=${PGPASSWORD-}
[ -n "$owner_password" ] || fail configuration

POSTGRES_MIGRATOR_ACTIVE_SLOT=${POSTGRES_MIGRATOR_ACTIVE_SLOT:-a}
POSTGRES_INGEST_ACTIVE_SLOT=${POSTGRES_INGEST_ACTIVE_SLOT:-a}
POSTGRES_API_ACTIVE_SLOT=${POSTGRES_API_ACTIVE_SLOT:-a}
POSTGRES_WORKER_ACTIVE_SLOT=${POSTGRES_WORKER_ACTIVE_SLOT:-a}
POSTGRES_ADMIN_ACTIVE_SLOT=${POSTGRES_ADMIN_ACTIVE_SLOT:-a}
POSTGRES_REPLAY_ACTIVE_SLOT=${POSTGRES_REPLAY_ACTIVE_SLOT:-a}
POSTGRES_RETIRE_ACTIVE_SLOT=${POSTGRES_RETIRE_ACTIVE_SLOT:-a}

active_slot_for() {
	case "$1" in
		sentineledr-migrate) printf '%s' "$POSTGRES_MIGRATOR_ACTIVE_SLOT" ;;
		sentineledr-ingest) printf '%s' "$POSTGRES_INGEST_ACTIVE_SLOT" ;;
		sentineledr-api) printf '%s' "$POSTGRES_API_ACTIVE_SLOT" ;;
		sentineledr-worker) printf '%s' "$POSTGRES_WORKER_ACTIVE_SLOT" ;;
		sentineledr-admin) printf '%s' "$POSTGRES_ADMIN_ACTIVE_SLOT" ;;
		sentineledr-replay) printf '%s' "$POSTGRES_REPLAY_ACTIVE_SLOT" ;;
		sentineledr-retire) printf '%s' "$POSTGRES_RETIRE_ACTIVE_SLOT" ;;
		*) fail role ;;
	esac
}

login_for() {
	printf '%s-%s' "$1" "$(active_slot_for "$1")"
}

password_for() {
	case "$1" in
		sentineledr-migrate) printf '%s' "$POSTGRES_MIGRATOR_PASSWORD" ;;
		sentineledr-ingest) printf '%s' "$POSTGRES_INGEST_PASSWORD" ;;
		sentineledr-api) printf '%s' "$POSTGRES_API_PASSWORD" ;;
		sentineledr-worker) printf '%s' "$POSTGRES_WORKER_PASSWORD" ;;
		sentineledr-admin) printf '%s' "$POSTGRES_ADMIN_PASSWORD" ;;
		sentineledr-replay) printf '%s' "$POSTGRES_REPLAY_PASSWORD" ;;
		sentineledr-retire) printf '%s' "$POSTGRES_RETIRE_PASSWORD" ;;
		*) fail role ;;
	esac
}

previous_password_for() {
	case "$1" in
		sentineledr-migrate) printf '%s' "${POSTGRES_MIGRATOR_PREVIOUS_PASSWORD-}" ;;
		sentineledr-ingest) printf '%s' "${POSTGRES_INGEST_PREVIOUS_PASSWORD-}" ;;
		sentineledr-api) printf '%s' "${POSTGRES_API_PREVIOUS_PASSWORD-}" ;;
		sentineledr-worker) printf '%s' "${POSTGRES_WORKER_PREVIOUS_PASSWORD-}" ;;
		sentineledr-admin) printf '%s' "${POSTGRES_ADMIN_PREVIOUS_PASSWORD-}" ;;
		sentineledr-replay) printf '%s' "${POSTGRES_REPLAY_PREVIOUS_PASSWORD-}" ;;
		sentineledr-retire) printf '%s' "${POSTGRES_RETIRE_PREVIOUS_PASSWORD-}" ;;
		*) fail role ;;
	esac
}

previous_login_for() {
	role=$1
	case "$(active_slot_for "$role")" in
		a) printf '%s-b' "$role" ;;
		b) printf '%s-a' "$role" ;;
		*) fail slot ;;
	esac
}

run_as() {
	role=$1
	sql=$2
	password=$(password_for "$role")
	login=$(login_for "$role")
	PGUSER="$login" PGPASSWORD="$password" psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet -c "$sql"
}

query_as() {
	role=$1
	sql=$2
	password=$(password_for "$role")
	login=$(login_for "$role")
	PGUSER="$login" PGPASSWORD="$password" psql --no-psqlrc --set=ON_ERROR_STOP=1 \
		--tuples-only --no-align --quiet -c "$sql"
}

expect_ok() {
	role=$1
	sql=$2
	category=${3:-$role}
	run_as "$role" "$sql" >/dev/null 2>&1 || fail "positive-$category"
}

expect_denied() {
	role=$1
	sql=$2
	category=${3:-$role}
	if run_as "$role" "$sql" >/dev/null 2>&1; then
		fail "negative-$category"
	fi
}

# 固定夹具由 bootstrap owner 建立；测试只在事务回滚或专用 m4113_future_acl 表中写入。
psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null
INSERT INTO organizations(id,name)
VALUES ('10000000-0000-4000-8000-000000000001','m4113')
ON CONFLICT (id) DO NOTHING;
INSERT INTO servers(id,org_id,hostname,status)
VALUES ('20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','m4113','online')
ON CONFLICT (id) DO NOTHING;
INSERT INTO agents(id,server_id,org_id,status,cert_fpr)
VALUES ('30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','online',repeat('a',64))
ON CONFLICT (id) DO NOTHING;
INSERT INTO users(id,org_id,username,password_hash,role,is_active)
VALUES ('40000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',
        'm4113-owner','test-only-hash','owner',true)
ON CONFLICT (id) DO NOTHING;
INSERT INTO findings(id,org_id,server_id,type,title,severity)
VALUES ('50000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',
        '20000000-0000-4000-8000-000000000001','process','m4113 finding','medium')
ON CONFLICT (id) DO NOTHING;
INSERT INTO host_response_jobs(
  id,org_id,server_id,agent_id,source_event_id,source_event_created_at,
  action,target_kind,boot_id,pid,start_ticks,exe_device,exe_inode,uid,
  status,prepared_by,approved_by,approval_expires_at,approved_at
)
VALUES (
  '95000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',
  '20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001',
  950000000000001,now()-interval '1 minute','terminate_process','process',
  '95000000-0000-4000-8000-000000000006','42','7','8','9','1000',
  'approved','40000000-0000-4000-8000-000000000001',
  '40000000-0000-4000-8000-000000000001',now()+interval '5 minutes',now()
)
ON CONFLICT (id) DO UPDATE SET
  status='approved',approved_by=EXCLUDED.approved_by,approved_at=now(),
  created_at=now(),approval_expires_at=now()+interval '5 minutes',delivered_at=NULL,
  executing_at=NULL,completed_at=NULL;
INSERT INTO host_response_jobs(
  id,org_id,server_id,agent_id,source_event_id,source_event_created_at,
  action,target_kind,root_id,relative_path,file_device,file_inode,file_nlink,
  file_size,file_sha256,status,prepared_by,approved_by,approval_expires_at,
  approved_at,delivered_at,executing_at,completed_at
)
VALUES (
  '95000000-0000-4000-8000-000000000010','10000000-0000-4000-8000-000000000001',
  '20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001',
  950000000000010,now()-interval '2 minutes','quarantine_file','file',
  'fim-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','site/index.php','1','2','1','7',repeat('a',64),
  'succeeded','40000000-0000-4000-8000-000000000001',
  '40000000-0000-4000-8000-000000000001',now()+interval '5 minutes',
  now()-interval '90 seconds',now()-interval '80 seconds',now()-interval '70 seconds',now()-interval '60 seconds'
)
ON CONFLICT (id) DO NOTHING;
SQL

# 固定 Agent/Server 夹具以 online 建立并跨运行复用；若结束后仍 online，同库随后运行的
# 离线扫描会把它们计入全库计数（D-35）。退出时（含失败退出）一律收敛为 offline：离线
# 扫描只处理 status='online' 的行，而本矩阵的正反用例都不依赖其在线状态。
quiesce_fixture() {
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null 2>&1
UPDATE agents SET status='offline'
 WHERE id='30000000-0000-4000-8000-000000000001' AND status='online';
UPDATE servers SET status='offline'
 WHERE id='20000000-0000-4000-8000-000000000001' AND status='online';
SQL
}
trap 'rc=$?; quiesce_fixture || :; exit "$rc"' EXIT

# 七个 capability 必须 NOLOGIN，十四个槽只具普通属性与精确 membership；
# 全部应用表/序列继续由 migrator capability 所有。
catalog=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL'
SELECT count(*) FROM pg_authid
WHERE rolname IN ('sentineledr-migrate','sentineledr-ingest','sentineledr-api','sentineledr-worker','sentineledr-admin','sentineledr-replay','sentineledr-retire')
  AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
  AND NOT rolreplication AND NOT rolbypassrls AND rolpassword IS NULL;
SELECT count(*) FROM pg_roles
WHERE rolname ~ '^sentineledr-(migrate|ingest|api|worker|admin|replay|retire)-[ab]$'
  AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
  AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls;
SELECT count(*) FROM pg_auth_members am
JOIN pg_roles granted ON granted.oid=am.roleid
JOIN pg_roles member ON member.oid=am.member
WHERE member.rolname ~ '^sentineledr-(migrate|ingest|api|worker|admin|replay|retire)-[ab]$'
  AND granted.rolname=regexp_replace(member.rolname,'-[ab]$','')
  AND NOT am.admin_option AND NOT am.inherit_option AND am.set_option;
SELECT count(*) FROM pg_auth_members am
JOIN pg_roles member ON member.oid=am.member
WHERE member.rolname ~ '^sentineledr-(migrate|ingest|api|worker|admin|replay|retire)-[ab]$';
SELECT count(*) FROM pg_auth_members am
JOIN pg_roles member ON member.oid=am.member
WHERE member.rolname IN ('sentineledr-migrate','sentineledr-ingest','sentineledr-api','sentineledr-worker','sentineledr-admin','sentineledr-replay','sentineledr-retire');
SELECT count(*) FROM information_schema.table_privileges
WHERE grantee ~ '^sentineledr-(migrate|ingest|api|worker|admin|replay|retire)-[ab]$';
SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='public' AND c.relkind IN ('r','p','S')
          AND pg_get_userbyid(c.relowner) <> 'sentineledr-migrate')
     + (SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace
        WHERE n.nspname='public' AND t.typtype IN ('e','d')
          AND pg_get_userbyid(t.typowner) <> 'sentineledr-migrate'
          AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'));
SQL
)
[ "$catalog" = "7
14
14
14
0
0
0" ] || fail catalog

for role in sentineledr-migrate sentineledr-ingest sentineledr-api sentineledr-worker sentineledr-admin sentineledr-replay sentineledr-retire; do
	login=$(login_for "$role")
	identity=$(query_as "$role" "SELECT session_user || '|' || current_user") || fail "identity-$role"
	[ "$identity" = "$login|$role" ] || fail "identity-$role"
	active_state=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT rolcanlogin,(rolpassword IS NULL) FROM pg_authid WHERE rolname='$login'") || fail "active-state-$role"
	[ "$active_state" = 't|f' ] || fail "active-state-$role"
	previous=$(previous_password_for "$role")
	previous_login=$(previous_login_for "$role")
	previous_state=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT rolcanlogin,(rolpassword IS NULL) FROM pg_authid WHERE rolname='$previous_login'") || fail "previous-state-$role"
	if [ -n "$previous" ]; then
		[ "$previous_state" = 't|f' ] || fail "previous-state-$role"
		previous_identity=$(PGUSER="$previous_login" PGPASSWORD="$previous" psql --no-psqlrc \
			--set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
			-c "SELECT session_user || '|' || current_user" 2>/dev/null) || fail "previous-$role"
		[ "$previous_identity" = "$previous_login|$role" ] || fail "previous-$role"
	else
		[ "$previous_state" = 'f|t' ] || fail "previous-state-$role"
		if PGUSER="$previous_login" PGPASSWORD="$owner_password" psql --no-psqlrc \
			--set=ON_ERROR_STOP=1 --quiet -c 'SELECT 1' >/dev/null 2>&1; then
			fail "retired-$role"
		fi
	fi
done
unset login identity active_state previous previous_login previous_identity previous_state

# 新连接必须实际继承角色/数据库级服务端期限。pg_settings.setting 统一返回底层 ms，
# 避免 SHOW 的人类可读单位随数值变化；七个身份逐一认证，不能只查 catalog 声明。
for role in sentineledr-ingest sentineledr-api sentineledr-worker sentineledr-admin sentineledr-replay sentineledr-retire; do
	timeouts=$(query_as "$role" "SELECT string_agg(name || '=' || setting || unit, ',' ORDER BY name) FROM pg_settings WHERE name IN ('statement_timeout','lock_timeout','idle_in_transaction_session_timeout')") || fail "timeout-$role"
	[ "$timeouts" = 'idle_in_transaction_session_timeout=30000ms,lock_timeout=5000ms,statement_timeout=30000ms' ] || fail "timeout-$role"
done
timeouts=$(query_as sentineledr-migrate "SELECT string_agg(name || '=' || setting || unit, ',' ORDER BY name) FROM pg_settings WHERE name IN ('statement_timeout','lock_timeout','idle_in_transaction_session_timeout')") || fail timeout-migrate
[ "$timeouts" = 'idle_in_transaction_session_timeout=60000ms,lock_timeout=30000ms,statement_timeout=240000ms' ] || fail timeout-migrate
unset role timeouts

# information_schema 的表级 grant 必须与源码矩阵完全相等；多一项和少一项同样失败。
acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH declared(role_name, privilege_type, table_names) AS (VALUES
  ('sentineledr-ingest','SELECT',ARRAY['agents','servers','agent_commands','agent_releases','agent_upgrade_jobs','agent_config_bundles','agent_config_jobs','agent_maintenance_releases','agent_maintenance_upgrade_jobs']),
  ('sentineledr-ingest','INSERT',ARRAY['organizations','api_tokens','servers','agents']),
  ('sentineledr-ingest','UPDATE',ARRAY['servers','agents','agent_commands']),
  ('sentineledr-api','SELECT',ARRAY['users','servers','agents','findings','finding_comments','attack_chains','attack_chain_events','reports','session_recordings','threat_intel','security_rules','alert_channels','vulnerabilities','agent_commands','agent_releases','agent_upgrade_jobs','agent_upgrade_reconciliation_observations','agent_config_bundles','agent_config_jobs','agent_maintenance_releases','agent_maintenance_upgrade_jobs','ai_settings','agent_installer_progress_v','api_audit_activity','api_event_assets','api_event_ssh_evidence','api_event_process_evidence','api_event_network_evidence','api_event_fim_evidence','api_event_honeypot_evidence','api_event_webshell_evidence','api_event_weblog_evidence','api_event_persistence_evidence','api_event_ssh_residency_evidence','api_event_cms_core_integrity_evidence','api_event_cms_db_audit_evidence','api_event_wordpress_integrity_evidence','api_event_eyoucms_integrity_evidence','api_event_security_baseline_evidence','api_event_site_isolation_evidence','api_event_privilege_surface_evidence','api_event_inventory_snapshot_evidence']),
  ('sentineledr-api','INSERT',ARRAY['security_rules','alert_channels','agent_commands','agent_releases','agent_upgrade_jobs','agent_config_bundles','agent_config_jobs','agent_maintenance_releases','agent_maintenance_upgrade_jobs','ai_settings','audit_logs','finding_comments']),
  ('sentineledr-api','UPDATE',ARRAY['security_rules','alert_channels','ai_settings']),
  ('sentineledr-worker','SELECT',ARRAY['agents','servers','event_ingest_keys','finding_ingest_keys','security_rules','attack_chains','attack_chain_events','threat_intel','sites','vulnerabilities','alert_channels','findings','reports','ai_settings']),
  ('sentineledr-worker','INSERT',ARRAY['event_ingest_keys','events','finding_ingest_keys','findings','attack_chains','attack_chain_events','agent_commands','threat_intel','sites','vulnerabilities','session_recordings']),
  ('sentineledr-worker','UPDATE',ARRAY['event_ingest_keys','finding_ingest_keys','attack_chains','attack_chain_events','threat_intel','sites','vulnerabilities','agents','servers']),
  ('sentineledr-worker','DELETE',ARRAY['attack_chains','threat_intel']),
	('sentineledr-admin','INSERT',ARRAY['organizations']),
  ('sentineledr-replay','SELECT',ARRAY['agents','servers']),
  ('sentineledr-retire','SELECT',ARRAY['agents'])
), expected AS (
  SELECT role_name AS grantee, table_name, privilege_type
  FROM declared CROSS JOIN LATERAL unnest(table_names) AS table_name
), actual AS (
  SELECT grantee, table_name, privilege_type
  FROM information_schema.table_privileges
  WHERE table_schema='public'
    AND grantee IN ('sentineledr-ingest','sentineledr-api','sentineledr-worker','sentineledr-admin','sentineledr-replay','sentineledr-retire')
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$acl_diff" = 0 ] || fail table-acl

# Enrollment/admin both use INSERT ... ON CONFLICT (id) DO NOTHING. PostgreSQL
# requires SELECT on the explicit conflict target even though neither service
# may read organization names or other columns.
column_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(grantee, table_name, column_name, privilege_type) AS (VALUES
  ('sentineledr-ingest','organizations','id','SELECT'),
  ('sentineledr-admin','organizations','id','SELECT'),
  ('sentineledr-ingest','api_tokens','id','SELECT'),
  ('sentineledr-ingest','api_tokens','token_hash','SELECT'),
  ('sentineledr-ingest','api_tokens','scopes','SELECT'),
  ('sentineledr-ingest','api_tokens','expires_at','SELECT'),
  ('sentineledr-ingest','api_tokens','revoked_at','SELECT'),
  ('sentineledr-ingest','api_tokens','org_id','SELECT'),
  ('sentineledr-ingest','api_tokens','expected_hostname','SELECT'),
  ('sentineledr-ingest','api_tokens','target_server_id','SELECT'),
  ('sentineledr-ingest','api_tokens','target_architecture','SELECT'),
  ('sentineledr-ingest','api_tokens','redeemed_agent_id','SELECT'),
  ('sentineledr-ingest','api_tokens','redeemed_server_id','SELECT'),
  ('sentineledr-ingest','api_tokens','redeemed_key_fingerprint','SELECT'),
  ('sentineledr-ingest','api_tokens','revoked_at','UPDATE'),
  ('sentineledr-ingest','api_tokens','redeemed_agent_id','UPDATE'),
  ('sentineledr-ingest','api_tokens','redeemed_server_id','UPDATE'),
  ('sentineledr-ingest','api_tokens','redeemed_key_fingerprint','UPDATE'),
  ('sentineledr-api','sites','id','SELECT'),
  ('sentineledr-api','sites','server_id','SELECT'),
  ('sentineledr-api','sites','org_id','SELECT'),
  ('sentineledr-api','sites','domain','SELECT'),
  ('sentineledr-api','sites','doc_root','SELECT'),
  ('sentineledr-api','sites','system_user','SELECT'),
  ('sentineledr-api','sites','cms','SELECT'),
  ('sentineledr-api','sites','php_version','SELECT'),
  ('sentineledr-api','sites','created_at','SELECT'),
  ('sentineledr-api','sites','deleted_at','SELECT')
), actual AS (
  SELECT grantee, table_name, column_name, privilege_type
  FROM information_schema.column_privileges
  WHERE table_schema='public'
    AND table_name IN ('organizations','api_tokens','sites','agent_upgrade_jobs','agent_config_jobs','agent_maintenance_upgrade_jobs')
    AND grantee IN ('sentineledr-ingest','sentineledr-admin','sentineledr-api')
    AND ((table_name NOT IN ('agent_upgrade_jobs','agent_config_jobs','agent_maintenance_upgrade_jobs') AND privilege_type IN ('SELECT','UPDATE'))
      OR (table_name IN ('agent_upgrade_jobs','agent_config_jobs','agent_maintenance_upgrade_jobs') AND privilege_type='UPDATE'))
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$column_acl_diff" = 0 ] || fail column-acl

# adminctl 的普通引导也只能调用固定函数；users 表不得有任何直接读取权限。
admin_user_read_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH actual AS (
  SELECT column_name
  FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='users'
    AND grantee='sentineledr-admin' AND privilege_type='SELECT'
)
SELECT count(*) FROM actual;
SQL
)
[ "$admin_user_read_acl_diff" = 0 ] || fail admin-user-read-column-acl

# 自助改密、Finding 处置与 Agent 永久吊销都只能更新冻结列；表级 UPDATE 仍未授予 API。
write_column_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(grantee, table_name, column_name, privilege_type) AS (VALUES
  ('sentineledr-api','users','password_hash','UPDATE'),
  ('sentineledr-api','users','role','UPDATE'),
  ('sentineledr-api','users','is_active','UPDATE'),
  ('sentineledr-api','users','must_change_password','UPDATE'),
  ('sentineledr-api','users','deleted_at','UPDATE'),
  ('sentineledr-api','users','session_generation','UPDATE'),
  ('sentineledr-api','users','login_history_generation','UPDATE'),
  ('sentineledr-api','users','access_session_generation','UPDATE'),
  ('sentineledr-api','users','last_login_at','UPDATE'),
	('sentineledr-api','users','mfa_enabled','UPDATE'),
	('sentineledr-api','users','mfa_secret_ciphertext','UPDATE'),
	('sentineledr-api','users','mfa_secret_nonce','UPDATE'),
	('sentineledr-api','users','mfa_recovery_hashes','UPDATE'),
	('sentineledr-api','users','mfa_last_totp_counter','UPDATE'),
	('sentineledr-api','users','mfa_enabled_at','UPDATE'),
	('sentineledr-api','users','mfa_pending_expires_at','UPDATE'),
	('sentineledr-api','users','mfa_secret_key_identity','UPDATE'),
	('sentineledr-api','users','mfa_recovery_key_identity','UPDATE'),
  ('sentineledr-api','user_login_history','org_id','UPDATE'),
  ('sentineledr-api','user_login_history','generation','UPDATE'),
  ('sentineledr-api','user_login_history','method','UPDATE'),
  ('sentineledr-api','user_login_history','session_kind','UPDATE'),
  ('sentineledr-api','user_login_history','occurred_at','UPDATE'),
  ('sentineledr-api','user_sessions','org_id','UPDATE'),
  ('sentineledr-api','user_sessions','id','UPDATE'),
  ('sentineledr-api','user_sessions','generation','UPDATE'),
  ('sentineledr-api','user_sessions','auth_version','UPDATE'),
  ('sentineledr-api','user_sessions','session_kind','UPDATE'),
	('sentineledr-api','user_sessions','auth_method','UPDATE'),
	('sentineledr-api','user_sessions','display_name','UPDATE'),
  ('sentineledr-api','user_sessions','created_at','UPDATE'),
  ('sentineledr-api','user_sessions','expires_at','UPDATE'),
  ('sentineledr-api','user_sessions','revoked_at','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_generation','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_current_hash','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_previous_hash','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_previous_valid_until','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_expires_at','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_csrf_hash','UPDATE'),
  ('sentineledr-api','user_sessions','refresh_key_identity','UPDATE'),
  ('sentineledr-api','findings','status','UPDATE'),
  ('sentineledr-api','findings','version','UPDATE'),
  ('sentineledr-api','findings','assignee_user_id','UPDATE'),
  ('sentineledr-api','findings','assignee_version','UPDATE'),
  ('sentineledr-api','findings','updated_at','UPDATE'),
  ('sentineledr-api','agents','status','UPDATE'),
  ('sentineledr-api','agents','lifecycle_version','UPDATE'),
  ('sentineledr-api','agents','revoked_at','UPDATE')
), actual AS (
  SELECT grantee, table_name, column_name, privilege_type
  FROM information_schema.column_privileges
  WHERE table_schema='public'
    AND table_name IN ('users','findings','user_login_history','user_sessions','agents')
    AND grantee='sentineledr-api'
    AND privilege_type='UPDATE'
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$write_column_acl_diff" = 0 ] || fail write-column-acl

login_history_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(column_name,privilege_type) AS (VALUES
  ('user_id','SELECT'),('org_id','SELECT'),('slot','SELECT'),('generation','SELECT'),
  ('method','SELECT'),('session_kind','SELECT'),('occurred_at','SELECT'),
  ('user_id','INSERT'),('org_id','INSERT'),('slot','INSERT'),('generation','INSERT'),
  ('method','INSERT'),('session_kind','INSERT'),('occurred_at','INSERT'),
  ('org_id','UPDATE'),('generation','UPDATE'),('method','UPDATE'),
  ('session_kind','UPDATE'),('occurred_at','UPDATE')
), actual AS (
  SELECT column_name,privilege_type
  FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='user_login_history'
    AND grantee='sentineledr-api'
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$login_history_acl_diff" = 0 ] || fail login-history-column-acl

session_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(column_name,privilege_type) AS (VALUES
  ('user_id','SELECT'),('org_id','SELECT'),('slot','SELECT'),('id','SELECT'),
  ('generation','SELECT'),('auth_version','SELECT'),('session_kind','SELECT'),
	('auth_method','SELECT'),
	('display_name','SELECT'),
  ('created_at','SELECT'),('expires_at','SELECT'),('revoked_at','SELECT'),
  ('refresh_generation','SELECT'),('refresh_current_hash','SELECT'),
  ('refresh_previous_hash','SELECT'),('refresh_previous_valid_until','SELECT'),
  ('refresh_expires_at','SELECT'),('refresh_csrf_hash','SELECT'),('refresh_key_identity','SELECT'),
  ('user_id','INSERT'),('org_id','INSERT'),('slot','INSERT'),('id','INSERT'),
  ('generation','INSERT'),('auth_version','INSERT'),('session_kind','INSERT'),
	('auth_method','INSERT'),
	('display_name','INSERT'),
  ('created_at','INSERT'),('expires_at','INSERT'),('revoked_at','INSERT'),
  ('refresh_generation','INSERT'),('refresh_current_hash','INSERT'),
  ('refresh_previous_hash','INSERT'),('refresh_previous_valid_until','INSERT'),
  ('refresh_expires_at','INSERT'),('refresh_csrf_hash','INSERT'),('refresh_key_identity','INSERT'),
  ('org_id','UPDATE'),('id','UPDATE'),('generation','UPDATE'),('auth_version','UPDATE'),
	('session_kind','UPDATE'),('auth_method','UPDATE'),
	('created_at','UPDATE'),('expires_at','UPDATE'),('revoked_at','UPDATE'),
	('display_name','UPDATE'),
  ('refresh_generation','UPDATE'),('refresh_current_hash','UPDATE'),
  ('refresh_previous_hash','UPDATE'),('refresh_previous_valid_until','UPDATE'),
  ('refresh_expires_at','UPDATE'),('refresh_csrf_hash','UPDATE'),('refresh_key_identity','UPDATE')
), actual AS (
  SELECT column_name,privilege_type FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='user_sessions' AND grantee='sentineledr-api'
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$session_acl_diff" = 0 ] || fail session-column-acl

# 通知保持列级最小权限。评论通知只增加不可变来源列的 INSERT，API 仍不能
# 读取来源 identity、改写收件人/来源/kind 或删除通知。
notification_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(column_name,privilege_type) AS (VALUES
  ('id','SELECT'),('org_id','SELECT'),('recipient_user_id','SELECT'),
  ('finding_id','SELECT'),('kind','SELECT'),('created_at','SELECT'),('read_at','SELECT'),
  ('org_id','INSERT'),('recipient_user_id','INSERT'),('finding_id','INSERT'),
  ('source_audit_id','INSERT'),('source_comment_id','INSERT'),('kind','INSERT'),
  ('read_at','UPDATE')
), actual AS (
  SELECT column_name,privilege_type FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='user_notifications'
    AND grantee='sentineledr-api'
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$notification_acl_diff" = 0 ] || fail notification-column-acl

# 本人通知偏好没有 assigned 开关，也没有 DELETE。API 只可按 JWT 固定 identity
# 读取/写入两个可选 kind、版本和内部更新时间。
notification_preferences_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(column_name,privilege_type) AS (VALUES
  ('org_id','SELECT'),('user_id','SELECT'),('status_changed_enabled','SELECT'),
  ('comment_added_enabled','SELECT'),('version','SELECT'),
  ('org_id','INSERT'),('user_id','INSERT'),('status_changed_enabled','INSERT'),
  ('comment_added_enabled','INSERT'),('version','INSERT'),
  ('status_changed_enabled','UPDATE'),('comment_added_enabled','UPDATE'),
  ('version','UPDATE'),('updated_at','UPDATE')
), actual AS (
  SELECT column_name,privilege_type FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='user_notification_preferences'
    AND grantee='sentineledr-api'
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$notification_preferences_acl_diff" = 0 ] || fail notification-preferences-column-acl

# M4.366a 告警连接测试的 API/Worker 接缝按列最小授权：API 不可改状态，
# Worker 不可读取 actor 或创建/删除请求。
alert_channel_tests_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(grantee,column_name,privilege_type) AS (VALUES
  ('sentineledr-api','request_id','SELECT'),('sentineledr-api','org_id','SELECT'),
  ('sentineledr-api','actor_user_id','SELECT'),('sentineledr-api','kind','SELECT'),
  ('sentineledr-api','tested_version','SELECT'),('sentineledr-api','status','SELECT'),
  ('sentineledr-api','requested_at','SELECT'),('sentineledr-api','claimed_at','SELECT'),
  ('sentineledr-api','completed_at','SELECT'),
  ('sentineledr-api','request_id','INSERT'),('sentineledr-api','org_id','INSERT'),
  ('sentineledr-api','actor_user_id','INSERT'),('sentineledr-api','kind','INSERT'),
  ('sentineledr-api','tested_version','INSERT'),('sentineledr-api','status','INSERT'),
  ('sentineledr-worker','request_id','SELECT'),('sentineledr-worker','org_id','SELECT'),
  ('sentineledr-worker','kind','SELECT'),('sentineledr-worker','tested_version','SELECT'),
  ('sentineledr-worker','status','SELECT'),('sentineledr-worker','requested_at','SELECT'),
  ('sentineledr-worker','claimed_at','SELECT'),('sentineledr-worker','completed_at','SELECT'),
  ('sentineledr-worker','status','UPDATE'),('sentineledr-worker','claimed_at','UPDATE'),
  ('sentineledr-worker','completed_at','UPDATE')
), actual AS (
  SELECT grantee,column_name,privilege_type FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='alert_channel_tests'
    AND grantee IN ('sentineledr-api','sentineledr-worker')
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$alert_channel_tests_acl_diff" = 0 ] || fail alert-channel-tests-column-acl

# M4.367a 生产投递历史不保存正文、错误或凭据。API 只能读取固定投影；
# Worker 只能创建尝试并把 running 收敛到终态，双方都不能删除。
alert_delivery_attempts_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH expected(grantee,column_name,privilege_type) AS (VALUES
  ('sentineledr-api','id','SELECT'),('sentineledr-api','org_id','SELECT'),
  ('sentineledr-api','finding_id','SELECT'),('sentineledr-api','kind','SELECT'),
  ('sentineledr-api','status','SELECT'),('sentineledr-api','attempted_at','SELECT'),
  ('sentineledr-api','completed_at','SELECT'),
  ('sentineledr-worker','id','SELECT'),('sentineledr-worker','org_id','SELECT'),
  ('sentineledr-worker','finding_id','SELECT'),('sentineledr-worker','kind','SELECT'),
  ('sentineledr-worker','status','SELECT'),('sentineledr-worker','attempted_at','SELECT'),
  ('sentineledr-worker','completed_at','SELECT'),
  ('sentineledr-worker','id','INSERT'),('sentineledr-worker','org_id','INSERT'),
  ('sentineledr-worker','finding_id','INSERT'),('sentineledr-worker','kind','INSERT'),
  ('sentineledr-worker','status','INSERT'),('sentineledr-worker','completed_at','INSERT'),
  ('sentineledr-worker','status','UPDATE'),('sentineledr-worker','completed_at','UPDATE')
), actual AS (
  SELECT grantee,column_name,privilege_type FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='alert_delivery_attempts'
    AND grantee IN ('sentineledr-api','sentineledr-worker')
), differences AS (
  (SELECT * FROM expected EXCEPT SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT SELECT * FROM expected)
)
SELECT count(*) FROM differences;
SQL
)
[ "$alert_delivery_attempts_acl_diff" = 0 ] || fail alert-delivery-attempts-column-acl

# M4.368a Worker只能执行固定保留函数，API/PUBLIC不得调用；表级DELETE仍由
# 上面的列权限矩阵与后面的反向操作测试保持拒绝。
alert_delivery_retention_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-worker', 'public.sentineledr_sweep_alert_delivery_history()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_sweep_alert_delivery_history()', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_sweep_alert_delivery_history()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail alert-delivery-retention-function-acl
[ "$alert_delivery_retention_acl" = '1|0|0' ] || fail alert-delivery-retention-function-acl
unset alert_delivery_retention_acl

# M4.320a 起审计读取只能经过 security_barrier 安全视图；原始表没有任何 SELECT 列。
audit_read_column_acl_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH actual AS (
  SELECT column_name
  FROM information_schema.column_privileges
  WHERE table_schema='public' AND table_name='audit_logs'
    AND grantee='sentineledr-api' AND privilege_type='SELECT'
)
SELECT count(*) FROM actual;
SQL
)
[ "$audit_read_column_acl_diff" = 0 ] || fail audit-read-column-acl

sequence_diff=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH roles(role_name) AS (VALUES
  ('sentineledr-ingest'),('sentineledr-api'),('sentineledr-worker'),
  ('sentineledr-admin'),('sentineledr-replay'),('sentineledr-retire')
), sequences(sequence_name) AS (
  SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind='S'
)
SELECT count(*)
FROM roles CROSS JOIN sequences
WHERE has_sequence_privilege(role_name, format('public.%I',sequence_name), 'USAGE,SELECT')
  IS DISTINCT FROM (
    (role_name='sentineledr-worker' AND sequence_name IN (
      'events_id_seq','attack_chain_events_id_seq','agent_command_enqueue_seq_seq'
    ))
    OR (role_name='sentineledr-api' AND sequence_name IN (
		'agent_command_enqueue_seq_seq','audit_logs_id_seq','finding_comments_id_seq',
		'user_notifications_id_seq'
    ))
  )
   OR has_sequence_privilege(role_name, format('public.%I',sequence_name), 'UPDATE');
SQL
)
[ "$sequence_diff" = 0 ] || fail sequence-acl

# adminctl 的灾备权限只能是单个固定函数；PUBLIC/API/其它运行身份不得借此清除 MFA。
admin_mfa_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-admin', 'public.sentineledr_admin_reset_user_mfa(uuid,text,boolean)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_admin_reset_user_mfa(uuid,text,boolean)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_admin_reset_user_mfa(uuid,text,boolean)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail admin-mfa-function-acl
[ "$admin_mfa_function_acl" = '1|0|0' ] || fail admin-mfa-function-acl
unset admin_mfa_function_acl

# 全局轮换就绪只经聚合函数提供给带外admin；API/Worker/PUBLIC均不得调用，
# admin仍不获得users或mfa_key_identity的直接读取权限。
admin_mfa_status_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-admin', 'public.sentineledr_admin_mfa_key_retirement_status()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_admin_mfa_key_retirement_status()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_admin_mfa_key_retirement_status()', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_admin_mfa_key_retirement_status()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail admin-mfa-status-acl
[ "$admin_mfa_status_acl" = '1|0|0|0' ] || fail admin-mfa-status-acl
unset admin_mfa_status_acl

# Refresh全局轮换状态同样只经聚合函数提供给带外admin；API/Worker/PUBLIC
# 不能调用，admin也不能直接读取refresh_key_identity或user_sessions。
admin_refresh_status_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-admin', 'public.sentineledr_admin_refresh_key_retirement_status()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_admin_refresh_key_retirement_status()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_admin_refresh_key_retirement_status()', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_admin_refresh_key_retirement_status()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail admin-refresh-status-acl
[ "$admin_refresh_status_acl" = '1|0|0|0' ] || fail admin-refresh-status-acl
unset admin_refresh_status_acl

admin_upsert_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-admin', 'public.sentineledr_admin_upsert_user(uuid,text,text,user_role_t,boolean)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_admin_upsert_user(uuid,text,text,user_role_t,boolean)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_admin_upsert_user(uuid,text,text,user_role_t,boolean)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail admin-upsert-function-acl
[ "$admin_upsert_function_acl" = '1|0|0' ] || fail admin-upsert-function-acl
unset admin_upsert_function_acl

report_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_save_report_with_audit(uuid,uuid,text,uuid,text,uuid,timestamptz,timestamptz,text,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_save_report_with_audit(uuid,uuid,text,uuid,text,uuid,timestamptz,timestamptz,text,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_save_report_with_audit(uuid,uuid,text,uuid,text,uuid,timestamptz,timestamptz,text,text,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_save_report_with_audit(uuid,uuid,text,uuid,text,uuid,timestamptz,timestamptz,text,text,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail report-function-acl
[ "$report_function_acl" = '1|1|0|0' ] || fail report-function-acl
unset report_function_acl

# M4.413b 起 daemon/config ACK 必须携带 claim_epoch；0103 已删除无代际旧签名，
# 末位断言旧重载不存在，防止无围栏 ACK 入口被并存保留。
upgrade_ack_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int || '|' || (to_regprocedure('public.sentineledr_ack_agent_upgrade(uuid,uuid,text,text)') IS NULL)::int") || fail upgrade-ack-function-acl
[ "$upgrade_ack_function_acl" = '1|0|0|0|1' ] || fail upgrade-ack-function-acl
unset upgrade_ack_function_acl

config_ack_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_ack_agent_config(uuid,uuid,bigint,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_ack_agent_config(uuid,uuid,bigint,text,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_ack_agent_config(uuid,uuid,bigint,text,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_ack_agent_config(uuid,uuid,bigint,text,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int || '|' || (to_regprocedure('public.sentineledr_ack_agent_config(uuid,uuid,text)') IS NULL)::int") || fail config-ack-function-acl
[ "$config_ack_function_acl" = '1|0|0|0|1' ] || fail config-ack-function-acl
unset config_ack_function_acl

upgrade_claim_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_claim_agent_upgrade(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_claim_agent_upgrade(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_claim_agent_upgrade(uuid)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_claim_agent_upgrade(uuid)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail upgrade-claim-function-acl
[ "$upgrade_claim_function_acl" = '1|0|0|0' ] || fail upgrade-claim-function-acl
unset upgrade_claim_function_acl

config_claim_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_claim_agent_config(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_claim_agent_config(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_claim_agent_config(uuid)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_claim_agent_config(uuid)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail config-claim-function-acl
[ "$config_claim_function_acl" = '1|0|0|0' ] || fail config-claim-function-acl
unset config_claim_function_acl

maintenance_ack_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_ack_agent_maintenance_upgrade(uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_ack_agent_maintenance_upgrade(uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_ack_agent_maintenance_upgrade(uuid,uuid,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_ack_agent_maintenance_upgrade(uuid,uuid,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail maintenance-ack-function-acl
[ "$maintenance_ack_function_acl" = '1|0|0|0' ] || fail maintenance-ack-function-acl
unset maintenance_ack_function_acl

maintenance_claim_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_claim_agent_maintenance_upgrade(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_claim_agent_maintenance_upgrade(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_claim_agent_maintenance_upgrade(uuid)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_claim_agent_maintenance_upgrade(uuid)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail maintenance-claim-function-acl
[ "$maintenance_claim_function_acl" = '1|0|0|0' ] || fail maintenance-claim-function-acl
unset maintenance_claim_function_acl

maintenance_guard_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_guard_agent_control_job_insert()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_guard_agent_control_job_insert()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_guard_agent_control_job_insert()', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_guard_agent_control_job_insert()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail maintenance-guard-function-acl
[ "$maintenance_guard_function_acl" = '0|0|0|0' ] || fail maintenance-guard-function-acl
unset maintenance_guard_function_acl

# M4.413b 对账围栏、观察与终结只授 API capability；文件事实校验函数只在定义者链
# 内部使用，任何服务身份与 PUBLIC 均不得直接调用。每行固定为
# api|ingest|worker|admin|replay|retire|PUBLIC，签名不存在时 regprocedure 直接失败。
upgrade_reconcile_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet <<'SQL'
WITH functions(ord, signature) AS (VALUES
  (1,'public.sentineledr_mark_agent_upgrade_reconcile_required(uuid,uuid,uuid,uuid,timestamptz,text,text,text,text)'),
  (2,'public.sentineledr_record_agent_upgrade_observation(uuid,uuid,uuid,uuid,bigint,text,text,text,uuid,bigint,text,text,text,text,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,timestamptz)'),
  (3,'public.sentineledr_finalize_agent_upgrade_reconciliation(uuid,uuid,uuid,uuid,bigint,uuid,text)'),
  (4,'public.sentineledr_upgrade_file_fact_valid(jsonb,boolean)')
), grantees(ord, role_name) AS (VALUES
  (1,'sentineledr-api'),(2,'sentineledr-ingest'),(3,'sentineledr-worker'),
  (4,'sentineledr-admin'),(5,'sentineledr-replay'),(6,'sentineledr-retire')
)
SELECT string_agg(has_function_privilege(g.role_name, f.signature, 'EXECUTE')::int::text, '|' ORDER BY g.ord)
  || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
                    WHERE p.oid=f.signature::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int
FROM functions f CROSS JOIN grantees g
GROUP BY f.ord, f.signature
ORDER BY f.ord;
SQL
) || fail upgrade-reconcile-function-acl
[ "$upgrade_reconcile_function_acl" = "1|0|0|0|0|0|0
1|0|0|0|0|0|0
1|0|0|0|0|0|0
0|0|0|0|0|0|0" ] || fail upgrade-reconcile-function-acl
unset upgrade_reconcile_function_acl

host_response_prepare_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_prepare_host_response(uuid,uuid,bigint,uuid,text,boolean,integer)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_prepare_host_response(uuid,uuid,bigint,uuid,text,boolean,integer)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_prepare_host_response(uuid,uuid,bigint,uuid,text,boolean,integer)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_prepare_host_response(uuid,uuid,bigint,uuid,text,boolean,integer)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail host-response-prepare-acl
[ "$host_response_prepare_acl" = '1|0|0|0' ] || fail host-response-prepare-acl
unset host_response_prepare_acl

host_restore_prepare_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_prepare_host_restore(uuid,uuid,uuid,uuid,integer)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_prepare_host_restore(uuid,uuid,uuid,uuid,integer)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_prepare_host_restore(uuid,uuid,uuid,uuid,integer)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_prepare_host_restore(uuid,uuid,uuid,uuid,integer)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail host-restore-prepare-acl
[ "$host_restore_prepare_acl" = '1|0|0|0' ] || fail host-restore-prepare-acl
unset host_restore_prepare_acl

host_response_approve_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_approve_host_response(uuid,uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_approve_host_response(uuid,uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_approve_host_response(uuid,uuid,uuid,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_approve_host_response(uuid,uuid,uuid,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int || '|' || (to_regprocedure('public.sentineledr_approve_host_response(uuid,uuid,uuid)') IS NULL)::int") || fail host-response-approve-acl
[ "$host_response_approve_acl" = '1|0|0|0|1' ] || fail host-response-approve-acl
unset host_response_approve_acl

host_response_management_read_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_get_host_response_candidate(uuid,bigint)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_get_host_response(uuid,uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_get_host_response_candidate(uuid,bigint)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_get_host_response(uuid,uuid)', 'EXECUTE')::int || '|' || has_table_privilege('sentineledr-api','public.api_host_response_candidates','SELECT')::int") || fail host-response-management-read-acl
[ "$host_response_management_read_acl" = '1|1|0|0|0' ] || fail host-response-management-read-acl
unset host_response_management_read_acl

host_response_claim_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_claim_host_response(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_claim_host_response(uuid)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_claim_host_response(uuid)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_claim_host_response(uuid)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail host-response-claim-acl
[ "$host_response_claim_acl" = '1|0|0|0' ] || fail host-response-claim-acl
unset host_response_claim_acl

host_response_ack_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-ingest', 'public.sentineledr_ack_host_response(uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-api', 'public.sentineledr_ack_host_response(uuid,uuid,text)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_ack_host_response(uuid,uuid,text)', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_ack_host_response(uuid,uuid,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail host-response-ack-acl
[ "$host_response_ack_acl" = '1|0|0|0' ] || fail host-response-ack-acl
unset host_response_ack_acl

host_response_audit_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_audit_host_response_transition()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_audit_host_response_transition()', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_audit_host_response_transition()', 'EXECUTE')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_audit_host_response_transition()'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail host-response-audit-acl
[ "$host_response_audit_acl" = '0|0|0|0' ] || fail host-response-audit-acl
unset host_response_audit_acl

installer_function_acl=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT has_function_privilege('sentineledr-api', 'public.sentineledr_issue_agent_installer(uuid,uuid,uuid,text,text,text,timestamptz)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-ingest', 'public.sentineledr_issue_agent_installer(uuid,uuid,uuid,text,text,text,timestamptz)', 'EXECUTE')::int || '|' || has_function_privilege('sentineledr-worker', 'public.sentineledr_issue_agent_installer(uuid,uuid,uuid,text,text,text,timestamptz)', 'EXECUTE')::int || '|' || has_table_privilege('sentineledr-api','public.agent_installer_progress_v','SELECT')::int || '|' || has_table_privilege('sentineledr-api','public.agent_installers','SELECT')::int || '|' || EXISTS (SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='public.sentineledr_issue_agent_installer(uuid,uuid,uuid,text,text,text,timestamptz)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')::int") || fail installer-function-acl
[ "$installer_function_acl" = '1|0|0|1|0|0' ] || fail installer-function-acl
unset installer_function_acl

expect_ok sentineledr-migrate "BEGIN; CREATE TABLE m4113_future_acl(id bigint); ROLLBACK"
expect_ok sentineledr-ingest "BEGIN; SELECT id FROM agents LIMIT 1; UPDATE agents SET version='m4113' WHERE id='30000000-0000-4000-8000-000000000001'; SELECT public.sentineledr_claim_agent_upgrade('30000000-0000-4000-8000-000000000001'); SELECT public.sentineledr_claim_agent_config('30000000-0000-4000-8000-000000000001'); SELECT public.sentineledr_ack_agent_upgrade('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099',1,repeat('a',64),'m4113','failed'); SELECT public.sentineledr_ack_agent_config('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099',1,repeat('a',64),'failed'); INSERT INTO organizations(id,name) VALUES('10000000-0000-4000-8000-000000000002','temp'); INSERT INTO organizations(id,name) VALUES('10000000-0000-4000-8000-000000000002','temp') ON CONFLICT (id) DO NOTHING; INSERT INTO api_tokens(org_id,name,token_hash,scopes) VALUES('10000000-0000-4000-8000-000000000001','acl-enroll','m4244a-acl-enroll',ARRAY['enroll']::text[]) ON CONFLICT (token_hash) DO NOTHING; UPDATE api_tokens SET revoked_at=now() WHERE token_hash='m4244a-acl-enroll' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) AND 'enroll'=ANY(scopes) RETURNING id; ROLLBACK"
expect_ok sentineledr-ingest "BEGIN; SELECT public.sentineledr_claim_agent_maintenance_upgrade('30000000-0000-4000-8000-000000000001'); SELECT public.sentineledr_ack_agent_maintenance_upgrade('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099','failed'); ROLLBACK" maintenance-ingest-functions
expect_ok sentineledr-ingest "BEGIN; SELECT id FROM public.sentineledr_claim_host_response('30000000-0000-4000-8000-000000000001'); SELECT public.sentineledr_ack_host_response('30000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001','executing'); SELECT public.sentineledr_ack_host_response('30000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001','execution_unknown'); ROLLBACK" host-response-ingest-functions
expect_ok sentineledr-api "SELECT event_id,server_id,agent_id,hostname,observed_at,target_kind,action FROM public.sentineledr_get_host_response_candidate('10000000-0000-4000-8000-000000000001',950000000000001); SELECT (public.sentineledr_prepare_host_response('95000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',950000000000001,'40000000-0000-4000-8000-000000000001','terminate_process',false,300)).id; SELECT (public.sentineledr_approve_host_response('10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','m4113')).id; SELECT id,source_event_id,server_id,agent_id,hostname,action,escalate,status,created_at,approval_expires_at,approved_at,delivered_at,executing_at,completed_at FROM public.sentineledr_get_host_response('10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001')" host-response-api-functions
expect_ok sentineledr-api "BEGIN; SELECT (public.sentineledr_prepare_host_restore('95000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000010','40000000-0000-4000-8000-000000000001',300)).id; SELECT id,source_request_id,restore_request_id FROM public.sentineledr_get_host_response('10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000011'); ROLLBACK" host-restore-api-functions
expect_ok sentineledr-api "BEGIN; SELECT id FROM users LIMIT 1; SELECT audit_id,actor_kind,actor_user_id,actor_username,action,target_type,target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,from_assignee_user_id,to_assignee_user_id,method,server_id,command_action,agent_id,rule_enabled,rule_severity,rule_score,from_rule_version,result_rule_version,alert_channel_kind,from_alert_enabled,result_alert_enabled,from_alert_min_severity,result_alert_min_severity,from_alert_version,result_alert_version,from_ai_enabled,result_ai_enabled,from_ai_provider,result_ai_provider,from_ai_has_api_key,result_ai_has_api_key,from_ai_version,result_ai_version,upgrade_status,from_agent_version,target_agent_version,release_id,config_status,from_config_revision,target_config_revision,config_id,created_at,fields_ok FROM api_audit_activity LIMIT 1; SELECT id,request_id,finding_id,user_id,body,created_at FROM finding_comments LIMIT 1; SELECT id,server_id,org_id,domain,doc_root,system_user,cms,php_version,created_at,deleted_at FROM sites LIMIT 1; UPDATE users SET password_hash=password_hash,role=role,is_active=is_active,must_change_password=must_change_password,deleted_at=deleted_at,session_generation=session_generation,login_history_generation=login_history_generation,last_login_at=last_login_at WHERE false; INSERT INTO user_login_history(user_id,org_id,slot,generation,method,session_kind,occurred_at) VALUES('40000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',1,1,'password','full',now()) ON CONFLICT (user_id,slot) DO UPDATE SET org_id=EXCLUDED.org_id,generation=EXCLUDED.generation,method=EXCLUDED.method,session_kind=EXCLUDED.session_kind,occurred_at=EXCLUDED.occurred_at; SELECT user_id,org_id,slot,generation,method,session_kind,occurred_at FROM user_login_history LIMIT 1; SELECT report_id FROM public.sentineledr_save_report_with_audit('10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','manual','70000000-0000-4000-8000-000000000001',repeat('0',64),NULL,now()-interval '1 hour',now(),'security_summary','html','acl report'); UPDATE findings SET status=status,version=version,assignee_user_id=assignee_user_id,assignee_version=assignee_version,updated_at=updated_at WHERE false; INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail) VALUES('10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','m4249','finding','50000000-0000-4000-8000-000000000001','{}'); INSERT INTO finding_comments(request_id,org_id,finding_id,user_id,body) VALUES('60000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','acl comment'); INSERT INTO ai_settings(org_id,enabled,provider) VALUES('10000000-0000-4000-8000-000000000001',false,'none') ON CONFLICT (org_id) DO UPDATE SET enabled=EXCLUDED.enabled RETURNING org_id; INSERT INTO agent_commands(org_id,agent_id,action,target_ip) VALUES('10000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','block_ip','45.9.148.98') RETURNING id; ROLLBACK"
expect_ok sentineledr-api "BEGIN; SELECT installer_id FROM public.sentineledr_issue_agent_installer('61000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','installer-acl.example','amd64',repeat('b',64),now()+interval '1 hour'); SELECT id,target_server_id,agent_id,expected_hostname,architecture,status,issued_at,expires_at,last_heartbeat,enrolled_at FROM public.agent_installer_progress_v WHERE id='61000000-0000-4000-8000-000000000001'; ROLLBACK" api-installer
expect_denied sentineledr-api "SELECT * FROM public.agent_installers LIMIT 1" api-installer-base-read
expect_denied sentineledr-worker "SELECT * FROM public.agent_installer_progress_v LIMIT 1" worker-installer-progress
expect_denied sentineledr-ingest "SELECT * FROM public.sentineledr_issue_agent_installer('61000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','installer-denied.example','amd64',repeat('c',64),now()+interval '1 hour')" ingest-installer-issue
expect_ok sentineledr-api "SELECT id,org_id,server_id,hostname,site_id,site_domain,type,severity,score,title,created_at,fields_ok FROM api_event_assets LIMIT 1"
expect_ok sentineledr-api "SELECT event_id,org_id,created_at,kind,source_ip,auth_method,source_port,fail_count,window_seconds,invalid_user,recommendation,fields_ok FROM api_event_ssh_evidence LIMIT 1"
expect_ok sentineledr-api "SELECT event_id,org_id,created_at,rule_id,attack_type,process_name,pid,ppid,parent_process_name,uid,executable_path,process_state,has_cmdline,executable_deleted,rss_kb,fields_ok FROM api_event_process_evidence LIMIT 1"
expect_denied sentineledr-api "SELECT event_id,org_id,server_id,agent_id,created_at,target_kind,root_id,relative_path,file_device,file_inode,file_nlink,file_size,file_sha256,boot_id,pid,start_ticks,exe_device,exe_inode,uid FROM api_host_response_candidates LIMIT 1" api-host-response-candidate-direct-read
expect_ok sentineledr-api "SELECT event_id,org_id,created_at,kind,rule_id,attack_type,protocol,local_ip,local_port,remote_ip,remote_port,connection_state,uid,pid,process_name,executable_path,fields_ok FROM api_event_network_evidence LIMIT 1"
expect_ok sentineledr-worker "BEGIN; SELECT org_id FROM ai_settings LIMIT 1; SELECT report_id FROM public.sentineledr_save_report_with_audit('10000000-0000-4000-8000-000000000001',NULL,'scheduled',NULL,NULL,NULL,now()-interval '1 hour',now(),'security_summary','html','acl report'); INSERT INTO events(org_id,server_id,agent_seq,type,data) VALUES('10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001',1,'process','{}') RETURNING id; INSERT INTO attack_chains(org_id,server_id) VALUES('10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001') RETURNING id; INSERT INTO agent_commands(org_id,agent_id,action,target_ip) VALUES('10000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','block_ip','45.9.148.99') RETURNING id; ROLLBACK"
expect_ok sentineledr-api "BEGIN; INSERT INTO alert_channel_tests(request_id,org_id,actor_user_id,kind,tested_version,status) VALUES('73333333-3333-4333-8333-333333333333','10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','telegram',1,'queued'); SELECT request_id,org_id,actor_user_id,kind,tested_version,status,requested_at,claimed_at,completed_at FROM alert_channel_tests WHERE false; ROLLBACK"
expect_ok sentineledr-worker "BEGIN; SELECT request_id,org_id,kind,tested_version,status,requested_at,claimed_at,completed_at FROM alert_channel_tests WHERE false; UPDATE alert_channel_tests SET status=status,claimed_at=claimed_at,completed_at=completed_at WHERE false; ROLLBACK"
expect_ok sentineledr-api "SELECT id,org_id,finding_id,kind,status,attempted_at,completed_at FROM alert_delivery_attempts WHERE false"
expect_ok sentineledr-worker "BEGIN; SELECT id,org_id,finding_id,kind,status,attempted_at,completed_at FROM alert_delivery_attempts WHERE false; INSERT INTO alert_delivery_attempts(id,org_id,finding_id,kind,status) SELECT '74444444-4444-4444-8444-444444444444','10000000-0000-4000-8000-000000000001',id,'telegram','running' FROM findings WHERE id='50000000-0000-4000-8000-000000000001'; UPDATE alert_delivery_attempts SET status=status,completed_at=completed_at WHERE false; ROLLBACK"
expect_ok sentineledr-worker "SELECT public.sentineledr_sweep_alert_delivery_history()"
expect_ok sentineledr-api "BEGIN; SELECT id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,requested_at,claimed_at,completed_at,expires_at FROM alert_delivery_outbox WHERE false; INSERT INTO alert_delivery_outbox(id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,expires_at) SELECT '75555555-5555-4555-8555-555555555555',org_id,finding_id,kind,id,'40000000-0000-4000-8000-000000000001','queued',now()+interval '1 day' FROM alert_delivery_attempts WHERE false; ROLLBACK"
expect_ok sentineledr-worker "BEGIN; SELECT id,org_id,finding_id,kind,source_attempt_id,status,ciphertext,nonce,key_identity,requested_at,claimed_at,completed_at,expires_at FROM alert_delivery_outbox WHERE false; UPDATE alert_delivery_outbox SET status=status,ciphertext=ciphertext,nonce=nonce,key_identity=key_identity,claimed_at=claimed_at,completed_at=completed_at,expires_at=expires_at WHERE false; SELECT phase,active_key_identity,previous_key_identity,generation,updated_at FROM alert_outbox_key_state WHERE false; INSERT INTO alert_outbox_key_state(singleton,phase,active_key_identity,previous_key_identity) VALUES(true,'active',decode(repeat('01',32),'hex'),''::bytea) ON CONFLICT (singleton) DO NOTHING; UPDATE alert_outbox_key_state SET phase=phase,active_key_identity=active_key_identity,previous_key_identity=previous_key_identity,generation=generation,updated_at=updated_at WHERE false; ROLLBACK"
expect_denied sentineledr-api "SELECT ciphertext FROM alert_delivery_outbox LIMIT 1" api-alert-outbox-ciphertext
expect_denied sentineledr-api "SELECT nonce FROM alert_delivery_outbox LIMIT 1" api-alert-outbox-nonce
expect_denied sentineledr-api "SELECT key_identity FROM alert_delivery_outbox LIMIT 1" api-alert-outbox-key-identity
expect_denied sentineledr-api "SELECT phase FROM alert_outbox_key_state LIMIT 1" api-alert-outbox-key-state
expect_denied sentineledr-worker "SELECT actor_user_id FROM alert_delivery_outbox LIMIT 1" worker-alert-outbox-actor
expect_denied sentineledr-worker "DELETE FROM alert_delivery_outbox WHERE false" worker-alert-outbox-delete
expect_ok sentineledr-worker "SELECT public.sentineledr_sweep_alert_delivery_outbox()"
expect_denied sentineledr-api "SELECT public.sentineledr_sweep_alert_delivery_outbox()" api-alert-outbox-sweep
expect_denied sentineledr-api "INSERT INTO reports(org_id,kind,format,content) VALUES('10000000-0000-4000-8000-000000000001','security_summary','html','x')" api-report-direct-insert
expect_denied sentineledr-worker "INSERT INTO reports(org_id,kind,format,content) VALUES('10000000-0000-4000-8000-000000000001','security_summary','html','x')" worker-report-direct-insert
expect_denied sentineledr-api "SELECT * FROM public.sentineledr_save_report_with_audit('10000000-0000-4000-8000-000000000001',NULL,'scheduled',NULL,NULL,NULL,now()-interval '1 hour',now(),'security_summary','html','x')" api-scheduled-report-spoof
expect_denied sentineledr-worker "SELECT * FROM public.sentineledr_save_report_with_audit('10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','manual','70000000-0000-4000-8000-000000000002',repeat('1',64),NULL,now()-interval '1 hour',now(),'security_summary','html','x')" worker-manual-report-spoof
expect_ok sentineledr-admin "BEGIN; INSERT INTO organizations(id,name) VALUES('10000000-0000-4000-8000-000000000002','temp') ON CONFLICT (id) DO NOTHING; SELECT user_id FROM public.sentineledr_admin_upsert_user('10000000-0000-4000-8000-000000000001','m4113-admin','hash','owner',FALSE); SELECT phase,previous_totp,previous_recovery_sets FROM public.sentineledr_admin_mfa_key_retirement_status(); SELECT phase,previous_live_families,unknown_live_families FROM public.sentineledr_admin_refresh_key_retirement_status(); ROLLBACK"
expect_ok sentineledr-replay "SELECT a.id FROM agents a JOIN servers s ON s.id=a.server_id LIMIT 1"
expect_ok sentineledr-retire "SELECT id FROM agents LIMIT 1"

# M4.413b 对账链只在回滚事务中演练：API 以既有表级 INSERT 建临时 release/job，经
# mark→精确重放→record→finalize 收敛到 cancelled_before_switch。观察与审计只能由定义者
# 链写入，API 自身仍仅可读观察表；文件事实校验须在定义者内部通过。
upgrade_fence_ids="'10000000-0000-4000-8000-000000000001','62000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001'"
upgrade_file_fact="jsonb_build_object('present',true,'regular',true,'sha256',repeat('d',64),'size',1,'uid',0,'mode',448,'nlink',1)"
upgrade_absent_fact="jsonb_build_object('present',false)"
upgrade_mark_sql="public.sentineledr_mark_agent_upgrade_reconcile_required($upgrade_fence_ids,'2026-01-01 00:00:00+00','m4413c-acl-target',repeat('e',64),'m4413c-acl-known','m4413c-acl-target')"
upgrade_record_sql="public.sentineledr_record_agent_upgrade_observation($upgrade_fence_ids,2,'no_durable_state','none','none',NULL,NULL,NULL,NULL,repeat('e',64),repeat('d',64),$upgrade_file_fact,$upgrade_absent_fact,$upgrade_absent_fact,$upgrade_file_fact,$upgrade_file_fact,$upgrade_file_fact,repeat('f',64),now())"
upgrade_reconcile_flow=$(query_as sentineledr-api "BEGIN; INSERT INTO agent_releases(id,version,architecture,sha256,size_bytes,signature) VALUES('m4413c-acl-known','m4413c-acl-known','amd64',repeat('d',64),1,repeat('A',86)),('m4413c-acl-target','m4413c-acl-target','amd64',repeat('e',64),1,repeat('A',86)); INSERT INTO agent_upgrade_jobs(org_id,agent_id,release_id,from_version,target_version,status,requested_by,completed_at,claim_epoch) VALUES('10000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','m4413c-acl-known','m4413c-acl-old','m4413c-acl-known','succeeded','40000000-0000-4000-8000-000000000001',now(),1); INSERT INTO agent_upgrade_jobs(id,org_id,agent_id,release_id,from_version,target_version,status,requested_by,delivered_at,claim_epoch) VALUES('62000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','m4413c-acl-target','m4413c-acl-known','m4413c-acl-target','delivered','40000000-0000-4000-8000-000000000001','2026-01-01 00:00:00+00',1); SELECT $upgrade_mark_sql; SELECT $upgrade_mark_sql; SELECT ($upgrade_record_sql IS NOT NULL)::int; SELECT public.sentineledr_finalize_agent_upgrade_reconciliation($upgrade_fence_ids,2,(SELECT id FROM agent_upgrade_reconciliation_observations WHERE job_id='62000000-0000-4000-8000-000000000001'),'cancelled_before_switch')::int; SELECT j.status::text || '|' || j.claim_epoch || '|' || (SELECT count(*) FROM agent_upgrade_reconciliation_observations o WHERE o.job_id=j.id) FROM agent_upgrade_jobs j WHERE j.id='62000000-0000-4000-8000-000000000001'; ROLLBACK" 2>/dev/null) || fail upgrade-reconcile-flow
[ "$upgrade_reconcile_flow" = "2
2
1
1
cancelled_before_switch|2|1" ] || fail upgrade-reconcile-flow
unset upgrade_reconcile_flow

# 横向访问、DDL、TRUNCATE、角色切换和未登记未来对象必须保持默认拒绝。
expect_denied sentineledr-ingest "SELECT id FROM users LIMIT 1" ingest-users
expect_denied sentineledr-ingest "UPDATE agent_upgrade_jobs SET status='failed' WHERE false" ingest-upgrade-direct-update
expect_denied sentineledr-api "SELECT public.sentineledr_ack_agent_upgrade('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099',1,repeat('a',64),'m4113','failed')" api-upgrade-ack
expect_denied sentineledr-api "SELECT public.sentineledr_claim_agent_upgrade('30000000-0000-4000-8000-000000000001')" api-upgrade-claim
# 反例使用与正例相同的合法实参，唯一失败原因只能是授权；任一身份获得 EXECUTE 且
# 守卫失效时，调用会以 0/NULL/FALSE 成功返回并令断言失败。
expect_denied sentineledr-ingest "SELECT $upgrade_mark_sql" ingest-upgrade-reconcile-mark
expect_denied sentineledr-worker "SELECT $upgrade_mark_sql" worker-upgrade-reconcile-mark
expect_denied sentineledr-ingest "SELECT $upgrade_record_sql" ingest-upgrade-reconcile-record
expect_denied sentineledr-worker "SELECT $upgrade_record_sql" worker-upgrade-reconcile-record
expect_denied sentineledr-ingest "SELECT public.sentineledr_finalize_agent_upgrade_reconciliation($upgrade_fence_ids,2,'62000000-0000-4000-8000-000000000003','cancelled_before_switch')" ingest-upgrade-reconcile-finalize
expect_denied sentineledr-worker "SELECT public.sentineledr_finalize_agent_upgrade_reconciliation($upgrade_fence_ids,2,'62000000-0000-4000-8000-000000000003','cancelled_before_switch')" worker-upgrade-reconcile-finalize
expect_denied sentineledr-api "SELECT public.sentineledr_upgrade_file_fact_valid($upgrade_absent_fact,true)" api-upgrade-file-fact
expect_denied sentineledr-ingest "SELECT public.sentineledr_upgrade_file_fact_valid($upgrade_absent_fact,true)" ingest-upgrade-file-fact
expect_denied sentineledr-api "INSERT INTO agent_upgrade_reconciliation_observations SELECT * FROM agent_upgrade_reconciliation_observations WHERE false" api-upgrade-observation-insert
expect_denied sentineledr-api "UPDATE agent_upgrade_reconciliation_observations SET outcome=outcome WHERE false" api-upgrade-observation-update
expect_denied sentineledr-api "DELETE FROM agent_upgrade_reconciliation_observations WHERE false" api-upgrade-observation-delete
expect_denied sentineledr-ingest "SELECT id FROM agent_upgrade_reconciliation_observations LIMIT 1" ingest-upgrade-observation-read
expect_denied sentineledr-worker "SELECT id FROM agent_upgrade_reconciliation_observations LIMIT 1" worker-upgrade-observation-read
unset upgrade_fence_ids upgrade_file_fact upgrade_absent_fact upgrade_mark_sql upgrade_record_sql
expect_denied sentineledr-ingest "UPDATE agent_config_jobs SET status='failed' WHERE false" ingest-config-direct-update
expect_denied sentineledr-api "SELECT public.sentineledr_ack_agent_config('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099',1,repeat('a',64),'failed')" api-config-ack
expect_denied sentineledr-api "SELECT public.sentineledr_claim_agent_config('30000000-0000-4000-8000-000000000001')" api-config-claim
expect_denied sentineledr-ingest "UPDATE agent_maintenance_upgrade_jobs SET status='failed' WHERE false" ingest-maintenance-direct-update
expect_denied sentineledr-api "SELECT public.sentineledr_ack_agent_maintenance_upgrade('30000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000099','failed')" api-maintenance-ack
expect_denied sentineledr-api "SELECT public.sentineledr_claim_agent_maintenance_upgrade('30000000-0000-4000-8000-000000000001')" api-maintenance-claim
expect_denied sentineledr-ingest "SELECT public.sentineledr_guard_agent_control_job_insert()" ingest-maintenance-guard
expect_denied sentineledr-api "SELECT public.sentineledr_guard_agent_control_job_insert()" api-maintenance-guard
expect_denied sentineledr-api "SELECT * FROM public.sentineledr_claim_host_response('30000000-0000-4000-8000-000000000001')" api-host-response-claim
expect_denied sentineledr-api "SELECT public.sentineledr_ack_host_response('30000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001','failed')" api-host-response-ack
expect_denied sentineledr-ingest "SELECT (public.sentineledr_prepare_host_response('95000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001',950000000000001,'40000000-0000-4000-8000-000000000001','terminate_process',false,300)).id" ingest-host-response-prepare
expect_denied sentineledr-ingest "SELECT (public.sentineledr_prepare_host_restore('95000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000010','40000000-0000-4000-8000-000000000001',300)).id" ingest-host-restore-prepare
expect_denied sentineledr-ingest "SELECT (public.sentineledr_approve_host_response('10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','m4113')).id" ingest-host-response-approve
expect_denied sentineledr-ingest "SELECT * FROM public.sentineledr_get_host_response('10000000-0000-4000-8000-000000000001','95000000-0000-4000-8000-000000000001')" ingest-host-response-status
expect_denied sentineledr-ingest "SELECT name FROM organizations LIMIT 1" ingest-organization-name
expect_denied sentineledr-ingest "SELECT name FROM api_tokens LIMIT 1" ingest-token-name
expect_denied sentineledr-api "INSERT INTO events(org_id,server_id,type,data) VALUES('10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','process','{}')" api-events
expect_denied sentineledr-api "SELECT id FROM events LIMIT 1" api-event-base-identity
expect_denied sentineledr-api "SELECT data FROM events LIMIT 1" api-event-base-body
expect_denied sentineledr-api "SELECT trace_key FROM events LIMIT 1" api-event-base-trace
expect_denied sentineledr-api "SELECT agent_seq FROM events LIMIT 1" api-event-base-sequence
expect_denied sentineledr-api "UPDATE api_event_assets SET title=title" api-event-view-update
expect_denied sentineledr-api "UPDATE api_event_ssh_evidence SET source_ip=source_ip" api-ssh-event-view-update
expect_denied sentineledr-api "UPDATE api_event_process_evidence SET process_name=process_name" api-process-event-view-update
expect_denied sentineledr-api "UPDATE api_host_response_candidates SET target_kind=target_kind" api-host-response-candidate-update
expect_denied sentineledr-api "SELECT * FROM api_host_response_candidates_core LIMIT 1" api-host-response-candidate-core-read
expect_denied sentineledr-worker "SELECT * FROM api_host_response_candidates LIMIT 1" worker-host-response-candidate-read
expect_denied sentineledr-api "UPDATE api_event_network_evidence SET local_ip=local_ip" api-network-event-view-update
expect_denied sentineledr-api "UPDATE users SET auth_version=auth_version" api-user-auth-version
expect_denied sentineledr-api "UPDATE users SET username=username" api-user-username
expect_denied sentineledr-api "DELETE FROM user_login_history" api-login-history-delete
expect_denied sentineledr-api "UPDATE user_login_history SET user_id=user_id" api-login-history-user
expect_denied sentineledr-api "UPDATE user_login_history SET slot=slot" api-login-history-slot
expect_denied sentineledr-api "UPDATE findings SET title='tampered'" api-finding-evidence
expect_denied sentineledr-api "SELECT ip FROM audit_logs LIMIT 1" api-audit-ip
expect_denied sentineledr-api "SELECT id,org_id,user_id,action,target_type,target_id,detail,created_at FROM audit_logs LIMIT 1" api-audit-fixed-columns
expect_denied sentineledr-api "SELECT * FROM audit_logs LIMIT 1" api-audit-star
expect_denied sentineledr-api "UPDATE audit_logs SET action='tampered'" api-audit-update
expect_denied sentineledr-api "DELETE FROM audit_logs" api-audit-delete
# M4.493a：会派生通知的审计写入只能预分配 identity、RETURNING 常量；API 直接 RETURNING
# 审计 id 必须固定 42501，锁定 Go 侧不得依赖读回，也不得为此重新授予 audit_logs 列读权限。
expect_ok sentineledr-api "BEGIN; WITH allocated AS MATERIALIZED (SELECT nextval(pg_get_serial_sequence('public.audit_logs','id')) AS id), audited AS (INSERT INTO audit_logs(id,org_id,user_id,action,target_type,target_id,detail) OVERRIDING SYSTEM VALUE SELECT allocated.id,'10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','m4493','finding','50000000-0000-4000-8000-000000000001','{}'::jsonb FROM allocated RETURNING 1 AS committed) SELECT allocated.id FROM allocated CROSS JOIN audited; ROLLBACK" api-audit-preallocated-identity
api_audit_returning_error=$(PGUSER="$(login_for sentineledr-api)" PGPASSWORD="$(password_for sentineledr-api)" \
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --set=VERBOSITY=sqlstate --quiet \
	-c "BEGIN; INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail) VALUES('10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','m4493','finding','50000000-0000-4000-8000-000000000001','{}') RETURNING id; ROLLBACK" 2>&1) && fail api-audit-returning-id
case "$api_audit_returning_error" in *42501*) ;; *) fail api-audit-returning-id ;; esac
unset api_audit_returning_error
expect_denied sentineledr-api "UPDATE finding_comments SET body='tampered'" api-comment-update
expect_denied sentineledr-api "DELETE FROM finding_comments" api-comment-delete
expect_denied sentineledr-api "SELECT labels FROM sites LIMIT 1" api-site-labels
expect_denied sentineledr-api "SELECT * FROM sites LIMIT 1" api-site-star
expect_denied sentineledr-api "UPDATE sites SET cms=cms" api-site-update
expect_denied sentineledr-worker "SELECT id FROM users LIMIT 1" worker-users
expect_denied sentineledr-worker "UPDATE ai_settings SET enabled=false" worker-ai-settings
expect_denied sentineledr-api "UPDATE alert_channel_tests SET status='succeeded' WHERE false" api-alert-channel-test-status
expect_denied sentineledr-api "DELETE FROM alert_channel_tests" api-alert-channel-test-delete
expect_denied sentineledr-worker "SELECT actor_user_id FROM alert_channel_tests LIMIT 1" worker-alert-channel-test-actor
expect_denied sentineledr-worker "INSERT INTO alert_channel_tests(request_id,org_id,actor_user_id,kind,tested_version,status) VALUES('73333333-3333-4333-8333-333333333334','10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','telegram',1,'queued')" worker-alert-channel-test-insert
expect_denied sentineledr-worker "DELETE FROM alert_channel_tests" worker-alert-channel-test-delete
expect_denied sentineledr-api "INSERT INTO alert_delivery_attempts(id,org_id,finding_id,kind,status) VALUES('74444444-4444-4444-8444-444444444444','10000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000001','telegram','running')" api-alert-delivery-insert
expect_denied sentineledr-api "UPDATE alert_delivery_attempts SET status='unknown' WHERE false" api-alert-delivery-update
expect_denied sentineledr-api "DELETE FROM alert_delivery_attempts" api-alert-delivery-delete
expect_denied sentineledr-api "SELECT public.sentineledr_sweep_alert_delivery_history()" api-alert-delivery-retention
expect_denied sentineledr-worker "UPDATE alert_delivery_attempts SET kind='webhook' WHERE false" worker-alert-delivery-kind-update
expect_denied sentineledr-worker "DELETE FROM alert_delivery_attempts" worker-alert-delivery-delete
expect_ok sentineledr-worker "SELECT id,org_id,server_id,site_id FROM events LIMIT 1"
expect_denied sentineledr-worker "SELECT data FROM events LIMIT 1" worker-event-body
expect_denied sentineledr-worker "SELECT agent_seq FROM events LIMIT 1" worker-event-sequence
expect_ok sentineledr-worker "SELECT id,source_event_id,org_id,server_id FROM session_recordings LIMIT 1"
expect_denied sentineledr-worker "SELECT timeline FROM session_recordings LIMIT 1" worker-recording-timeline
expect_denied sentineledr-worker "SELECT actor_user FROM session_recordings LIMIT 1" worker-recording-metadata
expect_denied sentineledr-worker "UPDATE session_recordings SET server_id=server_id" worker-recording-update
expect_denied sentineledr-worker "SELECT status FROM agent_commands LIMIT 1" worker-command-body
expect_denied sentineledr-worker "TRUNCATE events" worker-truncate
expect_denied sentineledr-admin "SELECT username FROM users LIMIT 1" admin-users
expect_denied sentineledr-admin "SELECT key_identity FROM refresh_key_identity LIMIT 1" admin-refresh-key-identity
expect_denied sentineledr-admin "SELECT name FROM organizations LIMIT 1" admin-organization-name
expect_denied sentineledr-replay "SELECT id FROM events LIMIT 1" replay-events
expect_denied sentineledr-retire "SELECT id FROM servers LIMIT 1" retire-servers
expect_denied sentineledr-api "CREATE TABLE m4113_forbidden(id bigint)" api-ddl
expect_denied sentineledr-api "SET ROLE \"sentineledr-migrate\"" api-set-role

expect_ok sentineledr-migrate "CREATE TABLE m4113_future_acl(id bigint)"
future_owner=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='public.m4113_future_acl'::regclass") || fail future-owner
[ "$future_owner" = sentineledr-migrate ] || fail future-owner
expect_denied sentineledr-worker "SELECT * FROM m4113_future_acl" worker-future-table
expect_ok sentineledr-migrate "DROP TABLE m4113_future_acl"
unset future_owner

# 真实服务端行为：使用会话内更短值快速触发同一 PostgreSQL 机制，并只按 SQLSTATE
# 判定，不把服务端正文写到测试日志。57014=statement timeout，55P03=lock timeout。
password=$(password_for sentineledr-worker)
worker_login=$(login_for sentineledr-worker)
statement_error=$(PGUSER="$worker_login" PGPASSWORD="$password" psql --no-psqlrc \
	--set=ON_ERROR_STOP=1 --set=VERBOSITY=sqlstate --quiet \
	-c "SET statement_timeout='100ms'; SELECT pg_sleep(1)" 2>&1) && fail statement-timeout
case "$statement_error" in *57014*) ;; *) fail statement-timeout ;; esac

PGUSER="$worker_login" PGPASSWORD="$password" PGAPPNAME=m4114-lock-holder \
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet \
	-c "BEGIN; SELECT pg_advisory_xact_lock(4114); SELECT pg_sleep(2); ROLLBACK" \
	>/dev/null 2>&1 &
holder_pid=$!
ready=0
attempt=0
while [ "$attempt" -lt 40 ]; do
	active=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT count(*) FROM pg_stat_activity WHERE application_name='m4114-lock-holder' AND wait_event='PgSleep'" 2>/dev/null) || fail lock-observer
	if [ "$active" = 1 ]; then
		ready=1
		break
	fi
	attempt=$((attempt + 1))
	sleep 0.05
done
[ "$ready" = 1 ] || fail lock-holder
lock_error=$(PGUSER="$worker_login" PGPASSWORD="$password" psql --no-psqlrc \
	--set=ON_ERROR_STOP=1 --set=VERBOSITY=sqlstate --quiet \
	-c "SET statement_timeout='1s'; SET lock_timeout='100ms'; SELECT pg_advisory_xact_lock(4114)" 2>&1) && fail lock-timeout
case "$lock_error" in *55P03*) ;; *) fail lock-timeout ;; esac
wait "$holder_pid" || fail lock-holder

# 空闲事务超时必须断开会话并回滚未提交事实；25P03 是 PostgreSQL 的固定类别。
idle_error=$(
	{
		printf '%s\n' \
			"SET idle_in_transaction_session_timeout='100ms';" \
			"BEGIN;" \
			"UPDATE agents SET version='m4114-uncommitted' WHERE id='30000000-0000-4000-8000-000000000001';"
		# 保持 stdin 打开但不发送下一条 SQL，让服务端处于真正的 idle in transaction。
		sleep 0.5
		printf '%s\n' "COMMIT;"
	} | PGUSER="$worker_login" PGPASSWORD="$password" psql --no-psqlrc \
		--set=ON_ERROR_STOP=1 --set=VERBOSITY=sqlstate --quiet 2>&1
) && fail idle-transaction-timeout
case "$idle_error" in *25P03*) ;; *) fail idle-transaction-timeout ;; esac
uncommitted=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT count(*) FROM agents WHERE id='30000000-0000-4000-8000-000000000001' AND version='m4114-uncommitted'") || fail idle-transaction-rollback
[ "$uncommitted" = 0 ] || fail idle-transaction-rollback
unset password worker_login statement_error lock_error idle_error holder_pid ready attempt active uncommitted

# 成功路径必须证明夹具已离线，收敛失败不能静默留给后续集成测试。
quiesce_fixture || fail fixture-quiesce
online_fixture=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT (SELECT count(*) FROM agents WHERE id='30000000-0000-4000-8000-000000000001' AND status='online') + (SELECT count(*) FROM servers WHERE id='20000000-0000-4000-8000-000000000001' AND status='online')") || fail fixture-quiesce
[ "$online_fixture" = 0 ] || fail fixture-quiesce
trap - EXIT
unset online_fixture

printf '%s\n' 'postgres role tests passed'
