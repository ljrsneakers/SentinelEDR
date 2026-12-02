#!/bin/sh
set -eu

# PostgreSQL 服务身份只在这个一次性容器中由 bootstrap owner 创建/收紧。
# 明文口令来自环境变量，不进入 argv、SQL 文件或诊断输出；应用容器永远不拿 owner 凭据。

fail() {
	printf '%s\n' 'postgres role bootstrap failed' >&2
	exit 1
}

valid_secret() {
	secret=$1
	length=${#secret}
	[ "$length" -ge 32 ] && [ "$length" -le 128 ] || return 1
	case "$secret" in
		*[!A-Za-z0-9_-]*) return 1 ;;
	esac
}

POSTGRES_MIGRATOR_ACTIVE_SLOT=${POSTGRES_MIGRATOR_ACTIVE_SLOT:-a}
POSTGRES_INGEST_ACTIVE_SLOT=${POSTGRES_INGEST_ACTIVE_SLOT:-a}
POSTGRES_API_ACTIVE_SLOT=${POSTGRES_API_ACTIVE_SLOT:-a}
POSTGRES_WORKER_ACTIVE_SLOT=${POSTGRES_WORKER_ACTIVE_SLOT:-a}
POSTGRES_ADMIN_ACTIVE_SLOT=${POSTGRES_ADMIN_ACTIVE_SLOT:-a}
POSTGRES_REPLAY_ACTIVE_SLOT=${POSTGRES_REPLAY_ACTIVE_SLOT:-a}
POSTGRES_RETIRE_ACTIVE_SLOT=${POSTGRES_RETIRE_ACTIVE_SLOT:-a}
POSTGRES_MIGRATOR_PREVIOUS_PASSWORD=${POSTGRES_MIGRATOR_PREVIOUS_PASSWORD-}
POSTGRES_INGEST_PREVIOUS_PASSWORD=${POSTGRES_INGEST_PREVIOUS_PASSWORD-}
POSTGRES_API_PREVIOUS_PASSWORD=${POSTGRES_API_PREVIOUS_PASSWORD-}
POSTGRES_WORKER_PREVIOUS_PASSWORD=${POSTGRES_WORKER_PREVIOUS_PASSWORD-}
POSTGRES_ADMIN_PREVIOUS_PASSWORD=${POSTGRES_ADMIN_PREVIOUS_PASSWORD-}
POSTGRES_REPLAY_PREVIOUS_PASSWORD=${POSTGRES_REPLAY_PREVIOUS_PASSWORD-}
POSTGRES_RETIRE_PREVIOUS_PASSWORD=${POSTGRES_RETIRE_PREVIOUS_PASSWORD-}
export POSTGRES_MIGRATOR_ACTIVE_SLOT POSTGRES_INGEST_ACTIVE_SLOT POSTGRES_API_ACTIVE_SLOT
export POSTGRES_WORKER_ACTIVE_SLOT POSTGRES_ADMIN_ACTIVE_SLOT POSTGRES_REPLAY_ACTIVE_SLOT
export POSTGRES_RETIRE_ACTIVE_SLOT POSTGRES_MIGRATOR_PREVIOUS_PASSWORD POSTGRES_INGEST_PREVIOUS_PASSWORD
export POSTGRES_API_PREVIOUS_PASSWORD POSTGRES_WORKER_PREVIOUS_PASSWORD POSTGRES_ADMIN_PREVIOUS_PASSWORD
export POSTGRES_REPLAY_PREVIOUS_PASSWORD POSTGRES_RETIRE_PREVIOUS_PASSWORD

slot_vars='POSTGRES_MIGRATOR_ACTIVE_SLOT POSTGRES_INGEST_ACTIVE_SLOT POSTGRES_API_ACTIVE_SLOT POSTGRES_WORKER_ACTIVE_SLOT POSTGRES_ADMIN_ACTIVE_SLOT POSTGRES_REPLAY_ACTIVE_SLOT POSTGRES_RETIRE_ACTIVE_SLOT'
for name in $slot_vars; do
	eval "value=\${$name}"
	case "$value" in
		a|b) ;;
		*) fail ;;
	esac
done

required='POSTGRES_MIGRATOR_PASSWORD POSTGRES_INGEST_PASSWORD POSTGRES_API_PASSWORD POSTGRES_WORKER_PASSWORD POSTGRES_ADMIN_PASSWORD POSTGRES_REPLAY_PASSWORD POSTGRES_RETIRE_PASSWORD'
previous='POSTGRES_MIGRATOR_PREVIOUS_PASSWORD POSTGRES_INGEST_PREVIOUS_PASSWORD POSTGRES_API_PREVIOUS_PASSWORD POSTGRES_WORKER_PREVIOUS_PASSWORD POSTGRES_ADMIN_PREVIOUS_PASSWORD POSTGRES_REPLAY_PREVIOUS_PASSWORD POSTGRES_RETIRE_PREVIOUS_PASSWORD'
for name in $required; do
	eval "value=\${$name-}"
	valid_secret "$value" || fail
done
for name in $previous; do
	eval "value=\${$name-}"
	[ -z "$value" ] || valid_secret "$value" || fail
done

# 七组 active 与可选 previous 必须全局互异，也不得复用 bootstrap owner 口令。
# previous 永远属于 active 的另一槽，避免同一登录身份原地换密打断滚动实例。
seen='|'
for name in $required $previous; do
	eval "value=\${$name}"
	[ -n "$value" ] || continue
	case "$seen" in
		*"|$value|"*) fail ;;
	esac
	[ "$value" != "${PGPASSWORD-}" ] || fail
	seen="${seen}${value}|"
done
unset value seen secret length name required previous slot_vars

# 旧版 Compose 曾让 bootstrap owner 创建全部表。先只读识别旧对象；默认在创建/轮换
# 任何角色前失败关闭。运维只有在确认这是 SentinelEDR 独占数据库、且不存在混合 owner
# 后，才可显式批准一次性 ownership 收敛。
case "${POSTGRES_ADOPT_EXISTING_OWNER:-0}" in
	0|1) ;;
	*) fail ;;
esac
case "${POSTGRES_FINALIZE_LEGACY_LOGINS:-0}" in
	0|1) ;;
	*) fail ;;
esac
export POSTGRES_FINALIZE_LEGACY_LOGINS
legacy_objects=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m') AND pg_get_userbyid(c.relowner) <> 'sentineledr-migrate') + (SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public' AND t.typtype IN ('e','d') AND pg_get_userbyid(t.typowner) <> 'sentineledr-migrate' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'))" 2>/dev/null) || fail
case "$legacy_objects" in
	''|*[!0-9]*) fail ;;
esac
if [ "$legacy_objects" -gt 0 ]; then
	[ "${POSTGRES_ADOPT_EXISTING_OWNER:-0}" = 1 ] || fail
	mixed_owners=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m') AND pg_get_userbyid(c.relowner) NOT IN (current_user,'sentineledr-migrate')) + (SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public' AND t.typtype IN ('e','d') AND pg_get_userbyid(t.typowner) NOT IN (current_user,'sentineledr-migrate') AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'))" 2>/dev/null) || fail
	[ "$mixed_owners" = 0 ] || fail
fi

# capability 固定持有对象与 ACL，A/B LOGIN 槽只负责认证。旧版同名 LOGIN 默认
# 保留到运维显式 finalize；既有连接不会被脚本强制终止。
psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null 2>&1 || fail
BEGIN;
SELECT format(
  'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD NULL',
  role_name
)
FROM unnest(ARRAY[
  'sentineledr-migrate','sentineledr-ingest','sentineledr-api','sentineledr-worker',
  'sentineledr-admin','sentineledr-replay','sentineledr-retire'
]) AS wanted(role_name)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = wanted.role_name)
\gexec
SELECT format(
  'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD NULL',
  role_name || suffix
)
FROM unnest(ARRAY[
  'sentineledr-migrate','sentineledr-ingest','sentineledr-api','sentineledr-worker',
  'sentineledr-admin','sentineledr-replay','sentineledr-retire'
]) AS wanted(role_name)
CROSS JOIN unnest(ARRAY['-a','-b']) AS slots(suffix)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = wanted.role_name || slots.suffix)
\gexec
COMMIT;
SQL

if [ "$legacy_objects" -gt 0 ]; then
	# 精确转移当前数据库 public schema 中的受管表/序列/视图和非 extension enum/domain；
	# 不使用 REASSIGN OWNED，避免误改同一 bootstrap 角色拥有的其它数据库或 tablespace。
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null 2>&1 || fail
SELECT format(
  'ALTER %s %I.%I OWNER TO %I',
  CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,
  n.nspname, c.relname, 'sentineledr-migrate'
)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m')
  AND pg_get_userbyid(c.relowner)=current_user
  AND NOT EXISTS (
    SELECT 1 FROM pg_depend d
    WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e'
  )
ORDER BY CASE c.relkind WHEN 'S' THEN 2 ELSE 1 END, c.oid
\gexec
SELECT format('ALTER TYPE %I.%I OWNER TO %I', n.nspname, t.typname, 'sentineledr-migrate')
FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace
WHERE n.nspname='public' AND t.typtype IN ('e','d')
  AND pg_get_userbyid(t.typowner)=current_user
  AND NOT EXISTS (
    SELECT 1 FROM pg_depend d
    WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'
  )
ORDER BY t.oid
\gexec
SQL
	remaining=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m') AND pg_get_userbyid(c.relowner) <> 'sentineledr-migrate' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')) + (SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public' AND t.typtype IN ('e','d') AND pg_get_userbyid(t.typowner) <> 'sentineledr-migrate' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e'))" 2>/dev/null) || fail
	[ "$remaining" = 0 ] || fail
fi
unset legacy_objects mixed_owners remaining

psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null 2>&1 || fail
\getenv migrator_password POSTGRES_MIGRATOR_PASSWORD
\getenv ingest_password POSTGRES_INGEST_PASSWORD
\getenv api_password POSTGRES_API_PASSWORD
\getenv worker_password POSTGRES_WORKER_PASSWORD
\getenv admin_password POSTGRES_ADMIN_PASSWORD
\getenv replay_password POSTGRES_REPLAY_PASSWORD
\getenv retire_password POSTGRES_RETIRE_PASSWORD
\getenv migrator_previous POSTGRES_MIGRATOR_PREVIOUS_PASSWORD
\getenv ingest_previous POSTGRES_INGEST_PREVIOUS_PASSWORD
\getenv api_previous POSTGRES_API_PREVIOUS_PASSWORD
\getenv worker_previous POSTGRES_WORKER_PREVIOUS_PASSWORD
\getenv admin_previous POSTGRES_ADMIN_PREVIOUS_PASSWORD
\getenv replay_previous POSTGRES_REPLAY_PREVIOUS_PASSWORD
\getenv retire_previous POSTGRES_RETIRE_PREVIOUS_PASSWORD
\getenv migrator_slot POSTGRES_MIGRATOR_ACTIVE_SLOT
\getenv ingest_slot POSTGRES_INGEST_ACTIVE_SLOT
\getenv api_slot POSTGRES_API_ACTIVE_SLOT
\getenv worker_slot POSTGRES_WORKER_ACTIVE_SLOT
\getenv admin_slot POSTGRES_ADMIN_ACTIVE_SLOT
\getenv replay_slot POSTGRES_REPLAY_ACTIVE_SLOT
\getenv retire_slot POSTGRES_RETIRE_ACTIVE_SLOT
\getenv finalize_legacy POSTGRES_FINALIZE_LEGACY_LOGINS

BEGIN;

CREATE TEMP TABLE wanted_role_slots(
  capability text PRIMARY KEY,
  active_login text UNIQUE NOT NULL,
  active_password text NOT NULL,
  previous_login text UNIQUE NOT NULL,
  previous_password text NOT NULL,
  statement_limit text NOT NULL,
  lock_limit text NOT NULL,
  idle_tx_limit text NOT NULL
) ON COMMIT DROP;

CREATE TEMP TABLE wanted_role_config(finalize_legacy boolean NOT NULL) ON COMMIT DROP;
INSERT INTO wanted_role_config VALUES (:'finalize_legacy'='1');

INSERT INTO wanted_role_slots VALUES
  ('sentineledr-migrate', 'sentineledr-migrate-' || :'migrator_slot', :'migrator_password', 'sentineledr-migrate-' || CASE :'migrator_slot' WHEN 'a' THEN 'b' ELSE 'a' END, :'migrator_previous', '240s', '30s', '60s'),
  ('sentineledr-ingest',  'sentineledr-ingest-'  || :'ingest_slot',  :'ingest_password',  'sentineledr-ingest-'  || CASE :'ingest_slot'  WHEN 'a' THEN 'b' ELSE 'a' END, :'ingest_previous',  '30s',  '5s',  '30s'),
  ('sentineledr-api',     'sentineledr-api-'     || :'api_slot',     :'api_password',     'sentineledr-api-'     || CASE :'api_slot'     WHEN 'a' THEN 'b' ELSE 'a' END, :'api_previous',     '30s',  '5s',  '30s'),
  ('sentineledr-worker',  'sentineledr-worker-'  || :'worker_slot',  :'worker_password',  'sentineledr-worker-'  || CASE :'worker_slot'  WHEN 'a' THEN 'b' ELSE 'a' END, :'worker_previous',  '30s',  '5s',  '30s'),
  ('sentineledr-admin',   'sentineledr-admin-'   || :'admin_slot',   :'admin_password',   'sentineledr-admin-'   || CASE :'admin_slot'   WHEN 'a' THEN 'b' ELSE 'a' END, :'admin_previous',   '30s',  '5s',  '30s'),
  ('sentineledr-replay',  'sentineledr-replay-'  || :'replay_slot',  :'replay_password',  'sentineledr-replay-'  || CASE :'replay_slot'  WHEN 'a' THEN 'b' ELSE 'a' END, :'replay_previous',  '30s',  '5s',  '30s'),
  ('sentineledr-retire',  'sentineledr-retire-'  || :'retire_slot',  :'retire_password',  'sentineledr-retire-'  || CASE :'retire_slot'  WHEN 'a' THEN 'b' ELSE 'a' END, :'retire_previous',  '30s',  '5s',  '30s');

-- NOLOGIN/改密都不会终止既有会话。清 previous 或首次退役旧版无后缀 LOGIN 前，
-- 必须由运维先滚完连接并由 pg_stat_activity 证明 session_user 已归零。
DO $drain$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM wanted_role_slots w
    JOIN pg_stat_activity a ON a.usename=w.previous_login
    WHERE w.previous_password=''
  ) THEN
    RAISE EXCEPTION 'previous login still active';
  END IF;
  IF (SELECT finalize_legacy FROM wanted_role_config) AND EXISTS (
    SELECT 1
    FROM wanted_role_slots w
    JOIN pg_stat_activity a ON a.usename=w.capability
  ) THEN
    RAISE EXCEPTION 'legacy login still active';
  END IF;
END
$drain$;

SELECT CASE WHEN NOT r.rolcanlogin OR (SELECT finalize_legacy FROM wanted_role_config) THEN format(
  'ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL',
  w.capability
) ELSE format(
  'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1',
  w.capability
) END
FROM wanted_role_slots w
JOIN pg_roles r ON r.rolname=w.capability
\gexec

SELECT format(
  'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL %L PASSWORD %L',
  active_login, 'infinity', active_password
)
FROM wanted_role_slots
\gexec

SELECT CASE WHEN previous_password = '' THEN format(
  'ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL',
  previous_login
) ELSE format(
  'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 VALID UNTIL %L PASSWORD %L',
  previous_login, 'infinity', previous_password
) END
FROM wanted_role_slots
\gexec

SELECT format('GRANT %I TO %I WITH ADMIN FALSE, INHERIT FALSE, SET TRUE', capability, login_name)
FROM wanted_role_slots
CROSS JOIN LATERAL (VALUES (active_login), (previous_login)) AS logins(login_name)
\gexec

-- 登录槽只能切换到自己的 capability；发现任何额外 membership 时整拍回滚。
DO $guard$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_auth_members am
    JOIN pg_roles granted ON granted.oid=am.roleid
    JOIN pg_roles member ON member.oid=am.member
    WHERE member.rolname IN (
      SELECT active_login FROM wanted_role_slots
      UNION ALL SELECT previous_login FROM wanted_role_slots
    ) AND NOT EXISTS (
      SELECT 1 FROM wanted_role_slots w
      WHERE w.capability=granted.rolname
        AND member.rolname IN (w.active_login,w.previous_login)
        AND NOT am.admin_option AND NOT am.inherit_option AND am.set_option
    )
  ) OR EXISTS (
    SELECT 1
    FROM pg_auth_members am
    JOIN pg_roles member ON member.oid=am.member
    WHERE member.rolname IN (SELECT capability FROM wanted_role_slots)
  ) THEN
    RAISE EXCEPTION 'unexpected role membership';
  END IF;
END
$guard$;

-- capability 继续承载对象 ACL；槽位在认证后自动 SET ROLE，并承载 M4.114 的
-- 服务端期限。两个槽都预置相同 profile，切换 active 不会产生无限默认窗口。
SELECT format('ALTER ROLE %I IN DATABASE %I SET role TO %L', login_name, current_database(), capability)
FROM wanted_role_slots
CROSS JOIN LATERAL (VALUES (active_login), (previous_login)) AS logins(login_name)
\gexec

WITH settings(login_name, setting_name, setting_value) AS (
  SELECT login_name, setting_name, setting_value
  FROM wanted_role_slots
  CROSS JOIN LATERAL (VALUES (active_login), (previous_login)) AS logins(login_name)
  CROSS JOIN LATERAL (VALUES
    ('statement_timeout', statement_limit),
    ('lock_timeout', lock_limit),
    ('idle_in_transaction_session_timeout', idle_tx_limit)
  ) AS limits(setting_name, setting_value)
)
SELECT format(
  'ALTER ROLE %I IN DATABASE %I SET %I TO %L',
  login_name, current_database(), setting_name, setting_value
)
FROM settings
ORDER BY login_name, setting_name
\gexec

WITH settings(capability, setting_name) AS (
  SELECT capability, setting_name
  FROM wanted_role_slots
  CROSS JOIN (VALUES ('statement_timeout'),('lock_timeout'),('idle_in_transaction_session_timeout')) AS limits(setting_name)
)
SELECT format('ALTER ROLE %I IN DATABASE %I RESET %I', capability, current_database(), setting_name)
FROM settings
JOIN pg_roles r ON r.rolname=settings.capability
WHERE NOT r.rolcanlogin
ORDER BY capability, setting_name
\gexec

-- PUBLIC 不得自行连接、建临时表或在 public schema 建对象。bootstrap owner 保留隐式
-- 所有者能力；只有迁移器可创建 schema 对象，运行身份均为默认拒绝。
SELECT format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database())
\gexec
SELECT format(
  'GRANT CONNECT ON DATABASE %I TO "sentineledr-migrate", "sentineledr-ingest", "sentineledr-api", "sentineledr-worker", "sentineledr-admin", "sentineledr-replay", "sentineledr-retire", "sentineledr-migrate-a", "sentineledr-migrate-b", "sentineledr-ingest-a", "sentineledr-ingest-b", "sentineledr-api-a", "sentineledr-api-b", "sentineledr-worker-a", "sentineledr-worker-b", "sentineledr-admin-a", "sentineledr-admin-b", "sentineledr-replay-a", "sentineledr-replay-b", "sentineledr-retire-a", "sentineledr-retire-b"',
  current_database()
)
\gexec
SELECT format('GRANT CREATE ON DATABASE %I TO "sentineledr-migrate"', current_database())
\gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO "sentineledr-migrate";
GRANT USAGE ON SCHEMA public TO "sentineledr-ingest", "sentineledr-api", "sentineledr-worker", "sentineledr-admin", "sentineledr-replay", "sentineledr-retire";
COMMIT;
SQL

# 尽量缩短一次性容器内 secret 的可达时间。
unset POSTGRES_MIGRATOR_PASSWORD POSTGRES_INGEST_PASSWORD POSTGRES_API_PASSWORD
unset POSTGRES_WORKER_PASSWORD POSTGRES_ADMIN_PASSWORD POSTGRES_REPLAY_PASSWORD POSTGRES_RETIRE_PASSWORD
unset POSTGRES_MIGRATOR_PREVIOUS_PASSWORD POSTGRES_INGEST_PREVIOUS_PASSWORD POSTGRES_API_PREVIOUS_PASSWORD
unset POSTGRES_WORKER_PREVIOUS_PASSWORD POSTGRES_ADMIN_PREVIOUS_PASSWORD POSTGRES_REPLAY_PREVIOUS_PASSWORD
unset POSTGRES_RETIRE_PREVIOUS_PASSWORD
