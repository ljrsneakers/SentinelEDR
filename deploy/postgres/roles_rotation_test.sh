#!/bin/sh
set -eu

# 仅在隔离 PostgreSQL 16 中运行。验证 A/B 重叠、drain-before-retire，以及从
# M4.113 无后缀 LOGIN 升级时的显式 finalize 门。失败不回显测试凭据或服务端正文。

fail() {
	printf 'postgres role rotation test failed: %s\n' "$1" >&2
	exit 1
}

roles_script=/usr/local/bin/postgres-roles.sh
roles_test=/usr/local/bin/postgres-roles-test.sh
[ -r "$roles_script" ] || fail configuration
[ -r "$roles_test" ] || fail configuration

old_migrator=$POSTGRES_MIGRATOR_PASSWORD
old_ingest=$POSTGRES_INGEST_PASSWORD
old_api=$POSTGRES_API_PASSWORD
old_worker=$POSTGRES_WORKER_PASSWORD
old_admin=$POSTGRES_ADMIN_PASSWORD
old_replay=$POSTGRES_REPLAY_PASSWORD
old_retire=$POSTGRES_RETIRE_PASSWORD

POSTGRES_MIGRATOR_ACTIVE_SLOT=b
POSTGRES_INGEST_ACTIVE_SLOT=b
POSTGRES_API_ACTIVE_SLOT=b
POSTGRES_WORKER_ACTIVE_SLOT=b
POSTGRES_ADMIN_ACTIVE_SLOT=b
POSTGRES_REPLAY_ACTIVE_SLOT=b
POSTGRES_RETIRE_ACTIVE_SLOT=b
POSTGRES_MIGRATOR_PREVIOUS_PASSWORD=$old_migrator
POSTGRES_INGEST_PREVIOUS_PASSWORD=$old_ingest
POSTGRES_API_PREVIOUS_PASSWORD=$old_api
POSTGRES_WORKER_PREVIOUS_PASSWORD=$old_worker
POSTGRES_ADMIN_PREVIOUS_PASSWORD=$old_admin
POSTGRES_REPLAY_PREVIOUS_PASSWORD=$old_replay
POSTGRES_RETIRE_PREVIOUS_PASSWORD=$old_retire
POSTGRES_MIGRATOR_PASSWORD=M4115_Migrator_New_20260816_xxxxxxx
POSTGRES_INGEST_PASSWORD=M4115_Ingest_New_20260816_xxxxxxxxx
POSTGRES_API_PASSWORD=M4115_Api_New_20260816_xxxxxxxxxxxx
POSTGRES_WORKER_PASSWORD=M4115_Worker_New_20260816_xxxxxxxxx
POSTGRES_ADMIN_PASSWORD=M4115_Admin_New_20260816_xxxxxxxxxx
POSTGRES_REPLAY_PASSWORD=M4115_Replay_New_20260816_xxxxxxxxx
POSTGRES_RETIRE_PASSWORD=M4115_Retire_New_20260816_xxxxxxxx
export POSTGRES_MIGRATOR_ACTIVE_SLOT POSTGRES_INGEST_ACTIVE_SLOT POSTGRES_API_ACTIVE_SLOT
export POSTGRES_WORKER_ACTIVE_SLOT POSTGRES_ADMIN_ACTIVE_SLOT POSTGRES_REPLAY_ACTIVE_SLOT
export POSTGRES_RETIRE_ACTIVE_SLOT POSTGRES_MIGRATOR_PREVIOUS_PASSWORD POSTGRES_INGEST_PREVIOUS_PASSWORD
export POSTGRES_API_PREVIOUS_PASSWORD POSTGRES_WORKER_PREVIOUS_PASSWORD POSTGRES_ADMIN_PREVIOUS_PASSWORD
export POSTGRES_REPLAY_PREVIOUS_PASSWORD POSTGRES_RETIRE_PREVIOUS_PASSWORD
export POSTGRES_MIGRATOR_PASSWORD POSTGRES_INGEST_PASSWORD POSTGRES_API_PASSWORD POSTGRES_WORKER_PASSWORD
export POSTGRES_ADMIN_PASSWORD POSTGRES_REPLAY_PASSWORD POSTGRES_RETIRE_PASSWORD

# overlap 可重复执行；新 B 与旧 A 均认证为同一 capability，完整 ACL/profile 不漂移。
sh "$roles_script" >/dev/null 2>&1 || fail overlap
sh "$roles_script" >/dev/null 2>&1 || fail overlap-idempotent
sh "$roles_test" >/dev/null 2>&1 || fail overlap-matrix

# 清 previous 代表退役 A。仍有旧 session_user 时整笔角色事务必须失败，且旧凭据
# 继续可认证，避免部分退役后滚动实例失联。
PGUSER=sentineledr-worker-a PGPASSWORD="$old_worker" PGAPPNAME=m4115-old-slot \
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet -c 'SELECT pg_sleep(30)' >/dev/null 2>&1 &
old_pid=$!
ready=0
attempt=0
while [ "$attempt" -lt 60 ]; do
	active=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT count(*) FROM pg_stat_activity WHERE application_name='m4115-old-slot' AND usename='sentineledr-worker-a'") || fail observer
	if [ "$active" = 1 ]; then
		ready=1
		break
	fi
	attempt=$((attempt + 1))
	sleep 0.05
done
[ "$ready" = 1 ] || fail old-session

POSTGRES_MIGRATOR_PREVIOUS_PASSWORD=
POSTGRES_INGEST_PREVIOUS_PASSWORD=
POSTGRES_API_PREVIOUS_PASSWORD=
POSTGRES_WORKER_PREVIOUS_PASSWORD=
POSTGRES_ADMIN_PREVIOUS_PASSWORD=
POSTGRES_REPLAY_PREVIOUS_PASSWORD=
POSTGRES_RETIRE_PREVIOUS_PASSWORD=
export POSTGRES_MIGRATOR_PREVIOUS_PASSWORD POSTGRES_INGEST_PREVIOUS_PASSWORD POSTGRES_API_PREVIOUS_PASSWORD
export POSTGRES_WORKER_PREVIOUS_PASSWORD POSTGRES_ADMIN_PREVIOUS_PASSWORD POSTGRES_REPLAY_PREVIOUS_PASSWORD
export POSTGRES_RETIRE_PREVIOUS_PASSWORD
if sh "$roles_script" >/dev/null 2>&1; then
	fail retire-with-session
fi
old_state=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT rolcanlogin FROM pg_roles WHERE rolname='sentineledr-worker-a'") || fail old-state
[ "$old_state" = t ] || fail retire-rollback
kill "$old_pid" >/dev/null 2>&1 || true
wait "$old_pid" >/dev/null 2>&1 || true
psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet \
	-c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='m4115-old-slot' AND usename='sentineledr-worker-a'" \
	>/dev/null 2>&1 || fail old-session-drain

sh "$roles_script" >/dev/null 2>&1 || fail retire
sh "$roles_script" >/dev/null 2>&1 || fail retire-idempotent
sh "$roles_test" >/dev/null 2>&1 || fail retired-matrix
if PGUSER=sentineledr-worker-a PGPASSWORD="$old_worker" psql --no-psqlrc \
	--set=ON_ERROR_STOP=1 --quiet -c 'SELECT 1' >/dev/null 2>&1; then
	fail retired-auth
fi

# 模拟从 M4.113 升级：无后缀 role 仍是旧实例 LOGIN。普通 dbroles 只准备槽位，
# 不会先切断旧实例；显式 finalize 在旧 session 归零前同样失败关闭。
legacy_password=M4115_Legacy_Admin_20260816_xxxxxxxx
export legacy_password
psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet <<'SQL' >/dev/null 2>&1 || fail legacy-prepare
\getenv legacy_password legacy_password
SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', 'sentineledr-admin', :'legacy_password')
\gexec
SELECT format('ALTER ROLE %I IN DATABASE %I SET statement_timeout TO %L', 'sentineledr-admin', current_database(), '30s')
\gexec
SELECT format('ALTER ROLE %I IN DATABASE %I SET lock_timeout TO %L', 'sentineledr-admin', current_database(), '5s')
\gexec
SELECT format('ALTER ROLE %I IN DATABASE %I SET idle_in_transaction_session_timeout TO %L', 'sentineledr-admin', current_database(), '30s')
\gexec
SQL
POSTGRES_FINALIZE_LEGACY_LOGINS=0
export POSTGRES_FINALIZE_LEGACY_LOGINS
sh "$roles_script" >/dev/null 2>&1 || fail legacy-preserve
legacy_state=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT rolcanlogin FROM pg_roles WHERE rolname='sentineledr-admin'") || fail legacy-state
[ "$legacy_state" = t ] || fail legacy-preserve
legacy_timeouts=$(PGUSER=sentineledr-admin PGPASSWORD="$legacy_password" psql --no-psqlrc \
	--set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT string_agg(name || '=' || setting || unit, ',' ORDER BY name) FROM pg_settings WHERE name IN ('statement_timeout','lock_timeout','idle_in_transaction_session_timeout')" 2>/dev/null) || fail legacy-timeout
[ "$legacy_timeouts" = 'idle_in_transaction_session_timeout=30000ms,lock_timeout=5000ms,statement_timeout=30000ms' ] || fail legacy-timeout

PGUSER=sentineledr-admin PGPASSWORD="$legacy_password" PGAPPNAME=m4115-legacy-login \
	psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet -c 'SELECT pg_sleep(30)' >/dev/null 2>&1 &
legacy_pid=$!
ready=0
attempt=0
while [ "$attempt" -lt 60 ]; do
	active=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
		-c "SELECT count(*) FROM pg_stat_activity WHERE application_name='m4115-legacy-login' AND usename='sentineledr-admin'") || fail legacy-observer
	if [ "$active" = 1 ]; then
		ready=1
		break
	fi
	attempt=$((attempt + 1))
	sleep 0.05
done
[ "$ready" = 1 ] || fail legacy-session
POSTGRES_FINALIZE_LEGACY_LOGINS=1
export POSTGRES_FINALIZE_LEGACY_LOGINS
if sh "$roles_script" >/dev/null 2>&1; then
	fail legacy-finalize-with-session
fi
kill "$legacy_pid" >/dev/null 2>&1 || true
wait "$legacy_pid" >/dev/null 2>&1 || true
psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet \
	-c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='m4115-legacy-login' AND usename='sentineledr-admin'" \
	>/dev/null 2>&1 || fail legacy-session-drain
sh "$roles_script" >/dev/null 2>&1 || fail legacy-finalize
legacy_state=$(psql --no-psqlrc --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet \
	-c "SELECT rolcanlogin FROM pg_roles WHERE rolname='sentineledr-admin'") || fail legacy-final-state
[ "$legacy_state" = f ] || fail legacy-final-state
if PGUSER=sentineledr-admin PGPASSWORD="$legacy_password" psql --no-psqlrc \
	--set=ON_ERROR_STOP=1 --quiet -c 'SELECT 1' >/dev/null 2>&1; then
	fail legacy-retired-auth
fi
sh "$roles_test" >/dev/null 2>&1 || fail final-matrix

# 配置错误必须在角色变更前固定失败。
if POSTGRES_API_PREVIOUS_PASSWORD="$POSTGRES_WORKER_PASSWORD" sh "$roles_script" >/dev/null 2>&1; then
	fail duplicate-previous
fi
if POSTGRES_API_ACTIVE_SLOT=c sh "$roles_script" >/dev/null 2>&1; then
	fail invalid-slot
fi

unset old_migrator old_ingest old_api old_worker old_admin old_replay old_retire
unset old_pid legacy_pid ready attempt active old_state legacy_state legacy_timeouts legacy_password
printf '%s\n' 'postgres role rotation tests passed'
