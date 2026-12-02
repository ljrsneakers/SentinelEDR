#!/bin/sh
set -eu

# 仅用于一次性 Redis 7 容器的离线 ACL 对抗验证；不得指向生产实例。
host=${REDIS_TEST_HOST-127.0.0.1}
port=${REDIS_TEST_PORT-6379}
stream=${EVENTS_STREAM-events:raw}
group=${EVENTS_GROUP-analysis}

admin_password=${REDIS_ADMIN_PASSWORD-}
ingest_password=${REDIS_INGEST_PASSWORD-}
worker_password=${REDIS_WORKER_PASSWORD-}
replay_password=${REDIS_REPLAY_PASSWORD-}
retire_password=${REDIS_RETIRE_PASSWORD-}
admin_previous=${REDIS_ADMIN_PREVIOUS_PASSWORD-}
ingest_previous=${REDIS_INGEST_PREVIOUS_PASSWORD-}
worker_previous=${REDIS_WORKER_PREVIOUS_PASSWORD-}
replay_previous=${REDIS_REPLAY_PREVIOUS_PASSWORD-}
retire_previous=${REDIS_RETIRE_PREVIOUS_PASSWORD-}
admin_retired=${REDIS_ADMIN_RETIRED_PASSWORD-}
ingest_retired=${REDIS_INGEST_RETIRED_PASSWORD-}
worker_retired=${REDIS_WORKER_RETIRED_PASSWORD-}
replay_retired=${REDIS_REPLAY_RETIRED_PASSWORD-}
retire_retired=${REDIS_RETIRE_RETIRED_PASSWORD-}

fail() {
    printf 'redis acl verification failed: %s\n' "${phase-setup}" >&2
    exit 1
}

call_role() {
    user=$1
    password=$2
    shift 2
    REDISCLI_AUTH=$password redis-cli --no-auth-warning --raw \
        -h "$host" -p "$port" --user "$user" "$@"
}

expect_equal() {
    expected=$1
    shift
    actual=$("$@" 2>&1) || fail
    [ "$actual" = "$expected" ] || fail
}

expect_config() {
    config_name=$1
    expected=$2
    actual=$(call_role sentineledr-admin "$admin_password" config get "$config_name" 2>&1) || fail
    expected_output=$(printf '%s\n%s' "$config_name" "$expected")
    [ "$actual" = "$expected_output" ] || fail
}

expect_denied() {
    output=$("$@" 2>&1) || true
    case "$output" in
        NOPERM*) ;;
        *) fail ;;
    esac
}

expect_auth_denied() {
    output=$("$@" 2>&1) || true
    case "$output" in
        *WRONGPASS*) ;;
        *) fail ;;
    esac
}

expect_noauth() {
    output=$(redis-cli --raw -h "$host" -p "$port" "$@" 2>&1) || true
    case "$output" in
        NOAUTH*) ;;
        *) fail ;;
    esac
}

[ -n "$admin_password" ] && [ -n "$ingest_password" ] && [ -n "$worker_password" ] && \
    [ -n "$replay_password" ] && [ -n "$retire_password" ] || fail

phase=role-ping
expect_noauth ping
expect_auth_denied call_role default invalid-default-password ping
expect_equal PONG call_role sentineledr-admin "$admin_password" ping
expect_equal PONG call_role sentineledr-ingest "$ingest_password" ping
expect_equal PONG call_role sentineledr-worker "$worker_password" ping
expect_equal PONG call_role sentineledr-replay "$replay_password" ping
expect_equal PONG call_role sentineledr-retire "$retire_password" ping

phase=aof-policy
expect_config appendonly yes
expect_config appendfsync always
expect_config no-appendfsync-on-rewrite no
expect_config aof-load-truncated no
expect_auth_denied call_role sentineledr-ingest "$admin_password" ping
expect_auth_denied call_role sentineledr-worker "$admin_password" ping
expect_auth_denied call_role sentineledr-admin "$ingest_password" ping
expect_auth_denied call_role sentineledr-worker "$ingest_password" ping
expect_auth_denied call_role sentineledr-admin "$worker_password" ping
expect_auth_denied call_role sentineledr-ingest "$worker_password" ping
expect_auth_denied call_role sentineledr-replay "$admin_password" ping
expect_auth_denied call_role sentineledr-replay "$ingest_password" ping
expect_auth_denied call_role sentineledr-replay "$worker_password" ping
expect_auth_denied call_role sentineledr-admin "$replay_password" ping
expect_auth_denied call_role sentineledr-ingest "$replay_password" ping
expect_auth_denied call_role sentineledr-worker "$replay_password" ping
expect_auth_denied call_role sentineledr-retire "$admin_password" ping
expect_auth_denied call_role sentineledr-retire "$ingest_password" ping
expect_auth_denied call_role sentineledr-retire "$worker_password" ping
expect_auth_denied call_role sentineledr-retire "$replay_password" ping
expect_auth_denied call_role sentineledr-admin "$retire_password" ping
expect_auth_denied call_role sentineledr-ingest "$retire_password" ping
expect_auth_denied call_role sentineledr-worker "$retire_password" ping
expect_auth_denied call_role sentineledr-replay "$retire_password" ping

phase=previous-overlap
if [ -n "$admin_previous" ]; then
    expect_equal PONG call_role sentineledr-admin "$admin_previous" ping
    expect_auth_denied call_role sentineledr-ingest "$admin_previous" ping
    expect_auth_denied call_role sentineledr-worker "$admin_previous" ping
fi
if [ -n "$ingest_previous" ]; then
    expect_equal PONG call_role sentineledr-ingest "$ingest_previous" ping
    expect_auth_denied call_role sentineledr-admin "$ingest_previous" ping
    expect_auth_denied call_role sentineledr-worker "$ingest_previous" ping
fi
if [ -n "$worker_previous" ]; then
    expect_equal PONG call_role sentineledr-worker "$worker_previous" ping
    expect_auth_denied call_role sentineledr-admin "$worker_previous" ping
    expect_auth_denied call_role sentineledr-ingest "$worker_previous" ping
fi
if [ -n "$replay_previous" ]; then
    expect_equal PONG call_role sentineledr-replay "$replay_previous" ping
    expect_auth_denied call_role sentineledr-admin "$replay_previous" ping
    expect_auth_denied call_role sentineledr-ingest "$replay_previous" ping
    expect_auth_denied call_role sentineledr-worker "$replay_previous" ping
fi
if [ -n "$retire_previous" ]; then
    expect_equal PONG call_role sentineledr-retire "$retire_previous" ping
    expect_auth_denied call_role sentineledr-admin "$retire_previous" ping
    expect_auth_denied call_role sentineledr-ingest "$retire_previous" ping
    expect_auth_denied call_role sentineledr-worker "$retire_previous" ping
    expect_auth_denied call_role sentineledr-replay "$retire_previous" ping
fi

phase=previous-retired
[ -z "$admin_retired" ] || expect_auth_denied call_role sentineledr-admin "$admin_retired" ping
[ -z "$ingest_retired" ] || expect_auth_denied call_role sentineledr-ingest "$ingest_retired" ping
[ -z "$worker_retired" ] || expect_auth_denied call_role sentineledr-worker "$worker_retired" ping
[ -z "$replay_retired" ] || expect_auth_denied call_role sentineledr-replay "$replay_retired" ping
[ -z "$retire_retired" ] || expect_auth_denied call_role sentineledr-retire "$retire_retired" ping

phase=ingest-allow-xadd
entry_id=$(call_role sentineledr-ingest "$ingest_password" xadd "$stream" '*' v safe 2>&1) || fail
case "$entry_id" in
    *-*) ;;
    *) fail ;;
esac

phase=ingest-deny
expect_denied call_role sentineledr-ingest "$ingest_password" xrange "$stream" - +
expect_denied call_role sentineledr-ingest "$ingest_password" xdel "$stream" "$entry_id"
expect_denied call_role sentineledr-ingest "$ingest_password" xtrim "$stream" maxlen 0
expect_denied call_role sentineledr-ingest "$ingest_password" xgroup create "$stream" forbidden 0-0
expect_denied call_role sentineledr-ingest "$ingest_password" del "$stream"

phase=ingest-atomic-batch
cursor_digest=$(printf '%s' "$stream" | sha256sum) || fail
cursor_digest=${cursor_digest%% *}
cursor_key=sentineledr:ingest-cursor:$cursor_digest:aaaaaaaa-1111-4a11-8b11-111111111111
atomic_id=$(call_role sentineledr-ingest "$ingest_password" eval \
    "redis.call('SET', KEYS[2], '1'); return redis.call('XADD', KEYS[1], '*', 'v', 'atomic')" \
    2 "$stream" "$cursor_key" 2>&1) || fail
case "$atomic_id" in
    *-*) ;;
    *) fail ;;
esac
expect_equal 1 call_role sentineledr-ingest "$ingest_password" get "$cursor_key"
expect_denied call_role sentineledr-ingest "$ingest_password" get unrelated:key
expect_denied call_role sentineledr-ingest "$ingest_password" eval \
    "return redis.call('GET', KEYS[1])" 1 unrelated:key

phase=worker-group
expect_equal OK call_role sentineledr-worker "$worker_password" xgroup create "$stream" "$group" 0-0
phase=worker-deny
expect_denied call_role sentineledr-worker "$worker_password" xgroup destroy "$stream" "$group"
expect_denied call_role sentineledr-worker "$worker_password" xgroup setid "$stream" "$group" '$'
expect_denied call_role sentineledr-worker "$worker_password" xadd "$stream" '*' v forged
expect_denied call_role sentineledr-worker "$worker_password" xdel "$stream" "$entry_id"
expect_denied call_role sentineledr-worker "$worker_password" del "$stream"
expect_denied call_role sentineledr-worker "$worker_password" flushall
expect_denied call_role sentineledr-worker "$worker_password" config get '*'
expect_denied call_role sentineledr-worker "$worker_password" acl whoami
expect_denied call_role sentineledr-worker "$worker_password" get unrelated:key

phase=worker-quarantine
quarantine_id=$(call_role sentineledr-worker "$worker_password" eval \
    "return redis.call('XADD', KEYS[1], '*', 'v', 'safe')" 1 events:quarantine 2>&1) || fail
case "$quarantine_id" in
    *-*) ;;
    *) fail ;;
esac
expect_equal 1 call_role sentineledr-worker "$worker_password" xdel events:quarantine "$quarantine_id"

phase=worker-maintenance
retention_digest=$(printf '%s' "$stream" | sha256sum) || fail
retention_digest=${retention_digest%% *}
retention_key=sentineledr:stream-retention:$retention_digest
report_schedule_key=sentineledr:report-schedule:$retention_digest
expect_equal OK call_role sentineledr-worker "$worker_password" eval \
    "return redis.call('SET', KEYS[1], '1', 'NX', 'PX', 1000)" 1 "$retention_key"
expect_equal OK call_role sentineledr-worker "$worker_password" eval \
    "return redis.call('SET', KEYS[1], '1', 'NX', 'PX', 3600000)" 1 "$report_schedule_key"
expect_denied call_role sentineledr-ingest "$ingest_password" set "$report_schedule_key" unsafe
expect_denied call_role sentineledr-replay "$replay_password" set "$report_schedule_key" unsafe
expect_denied call_role sentineledr-retire "$retire_password" get "$report_schedule_key"

# EVAL 只能声明 ACL 中列出的 KEYS，任意其它 key 必须在脚本执行前拒绝。
phase=worker-script-key-deny
expect_denied call_role sentineledr-worker "$worker_password" eval \
    "return redis.call('SET', KEYS[1], 'unsafe')" 1 unrelated:key

phase=replay-allow
replay_quarantine_id=$(call_role sentineledr-worker "$worker_password" xadd events:quarantine '*' \
    agent_id aaaaaaaa-1111-4a11-8b11-111111111111 event '{}' ts 2026-08-16T00:00:00Z \
    sig_v 1 kid test mac AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
    reason agent_not_enrolled source_stream "$stream" source_group "$group" source_id 1-0 \
    deliveries 2 quarantined_unix_us 1720000000.1 2>&1) || fail
replay_digest=$(
    { printf '%s' "$stream"; printf '\000'; printf '%s' 'events:quarantine'; } | sha256sum
) || fail
replay_digest=${replay_digest%% *}
replay_marker=sentineledr:quarantine-replay:$replay_digest:$replay_quarantine_id
call_role sentineledr-replay "$replay_password" xrange events:quarantine \
    "$replay_quarantine_id" "$replay_quarantine_id" >/dev/null 2>&1 || fail
replayed_id=$(call_role sentineledr-replay "$replay_password" eval \
    "local source=redis.call('XRANGE',KEYS[1],ARGV[1],ARGV[1]); if #source ~= 1 then return redis.error_reply('missing') end; local id=redis.call('XADD',KEYS[2],'*','v','replayed'); redis.call('SET',KEYS[3],id); return id" \
    3 events:quarantine "$stream" "$replay_marker" "$replay_quarantine_id" 2>&1) || fail
expect_equal "$replayed_id" call_role sentineledr-replay "$replay_password" get "$replay_marker"

phase=replay-deny
expect_denied call_role sentineledr-replay "$replay_password" xrange "$stream" - +
expect_denied call_role sentineledr-replay "$replay_password" xdel events:quarantine "$replay_quarantine_id"
expect_denied call_role sentineledr-replay "$replay_password" xtrim "$stream" maxlen 0
expect_denied call_role sentineledr-replay "$replay_password" xgroup create "$stream" replay-forbidden 0-0
expect_denied call_role sentineledr-replay "$replay_password" del "$stream"
expect_denied call_role sentineledr-replay "$replay_password" del "$replay_marker"
expect_denied call_role sentineledr-replay "$replay_password" flushall
expect_denied call_role sentineledr-replay "$replay_password" config get '*'
expect_denied call_role sentineledr-replay "$replay_password" acl whoami
expect_denied call_role sentineledr-replay "$replay_password" get unrelated:key
expect_denied call_role sentineledr-replay "$replay_password" set unrelated:key unsafe
expect_denied call_role sentineledr-replay "$replay_password" eval \
    "return redis.call('SET', KEYS[1], 'unsafe')" 1 unrelated:key

phase=retire-allow
expect_equal 1 call_role sentineledr-retire "$retire_password" get "$cursor_key"
retired_sequence=$(call_role sentineledr-retire "$retire_password" eval \
    "local v=redis.call('GET',KEYS[1]); if not v then return '0' end; if redis.call('DEL',KEYS[1]) ~= 1 then return redis.error_reply('failed') end; return v" \
    1 "$cursor_key" 2>&1) || fail
[ "$retired_sequence" = 1 ] || fail
expect_equal '' call_role sentineledr-retire "$retire_password" get "$cursor_key"

phase=retire-deny
expect_denied call_role sentineledr-retire "$retire_password" set "$cursor_key" unsafe
expect_denied call_role sentineledr-retire "$retire_password" xrange "$stream" - +
expect_denied call_role sentineledr-retire "$retire_password" xdel "$stream" "$entry_id"
expect_denied call_role sentineledr-retire "$retire_password" del "$stream"
expect_denied call_role sentineledr-retire "$retire_password" get unrelated:key
expect_denied call_role sentineledr-retire "$retire_password" del unrelated:key
expect_denied call_role sentineledr-retire "$retire_password" eval \
    "return redis.call('DEL', KEYS[1])" 1 unrelated:key
expect_denied call_role sentineledr-retire "$retire_password" flushall
expect_denied call_role sentineledr-retire "$retire_password" config get '*'
expect_denied call_role sentineledr-retire "$retire_password" acl whoami

printf '%s\n' 'redis acl verification passed'
