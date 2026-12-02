#!/bin/sh
set -eu

# Redis ACL 在容器启动时由环境变量生成。明文凭据只用于计算 SHA-256，
# 落盘 ACL 仅保存哈希；所有失败均使用固定诊断，避免把 secret 或 key 回显。
fail() {
    printf '%s\n' 'redis acl initialization failed' >&2
    exit 1
}

valid_secret() {
    value=$1
    length=${#value}
    [ "$length" -ge 32 ] && [ "$length" -le 128 ] || fail
    case "$value" in
        *[!A-Za-z0-9_-]*) fail ;;
    esac
}

valid_stream() {
    value=$1
    length=${#value}
    [ "$length" -ge 1 ] && [ "$length" -le 256 ] || fail
    case "$value" in
        *[!A-Za-z0-9:._-]*) fail ;;
    esac
}

valid_memory_bytes() {
    value=$1
    minimum=$2
    maximum=$3
    length=${#value}
    [ "$length" -ge 1 ] && [ "$length" -le 13 ] || fail
    case "$value" in
        0|0*|*[!0-9]*) fail ;;
    esac
    [ "$value" -ge "$minimum" ] && [ "$value" -le "$maximum" ] || fail
    [ $((value % 4096)) -eq 0 ] || fail
}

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
events_stream=${EVENTS_STREAM-events:raw}
events_group=${EVENTS_GROUP-analysis}
redis_maxmemory=${REDIS_MAXMEMORY_BYTES-}
container_memory=${REDIS_CONTAINER_MEMORY_BYTES-}

valid_secret "$admin_password"
valid_secret "$ingest_password"
valid_secret "$worker_password"
valid_secret "$replay_password"
valid_secret "$retire_password"
[ -z "$admin_previous" ] || valid_secret "$admin_previous"
[ -z "$ingest_previous" ] || valid_secret "$ingest_previous"
[ -z "$worker_previous" ] || valid_secret "$worker_previous"
[ -z "$replay_previous" ] || valid_secret "$replay_previous"
[ -z "$retire_previous" ] || valid_secret "$retire_previous"
valid_stream "$events_stream"
valid_stream "$events_group"
valid_memory_bytes "$redis_maxmemory" 268435456 1099511627776
valid_memory_bytes "$container_memory" 402653184 2199023255552

# maxmemory 只限制 Redis 计入数据集的内存，并不覆盖 allocator、client buffer、
# AOF rewrite 等开销。容器硬限必须在数据集之上保留 50% 加 64 MiB 固定余量。
required_container=$((redis_maxmemory + redis_maxmemory / 2 + 67108864))
[ "$container_memory" -ge "$required_container" ] || fail

# 声明值必须与实际 cgroup 硬限一致，避免绕过 Compose 或单位误配后让 Redis
# 在无界宿主内存上运行。当前只支持可精确读取的 cgroup v2/v1 数字上限。
cgroup_memory=
if [ -r /sys/fs/cgroup/memory.max ]; then
    IFS= read -r cgroup_memory </sys/fs/cgroup/memory.max || fail
elif [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
    IFS= read -r cgroup_memory </sys/fs/cgroup/memory/memory.limit_in_bytes || fail
else
    fail
fi
case "$cgroup_memory" in
    ''|max|0|*[!0-9]*) fail ;;
esac
[ "$cgroup_memory" = "$container_memory" ] || fail

# active 与可选 previous 全局互异，避免一把泄露凭据横向登录其它角色，
# 也避免“轮换”误配置为原值而永远无法确认旧凭据是否已退役。
set -- "$admin_password" "$ingest_password" "$worker_password" "$replay_password" "$retire_password"
[ -z "$admin_previous" ] || set -- "$@" "$admin_previous"
[ -z "$ingest_previous" ] || set -- "$@" "$ingest_previous"
[ -z "$worker_previous" ] || set -- "$@" "$worker_previous"
[ -z "$replay_previous" ] || set -- "$@" "$replay_previous"
[ -z "$retire_previous" ] || set -- "$@" "$retire_previous"
seen_secrets=
for secret in "$@"; do
    for seen in $seen_secrets; do
        [ "$secret" != "$seen" ] || fail
    done
    seen_secrets="$seen_secrets $secret"
done

admin_hash=$(printf '%s' "$admin_password" | sha256sum) || fail
admin_hash=${admin_hash%% *}
ingest_hash=$(printf '%s' "$ingest_password" | sha256sum) || fail
ingest_hash=${ingest_hash%% *}
worker_hash=$(printf '%s' "$worker_password" | sha256sum) || fail
worker_hash=${worker_hash%% *}
replay_hash=$(printf '%s' "$replay_password" | sha256sum) || fail
replay_hash=${replay_hash%% *}
retire_hash=$(printf '%s' "$retire_password" | sha256sum) || fail
retire_hash=${retire_hash%% *}
admin_previous_rule=
ingest_previous_rule=
worker_previous_rule=
replay_previous_rule=
retire_previous_rule=
if [ -n "$admin_previous" ]; then
    previous_hash=$(printf '%s' "$admin_previous" | sha256sum) || fail
    admin_previous_rule=" #${previous_hash%% *}"
fi
if [ -n "$ingest_previous" ]; then
    previous_hash=$(printf '%s' "$ingest_previous" | sha256sum) || fail
    ingest_previous_rule=" #${previous_hash%% *}"
fi
if [ -n "$worker_previous" ]; then
    previous_hash=$(printf '%s' "$worker_previous" | sha256sum) || fail
    worker_previous_rule=" #${previous_hash%% *}"
fi
if [ -n "$replay_previous" ]; then
    previous_hash=$(printf '%s' "$replay_previous" | sha256sum) || fail
    replay_previous_rule=" #${previous_hash%% *}"
fi
if [ -n "$retire_previous" ]; then
    previous_hash=$(printf '%s' "$retire_previous" | sha256sum) || fail
    retire_previous_rule=" #${previous_hash%% *}"
fi
retention_digest=$(printf '%s' "$events_stream" | sha256sum) || fail
retention_digest=${retention_digest%% *}
cursor_digest=$retention_digest
cleanup_digest=$(
    { printf '%s' "$events_stream"; printf '\000'; printf '%s' "$events_group"; } | sha256sum
) || fail
cleanup_digest=${cleanup_digest%% *}
retention_key=sentineledr:stream-retention:$retention_digest
report_schedule_key=sentineledr:report-schedule:$retention_digest
cleanup_key=sentineledr:consumer-cleanup:$cleanup_digest
cursor_pattern=sentineledr:ingest-cursor:$cursor_digest:*
replay_digest=$(
    { printf '%s' "$events_stream"; printf '\000'; printf '%s' 'events:quarantine'; } | sha256sum
) || fail
replay_digest=${replay_digest%% *}
replay_pattern=sentineledr:quarantine-replay:$replay_digest:*

umask 077
acl_tmp=$(mktemp /data/users.acl.tmp.XXXXXX) || fail
trap 'rm -f "$acl_tmp"' EXIT HUP INT TERM

# Selector 把命令能力与 key 范围绑定。Worker 的 EVAL 可同时引用原始流、
# quarantine 和维护租约键；脚本内部命令仍须分别匹配对应 selector。
# Redis 7 的 AOF loader 以内建 default 用户重放 Lua 传播的 MULTI/EXEC，EXEC 会重新
# 做 ACL 检查。default 必须保持 off+无密码以拒绝所有外部认证，同时保留内部重放
# 已提交历史命令所需能力；若设为 -@all，重启会 NOPERM 并部分丢失事务事实。
printf '%s\n' \
    "user default reset off resetpass sanitize-payload resetchannels ~* &* +@all" \
    "user sentineledr-admin on #$admin_hash$admin_previous_rule ~* &* +@all" \
    "user sentineledr-ingest on #$ingest_hash$ingest_previous_rule sanitize-payload resetchannels -@all (+hello +ping +client|setinfo) (+xadd ~$events_stream) (+get +set ~$cursor_pattern) (+eval ~$events_stream ~$cursor_pattern)" \
    "user sentineledr-worker on #$worker_hash$worker_previous_rule sanitize-payload resetchannels -@all (+hello +ping +client|setinfo +time) (+xgroup|create +xgroup|delconsumer +xreadgroup +xautoclaim +xpending +xclaim +xack +xrange +xinfo|groups +xinfo|consumers +xtrim ~$events_stream) (+xadd +xdel ~events:quarantine) (+set +pttl ~$retention_key ~$cleanup_key ~$report_schedule_key) (+eval ~$events_stream ~events:quarantine ~$retention_key ~$cleanup_key ~$report_schedule_key)" \
    "user sentineledr-replay on #$replay_hash$replay_previous_rule sanitize-payload resetchannels -@all (+hello +ping +client|setinfo) (+xrange ~events:quarantine) (+xadd ~$events_stream) (+get +set ~$replay_pattern) (+eval ~events:quarantine ~$events_stream ~$replay_pattern)" \
    "user sentineledr-retire on #$retire_hash$retire_previous_rule sanitize-payload resetchannels -@all (+hello +ping +client|setinfo) (+get +del ~$cursor_pattern) (+eval ~$cursor_pattern)" \
    >"$acl_tmp" || fail

chmod 0600 "$acl_tmp" || fail
chown redis:redis "$acl_tmp" || fail
mv -f "$acl_tmp" /data/users.acl || fail
trap - EXIT HUP INT TERM

# redis-server 不需要继续持有明文密码；Docker healthcheck 仍从容器配置
# 环境取得 REDISCLI_AUTH，不依赖主进程继承的环境。
unset REDIS_ADMIN_PASSWORD REDIS_INGEST_PASSWORD REDIS_WORKER_PASSWORD REDIS_REPLAY_PASSWORD REDIS_RETIRE_PASSWORD \
    REDIS_ADMIN_PREVIOUS_PASSWORD REDIS_INGEST_PREVIOUS_PASSWORD REDIS_WORKER_PREVIOUS_PASSWORD \
    REDIS_REPLAY_PREVIOUS_PASSWORD REDIS_RETIRE_PREVIOUS_PASSWORD \
    REDIS_MAXMEMORY_BYTES REDIS_CONTAINER_MEMORY_BYTES REDISCLI_AUTH
# Agent 只有在 Redis 接受后才删除本地事实，因此 AOF 必须在回包前完成 fsync；
# rewrite 期间也不得跳过 fsync。尾部损坏必须拒绝启动并等待显式检查/恢复，禁止
# 自动截掉最后一条可能已向 Agent ACK 的事实后带残缺数据上线。
exec gosu redis:redis redis-server --appendonly yes \
    --appendfsync always --no-appendfsync-on-rewrite no \
    --aof-load-truncated no \
    --maxmemory "$redis_maxmemory" --maxmemory-policy noeviction \
    --aclfile /data/users.acl
