#!/bin/sh
# shellcheck disable=SC2016 # Client snippets expand only inside isolated containers.
set -eu

# 仅创建一次性 nginx:1.27-alpine 容器与隔离网络，绝不连接生产服务。
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "$script_dir/../.." && pwd)
image=${NGINX_TEST_IMAGE-nginx:1.27-alpine}
prefix=sedr-nginx-boundary-$$
network=$prefix
center=$prefix-center
web=$prefix-web
edge=$prefix-edge
ingest_view=$prefix-ingest-view
rotation=$prefix-log-rotation
tmp_dir=$(mktemp -d)

cleanup() {
    docker rm -f "$edge" "$web" "$center" "$ingest_view" "$rotation" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM

fail() {
    printf 'nginx boundary verification failed: %s\n' "${phase-setup}" >&2
    exit 1
}

assert_config() {
    file=$1
    value=$2
    grep -F "$value" "$file" >/dev/null 2>&1 || fail
}

assert_response_header() {
    file=$1
    value=$2
    count=$(grep -iF -c "$value" "$file" || true)
    if [ "$count" -ne 1 ]; then
        printf 'expected one response header, found %s: %s\n' "$count" "$value" >&2
        grep -iE '^[[:space:]]*(HTTP/|[A-Za-z0-9-]+:)' "$file" >&2 || true
        fail
    fi
}

reject_response_header() {
    file=$1
    value=$2
    if grep -iF "$value" "$file" >/dev/null 2>&1; then
        fail
    fi
}

run_client() {
    docker run --rm --network "$network" "$image" sh -ec "$1"
}

wait_for_endpoint() {
    endpoint=$1
    options=$2
    ready=0
    for _ in $(seq 1 40); do
        if run_client "wget $options -qO- '$endpoint' >/dev/null" >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.1
    done
    [ "$ready" -eq 1 ] || fail
}

access_count() {
    docker logs "$1" 2>&1 | grep -c '^{' || true
}

assert_access_json() {
    file=$1
    [ -s "$file" ] || fail
    if grep -Ev '^\{"time":"[^"]+","client":"[0-9A-Fa-f:.]+","method":"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|OTHER)","route":"(spa|health|assets|api|other)","status":"[0-9]{3}","request_bytes":"[0-9]+","response_bytes":"[0-9]+","duration":"[0-9.]+","upstream_status":"[^"]*","upstream_duration":"[^"]*"\}$' "$file" >/dev/null 2>&1; then
        fail
    fi
}

phase=temporary-certificate
mkdir "$tmp_dir/agent-ca"
MSYS2_ARG_CONV_EXCL='-subj=' openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj=/CN=localhost \
    -keyout "$tmp_dir/server.key" -out "$tmp_dir/server.crt" >/dev/null 2>&1 || fail
MSYS2_ARG_CONV_EXCL='-subj=' openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj=/CN=synthetic-agent-ca \
    -keyout "$tmp_dir/agent-ca/ca.key" -out "$tmp_dir/agent-ca/ca.crt" >/dev/null 2>&1 || fail

repo_mount=$repo_root
tmp_mount=$tmp_dir
case $(uname -s) in
    MINGW*|MSYS*)
        repo_mount=$(cygpath -m "$repo_root")
        tmp_mount=$(cygpath -m "$tmp_dir")
        # Git Bash must not rewrite the Linux container side of bind mounts or
        # request paths passed to docker.exe.
        export MSYS_NO_PATHCONV=1
        ;;
esac

phase=production-config-syntax
docker network create "$network" >/dev/null || fail
docker run --rm --network "$network" \
    -v "$repo_mount/web/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$repo_mount/web/access-log.conf:/etc/nginx/conf.d/00-sentineledr-access-log.conf:ro" \
    -v "$repo_mount/web/security-headers.conf:/etc/nginx/security-headers.conf:ro" \
    "$image" nginx -T >"$tmp_dir/web.dump" 2>&1 || fail
docker run --rm --network "$network" \
    --add-host web:127.0.0.1 \
    -v "$repo_mount/deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$repo_mount/web/access-log.conf:/etc/nginx/sentineledr-access-log.conf:ro" \
    -v "$tmp_mount/server.crt:/run/secrets/sentineledr_edge_tls_cert:ro" \
    -v "$tmp_mount/server.key:/run/secrets/sentineledr_edge_tls_key:ro" \
    "$image" nginx -T >"$tmp_dir/edge.dump" 2>&1 || fail

phase=secret-mount-declaration
assert_config "$repo_root/deploy/docker-compose.yml" 'file: ./edge-certs/server.crt'
assert_config "$repo_root/deploy/docker-compose.yml" 'file: ./edge-certs/server.key'
assert_config "$tmp_dir/edge.dump" 'ssl_certificate     /run/secrets/sentineledr_edge_tls_cert;'
assert_config "$tmp_dir/edge.dump" 'ssl_certificate_key /run/secrets/sentineledr_edge_tls_key;'
if grep -F './certs:/certs:ro' "$repo_root/deploy/docker-compose.yml" >/dev/null 2>&1; then
    fail
fi

phase=compose-web-loopback-default
WEB_HTTP_BIND_HOST='' docker compose --project-directory "$repo_mount/deploy" \
    -f "$repo_mount/deploy/docker-compose.yml" --profile tls config --format json \
    >"$tmp_dir/compose-default.json" || fail
default_loopback_count=$(grep -F -c '"host_ip": "127.0.0.1"' "$tmp_dir/compose-default.json" || true)
[ "$default_loopback_count" -eq 1 ] || fail
if grep -F '"host_ip": "0.0.0.0"' "$tmp_dir/compose-default.json" >/dev/null 2>&1; then
    fail
fi

phase=compose-web-plaintext-override
WEB_HTTP_BIND_HOST=0.0.0.0 docker compose --project-directory "$repo_mount/deploy" \
    -f "$repo_mount/deploy/docker-compose.yml" --profile tls config --format json \
    >"$tmp_dir/compose-override.json" || fail
override_count=$(grep -F -c '"host_ip": "0.0.0.0"' "$tmp_dir/compose-override.json" || true)
[ "$override_count" -eq 1 ] || fail
if grep -F '"host_ip": "127.0.0.1"' "$tmp_dir/compose-override.json" >/dev/null 2>&1; then
    fail
fi

phase=compose-nginx-log-bounds
local_driver_count=$(grep -F -c '"driver": "local"' "$tmp_dir/compose-default.json" || true)
max_size_count=$(grep -F -c '"max-size": "10m"' "$tmp_dir/compose-default.json" || true)
max_file_count=$(grep -F -c '"max-file": "5"' "$tmp_dir/compose-default.json" || true)
# Compose preserves the top-level x- extension in JSON, so each value appears
# once in the anchor and once for each of the two Nginx services.
[ "$local_driver_count" -eq 3 ] || fail
[ "$max_size_count" -eq 3 ] || fail
[ "$max_file_count" -eq 3 ] || fail
logging_ref_count=$(grep -F -c 'logging: *nginx-logging' "$repo_root/deploy/docker-compose.yml" || true)
[ "$logging_ref_count" -eq 2 ] || fail

phase=missing-edge-secret-fails-closed
if docker run --rm --network "$network" --add-host web:127.0.0.1 \
    -v "$repo_mount/deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
    "$image" nginx -t >"$tmp_dir/missing-secret.out" 2>&1; then
    fail
fi

phase=mismatched-edge-key-fails-closed
if docker run --rm --network "$network" --add-host web:127.0.0.1 \
    -v "$repo_mount/deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$tmp_mount/server.crt:/run/secrets/sentineledr_edge_tls_cert:ro" \
    -v "$tmp_mount/agent-ca/ca.key:/run/secrets/sentineledr_edge_tls_key:ro" \
    "$image" nginx -t >"$tmp_dir/mismatched-key.out" 2>&1; then
    fail
fi

phase=production-config-values
for value in \
    'client_header_timeout 5s;' \
    'client_body_timeout   15s;' \
    'client_max_body_size  32k;' \
    'large_client_header_buffers 4 8k;' \
    'send_timeout          60s;' \
    'keepalive_timeout     65s;' \
    'reset_timedout_connection on;' \
    'proxy_connect_timeout 5s;' \
    'proxy_send_timeout    15s;' \
    'proxy_request_buffering on;'
do
    assert_config "$tmp_dir/web.dump" "$value"
    assert_config "$tmp_dir/edge.dump" "$value"
done
assert_config "$tmp_dir/web.dump" 'proxy_read_timeout    95s;'
assert_config "$tmp_dir/edge.dump" 'proxy_read_timeout    100s;'
assert_config "$tmp_dir/web.dump" 'server_tokens off;'
assert_config "$tmp_dir/edge.dump" 'server_tokens off;'
assert_config "$tmp_dir/web.dump" "add_header Content-Security-Policy \"default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'\" always;"
assert_config "$tmp_dir/edge.dump" 'add_header Strict-Transport-Security "max-age=31536000" always;'
if grep -E 'Strict-Transport-Security.*(includeSubDomains|preload)' "$tmp_dir/edge.dump" >/dev/null 2>&1; then
    fail
fi
if grep -F 'proxy_read_timeout 60s;' "$tmp_dir/web.dump" >/dev/null 2>&1; then
    fail
fi
for dump in "$tmp_dir/web.dump" "$tmp_dir/edge.dump"; do
    assert_config "$dump" 'log_format sentineledr_access escape=json'
    assert_config "$dump" 'access_log /dev/stdout sentineledr_access;'
done
phase=access-log-static-boundary
uri_map_count=$(grep -F -c 'map $uri $sentineledr_route_class {' "$repo_root/web/access-log.conf" || true)
[ "$uri_map_count" -eq 1 ] || fail
if grep -E '\$(request|request_uri|args|http_referer|http_user_agent|http_authorization|request_body|host|http_x_forwarded_for)($|[^A-Za-z0-9_])' \
    "$repo_root/web/access-log.conf" >/dev/null 2>&1; then
    fail
fi

# Exercise the same production files with only the long inactivity windows
# shortened. This keeps CI fast while preserving directive placement and the
# required ordering: API < inner proxy < outer TLS proxy.
phase=short-test-config
sed \
    -e 's/client_header_timeout 5s;/client_header_timeout 1s;/' \
    -e 's/client_body_timeout   15s;/client_body_timeout   1s;/' \
    -e 's/proxy_read_timeout    95s;/proxy_read_timeout    2s;/g' \
    "$repo_root/web/nginx.conf" >"$tmp_dir/web-test.conf" || fail
sed \
    -e 's/client_header_timeout 5s;/client_header_timeout 1s;/' \
    -e 's/client_body_timeout   15s;/client_body_timeout   1s;/' \
    -e 's/proxy_read_timeout    100s;/proxy_read_timeout    3s;/' \
    "$repo_root/deploy/nginx/nginx.conf" >"$tmp_dir/edge-test.conf" || fail
assert_config "$tmp_dir/web-test.conf" 'proxy_read_timeout    2s;'
assert_config "$tmp_dir/edge-test.conf" 'proxy_read_timeout    3s;'

cat >"$tmp_dir/upstream.sh" <<'EOF'
#!/bin/sh
IFS= read -r request || exit 0
request=$(printf '%s' "$request" | tr -d '\r')
while IFS= read -r header; do
    [ "$header" = "$(printf '\r')" ] && break
done
case "$request" in
    *'/api/v1/delayed '*) sleep 1 ;;
    *'/api/v1/toolate '*) sleep 4 ;;
esac
printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'
EOF
chmod 700 "$tmp_dir/upstream.sh"

mkdir -p "$tmp_dir/html/assets"
printf '%s\n' '<!doctype html><html><body>SentinelEDR test</body></html>' >"$tmp_dir/html/index.html"
printf '%s\n' 'console.log("sentineledr-test")' >"$tmp_dir/html/assets/app.01234567.js"

phase=start-double-proxy
docker run -d --name "$center" --network "$network" --network-alias center \
    -v "$tmp_mount/upstream.sh:/upstream.sh:ro" \
    --entrypoint nc "$image" -lk -p 8080 -e /upstream.sh >/dev/null || fail
docker run -d --name "$web" --network "$network" --network-alias web \
    -p 127.0.0.1::80 \
    --log-driver local --log-opt max-size=10m --log-opt max-file=5 \
    -v "$tmp_mount/web-test.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$repo_mount/web/access-log.conf:/etc/nginx/conf.d/00-sentineledr-access-log.conf:ro" \
    -v "$repo_mount/web/security-headers.conf:/etc/nginx/security-headers.conf:ro" \
    -v "$tmp_mount/html:/usr/share/nginx/html:ro" \
    "$image" >/dev/null || fail
docker run -d --name "$edge" --network "$network" --network-alias edge \
    -p 127.0.0.1::443 \
    --log-driver local --log-opt max-size=10m --log-opt max-file=5 \
    -v "$tmp_mount/edge-test.conf:/etc/nginx/nginx.conf:ro" \
    -v "$repo_mount/web/access-log.conf:/etc/nginx/sentineledr-access-log.conf:ro" \
    -v "$tmp_mount/server.crt:/run/secrets/sentineledr_edge_tls_cert:ro" \
    -v "$tmp_mount/server.key:/run/secrets/sentineledr_edge_tls_key:ro" \
    "$image" >/dev/null || fail
docker run -d --name "$ingest_view" --network "$network" \
    -v "$tmp_mount/agent-ca:/certs:rw" \
    --entrypoint sleep "$image" 300 >/dev/null || fail
wait_for_endpoint http://web/healthz ''
wait_for_endpoint https://edge/healthz '--no-check-certificate'
phase=runtime-web-loopback-binding
web_bind_ip=$(docker inspect --format '{{(index (index .HostConfig.PortBindings "80/tcp") 0).HostIp}}' "$web") || fail
[ "$web_bind_ip" = 127.0.0.1 ] || fail
web_port=$(docker port "$web" 80/tcp | sed -n '1s/.*://p')
[ -n "$web_port" ] || fail
web_health=$(curl -fsS "http://127.0.0.1:$web_port/healthz") || fail
[ "$web_health" = ok ] || fail
edge_port=$(docker port "$edge" 443/tcp | sed -n '1s/.*://p')
[ -n "$edge_port" ] || fail

phase=runtime-log-driver-bounds
for container in "$web" "$edge"; do
    log_driver=$(docker inspect --format '{{.HostConfig.LogConfig.Type}}' "$container") || fail
    log_max_size=$(docker inspect --format '{{index .HostConfig.LogConfig.Config "max-size"}}' "$container") || fail
    log_max_file=$(docker inspect --format '{{index .HostConfig.LogConfig.Config "max-file"}}' "$container") || fail
    [ "$log_driver" = local ] || fail
    [ "$log_max_size" = 10m ] || fail
    [ "$log_max_file" = 5 ] || fail
done

phase=runtime-access-log-minimization
edge_before=$(access_count "$edge")
web_before=$(access_count "$web")
query_sentinel=query-secret-M4122
referer_sentinel=referer-secret-M4122
agent_sentinel=agent-secret-M4122
auth_sentinel=auth-secret-M4122
body_sentinel=body-secret-M4122
access_status=$(curl -ksS -o "$tmp_mount/access.response" -w '%{http_code}' -X POST \
    -A "$agent_sentinel" -e "https://example.invalid/$referer_sentinel" \
    -H "Authorization: Bearer $auth_sentinel" --data "$body_sentinel" \
    "https://127.0.0.1:$edge_port/api/v1/echo?token=$query_sentinel") || fail
[ "$access_status" = 200 ] || fail
sleep 0.1
edge_after=$(access_count "$edge")
web_after=$(access_count "$web")
[ "$edge_after" -eq $((edge_before + 1)) ] || fail
[ "$web_after" -eq $((web_before + 1)) ] || fail
direct_before=$web_after
direct_status=$(curl -sS -o "$tmp_mount/direct.response" -w '%{http_code}' \
    "http://127.0.0.1:$web_port/?token=direct-$query_sentinel") || fail
[ "$direct_status" = 200 ] || fail
sleep 0.1
[ "$(access_count "$edge")" -eq "$edge_after" ] || fail
[ "$(access_count "$web")" -eq $((direct_before + 1)) ] || fail
docker logs "$edge" >"$tmp_dir/edge-full.log" 2>&1 || fail
docker logs "$web" >"$tmp_dir/web-full.log" 2>&1 || fail
grep '^{' "$tmp_dir/edge-full.log" >"$tmp_dir/edge-access.log" || fail
grep '^{' "$tmp_dir/web-full.log" >"$tmp_dir/web-access.log" || fail
assert_access_json "$tmp_dir/edge-access.log"
assert_access_json "$tmp_dir/web-access.log"
for sentinel in "$query_sentinel" "$referer_sentinel" "$agent_sentinel" "$auth_sentinel" "$body_sentinel"; do
    if grep -F "$sentinel" "$tmp_dir/edge-full.log" "$tmp_dir/web-full.log" >/dev/null 2>&1; then
        fail
    fi
done

phase=runtime-secret-views
edge_mounts=$(docker inspect --format '{{range .Mounts}}{{println .Destination}}{{end}}' "$edge") || fail
printf '%s\n' "$edge_mounts" | grep -Fx '/run/secrets/sentineledr_edge_tls_cert' >/dev/null 2>&1 || fail
printf '%s\n' "$edge_mounts" | grep -Fx '/run/secrets/sentineledr_edge_tls_key' >/dev/null 2>&1 || fail
if printf '%s\n' "$edge_mounts" | grep -Fx '/certs' >/dev/null 2>&1; then
    fail
fi
docker exec "$edge" sh -ec '
test -f /run/secrets/sentineledr_edge_tls_cert
test -f /run/secrets/sentineledr_edge_tls_key
test ! -e /certs/ca.crt
test ! -e /certs/ca.key
' >/dev/null 2>&1 || fail
docker exec "$ingest_view" sh -ec '
test -f /certs/ca.crt
test -f /certs/ca.key
test ! -e /certs/server.crt
test ! -e /certs/server.key
test ! -e /run/secrets/sentineledr_edge_tls_cert
test ! -e /run/secrets/sentineledr_edge_tls_key
' >/dev/null 2>&1 || fail

phase=response-security-headers
csp="Content-Security-Policy: default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'"
for target in root asset fallback health; do
    case "$target" in
        root) url=http://web/ ;;
        asset) url=http://web/assets/app.01234567.js ;;
        fallback) url=http://web/console/deep-link ;;
        health) url=http://web/healthz ;;
    esac
    run_client "wget -S -O /dev/null '$url'" >"$tmp_dir/$target.headers" 2>&1 || fail
    assert_response_header "$tmp_dir/$target.headers" 'X-Robots-Tag: noindex, nofollow'
    assert_response_header "$tmp_dir/$target.headers" 'X-Content-Type-Options: nosniff'
    assert_response_header "$tmp_dir/$target.headers" 'X-Frame-Options: DENY'
    assert_response_header "$tmp_dir/$target.headers" 'Referrer-Policy: no-referrer'
    assert_response_header "$tmp_dir/$target.headers" "$csp"
    reject_response_header "$tmp_dir/$target.headers" 'Strict-Transport-Security:'
done
assert_response_header "$tmp_dir/asset.headers" 'Cache-Control: public, immutable'

run_client "wget --no-check-certificate -S -O /dev/null https://edge/assets/app.01234567.js" \
    >"$tmp_dir/edge-asset.headers" 2>&1 || fail
assert_response_header "$tmp_dir/edge-asset.headers" 'Strict-Transport-Security: max-age=31536000'
assert_response_header "$tmp_dir/edge-asset.headers" 'X-Content-Type-Options: nosniff'
assert_response_header "$tmp_dir/edge-asset.headers" "$csp"
assert_response_header "$tmp_dir/edge-asset.headers" 'Cache-Control: public, immutable'
if grep -Ei 'Server: nginx/[0-9]' "$tmp_dir/root.headers" "$tmp_dir/edge-asset.headers" >/dev/null 2>&1; then
    fail
fi

phase=normal-maximum-api-body
run_client '
body=$(head -c 16384 /dev/zero | tr "\000" a)
result=$(wget --no-check-certificate -qO- --post-data "$body" https://edge/api/v1/echo)
[ "$result" = ok ]
' >/dev/null 2>&1 || fail

phase=oversized-body
head -c 32769 /dev/zero | tr '\000' a >"$tmp_dir/oversized.body" || fail
oversized_status=$(curl -ksS -D "$tmp_mount/oversized.headers" -o "$tmp_mount/oversized.response" \
    -w '%{http_code}' --data-binary @- \
    "https://127.0.0.1:$edge_port/api/v1/echo" <"$tmp_dir/oversized.body") || fail
phase=oversized-body-status
[ "$oversized_status" = 413 ] || fail
phase=oversized-body-hsts
assert_response_header "$tmp_dir/oversized.headers" 'Strict-Transport-Security: max-age=31536000'
phase=oversized-body-version
if grep -Ei 'nginx/[0-9]' "$tmp_dir/oversized.headers" "$tmp_dir/oversized.response" >/dev/null 2>&1; then
    fail
fi

phase=slow-header-bounded
run_client '
set +e
timeout 5 sh -c '\''{ printf "GET /healthz HTTP/1.1\r\nHost: web\r\n"; sleep 2; printf "\r\n"; } | nc web 80 >/dev/null'\''
status=$?
[ "$status" -ne 124 ]
' >/dev/null 2>&1 || fail

phase=slow-body-bounded
run_client '
set +e
timeout 5 sh -c '\''{ printf "POST /api/v1/echo HTTP/1.1\r\nHost: web\r\nContent-Length: 10\r\n\r\na"; sleep 2; printf "bbbbbbbbb"; } | nc web 80 >/dev/null'\''
status=$?
[ "$status" -ne 124 ]
' >/dev/null 2>&1 || fail

phase=legitimate-upstream-delay
result=$(run_client "wget --no-check-certificate -qO- https://edge/api/v1/delayed") || fail
[ "$result" = ok ] || fail

phase=upstream-read-timeout
toolate_status=$(curl -ksS -D "$tmp_mount/toolate.headers" -o "$tmp_mount/toolate.response" \
    -w '%{http_code}' "https://127.0.0.1:$edge_port/api/v1/toolate") || fail
[ "$toolate_status" = 504 ] || fail
assert_response_header "$tmp_dir/toolate.headers" 'Strict-Transport-Security: max-age=31536000'
assert_response_header "$tmp_dir/toolate.headers" "$csp"

phase=healthy-successor
result=$(run_client "wget --no-check-certificate -qO- https://edge/healthz") || fail
[ "$result" = ok ] || fail

phase=local-log-driver-rotation
docker run --name "$rotation" --log-driver local --log-opt max-size=10k --log-opt max-file=2 \
    --entrypoint sh "$image" -ec '
i=0
while [ "$i" -lt 5000 ]; do
    printf "rotation-%04d-abcdefghijklmnopqrstuvwxyz0123456789\n" "$i"
    i=$((i + 1))
done
' >/dev/null || fail
rotation_count=$(docker logs "$rotation" 2>/dev/null | grep -c '^rotation-' || true)
[ "$rotation_count" -gt 0 ] || fail
[ "$rotation_count" -lt 5000 ] || fail
rotation_driver=$(docker inspect --format '{{.HostConfig.LogConfig.Type}}' "$rotation") || fail
rotation_size=$(docker inspect --format '{{index .HostConfig.LogConfig.Config "max-size"}}' "$rotation") || fail
rotation_files=$(docker inspect --format '{{index .HostConfig.LogConfig.Config "max-file"}}' "$rotation") || fail
[ "$rotation_driver" = local ] || fail
[ "$rotation_size" = 10k ] || fail
[ "$rotation_files" = 2 ] || fail

phase=complete
printf 'nginx boundary verification passed\n'
