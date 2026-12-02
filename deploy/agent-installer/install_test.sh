#!/bin/sh

set -eu
umask 077

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
test_root=$(mktemp -d "${TMPDIR:-/tmp}/sentineledr-installer-test.XXXXXX")
# shellcheck disable=SC2329 # invoked by trap
cleanup() {
  rm -rf -- "$test_root"
}
trap cleanup EXIT HUP INT TERM

bundle=$test_root/sentineledr-agent
mkdir -p "$bundle/payload"
cp "$source_dir/install.sh" "$bundle/install.sh"

cat >"$bundle/payload/security-agent" <<'EOF'
#!/bin/sh
[ "${1-}" = --version ] || exit 1
printf '%s\n' 'security-agent test'
EOF
chmod 0755 "$bundle/payload/security-agent"
printf '%s\n' '#!/bin/sh' 'exit 0' >"$bundle/payload/security-agent-updater"
chmod 0700 "$bundle/payload/security-agent-updater"
printf '%s\n' '#!/bin/sh' 'exit 0' >"$bundle/payload/security-agent-retentionctl"
chmod 0700 "$bundle/payload/security-agent-retentionctl"
printf '%s\n' '#!/bin/sh' 'exit 0' >"$bundle/payload/security-agent-quarantinekeyctl"
chmod 0700 "$bundle/payload/security-agent-quarantinekeyctl"

cat >"$bundle/payload/agent.yaml" <<'EOF'
center:
  endpoint: "https://192.0.2.10:8443"
  enroll_token: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
EOF
cat >"$bundle/payload/ca.crt" <<'EOF'
-----BEGIN CERTIFICATE-----
dGVzdA==
-----END CERTIFICATE-----
EOF
printf '%s\n' 'sentineledr-agent-release-v1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >"$bundle/payload/release-signing.pub"
printf '%s\n' 'sentineledr-agent-config-v1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >"$bundle/payload/config-signing.pub"
printf '%s\n' '[Unit]' >"$bundle/payload/security-agent.service"
hostname | tr '[:upper:]' '[:lower:]' >"$bundle/payload/expected-hostname"

(
  cd "$bundle"
  sha256sum \
    payload/security-agent \
    payload/security-agent-updater \
    payload/security-agent-retentionctl \
    payload/security-agent-quarantinekeyctl \
    payload/agent.yaml \
    payload/ca.crt \
    payload/release-signing.pub \
    payload/config-signing.pub \
    payload/security-agent.service \
    payload/expected-hostname >payload/checksums.sha256
)

sh "$bundle/install.sh" --verify-only >/dev/null

printf '%s\n' '# tampered' >>"$bundle/payload/agent.yaml"
if sh "$bundle/install.sh" --verify-only >/dev/null 2>&1; then
  printf '%s\n' 'tampered payload unexpectedly passed' >&2
  exit 1
fi

printf '%s\n' 'agent installer tests passed'
