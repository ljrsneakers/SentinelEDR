#!/bin/bash
set -euo pipefail

fail() {
  printf '%s\n' "MAINTENANCE_BOOTSTRAP_HOST_PREFLIGHT_FAILED=$1" >&2
  exit 1
}

expected_agent='55a0f403-6b03-481d-a7d1-67d0c3f828be'
expected_version='wsl-success-20260827a'
expected_public_hash=${1:-}
[ "${#expected_public_hash}" -eq 64 ] || fail public-key-hash-input
case "$expected_public_hash" in
  *[!0-9a-f]*) fail public-key-hash-input ;;
esac

[ "$(id -u)" -eq 0 ] || fail not-root
[ "$(systemctl is-active security-agent.service 2>/dev/null)" = active ] || fail service-not-active

agent=/opt/security-agent/bin/security-agent
tool=/opt/security-agent/bin/security-agent-quarantinekeyctl
certificate=/opt/security-agent/certs/client.crt
private_key=/opt/security-agent/certs/client.key
ca_certificate=/opt/security-agent/certs/ca.crt
public_key=/opt/security-agent/certs/release-signing.pub
transaction_root=/opt/security-agent/tool-update/quarantinekeyctl
staging_root=/opt/security-agent/tool-bootstrap/quarantinekeyctl

[ -x "$agent" ] && [ -f "$agent" ] && [ ! -L "$agent" ] || fail agent-binary
[ ! -e "$tool" ] && [ ! -L "$tool" ] || fail tool-already-exists
[ -f "$certificate" ] && [ ! -L "$certificate" ] || fail certificate
[ -f "$private_key" ] && [ ! -L "$private_key" ] || fail private-key
[ -f "$ca_certificate" ] && [ ! -L "$ca_certificate" ] || fail ca-certificate
[ -f "$public_key" ] && [ ! -L "$public_key" ] || fail public-key
[ "$(stat -c '%u|%g|%a|%h' "$private_key")" = '0|0|600|1' ] || fail private-key-metadata

openssl verify -CAfile "$ca_certificate" -purpose sslclient "$certificate" >/dev/null 2>&1 ||
  fail certificate-chain
certificate_public_hash=$(openssl x509 -in "$certificate" -pubkey -noout 2>/dev/null |
  openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d ' ' -f 1)
private_public_hash=$(openssl pkey -in "$private_key" -pubout -outform DER 2>/dev/null |
  sha256sum | cut -d ' ' -f 1)
[ "$certificate_public_hash" = "$private_public_hash" ] || fail certificate-key-pair
cert_cn=$(openssl x509 -in "$certificate" -noout -subject -nameopt RFC2253 2>/dev/null |
  sed -n 's/.*CN=\([^,]*\).*/\1/p')
[ "$cert_cn" = "$expected_agent" ] || fail certificate-identity

public_hash=$(sha256sum "$public_key" | cut -d ' ' -f 1)
[ "$public_hash" = "$expected_public_hash" ] || fail public-key-mismatch
agent_machine=$(od -An -tx1 -j18 -N2 "$agent" | tr -d ' \n')
[ "$agent_machine" = 3e00 ] || fail agent-architecture

if [ -e "$transaction_root" ]; then
  [ -d "$transaction_root" ] && [ ! -L "$transaction_root" ] || fail transaction-root
  [ "$(stat -c '%u|%g|%a' "$transaction_root")" = '0|0|700' ] || fail transaction-root-metadata
  [ "$(find "$transaction_root" -mindepth 1 -maxdepth 2 -print | wc -l)" -eq 0 ] || fail transaction-not-empty
fi
[ ! -e "$staging_root" ] && [ ! -L "$staging_root" ] || fail staging-already-exists

if ! version_output=$(/usr/bin/timeout 5 "$agent" --version 2>/dev/null | /usr/bin/head -c 129); then
  fail daemon-version
fi
[ "$version_output" = "security-agent $expected_version" ] || fail daemon-version
if ! capability_output=$(/usr/bin/timeout 5 "$agent" -maintenance-cli-capability 2>/dev/null |
  /usr/bin/head -c 65); then
  fail daemon-capability
fi
[ "$capability_output" = 'maintenance-cli-upgrade-v1' ] || fail daemon-capability

printf '%s\n' \
  'MAINTENANCE_BOOTSTRAP_HOST_PREFLIGHT_OK' \
  "AGENT_CN=$cert_cn" \
  "DAEMON_VERSION=$expected_version" \
  'DAEMON_CAPABILITY=maintenance-cli-upgrade-v1' \
  'AGENT_ARCH=amd64' \
  'TOOL_STATE=absent' \
  'TRANSACTION_STATE=empty' \
  'STAGING_STATE=absent'
