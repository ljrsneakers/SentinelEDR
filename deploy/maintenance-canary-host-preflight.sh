#!/bin/sh
set -eu

fail() {
  printf '%s\n' "MAINTENANCE_CANARY_HOST_PREFLIGHT_FAILED=$1" >&2
  exit 1
}

expected_agent='55a0f403-6b03-481d-a7d1-67d0c3f828be'
expected_public_hash=${1:-}
[ "${#expected_public_hash}" -eq 64 ] || fail public-key-hash-input
case "$expected_public_hash" in
  *[!0-9a-f]*) fail public-key-hash-input ;;
esac

[ "$(id -u)" -eq 0 ] || fail not-root
[ "$(systemctl is-active security-agent 2>/dev/null)" = active ] || fail service-not-active
agent=/opt/security-agent/bin/security-agent
tool=/opt/security-agent/bin/security-agent-quarantinekeyctl
certificate=/opt/security-agent/certs/client.crt
private_key=/opt/security-agent/certs/client.key
ca_certificate=/opt/security-agent/certs/ca.crt
public_key=/opt/security-agent/certs/release-signing.pub
[ -x "$agent" ] || fail agent-binary
[ -x "$tool" ] || fail tool-binary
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
tool_machine=$(od -An -tx1 -j18 -N2 "$tool" | tr -d ' \n')
[ "$agent_machine" = 3e00 ] || fail agent-architecture
[ "$tool_machine" = 3e00 ] || fail tool-architecture
LC_ALL=C grep -aFq 'maintenance_upgrade_acks' "$agent" || fail daemon-maintenance-wire
LC_ALL=C grep -aFq '/api/v1/agent-maintenance-releases/' "$agent" || fail daemon-maintenance-download
LC_ALL=C grep -aFq '/opt/security-agent/tool-update/quarantinekeyctl' "$agent" ||
  fail daemon-maintenance-coordinator
tool_meta=$(stat -c '%u|%g|%a|%h' "$tool")
[ "$tool_meta" = '0|0|700|1' ] || fail tool-metadata
tool_hash=$(sha256sum "$tool" | cut -d ' ' -f 1)
tool_size=$(stat -c %s "$tool")

transaction_root=/opt/security-agent/tool-update/quarantinekeyctl
transaction_entries=0
if [ -e "$transaction_root" ]; then
  [ -d "$transaction_root" ] && [ ! -L "$transaction_root" ] || fail transaction-root
  transaction_entries=$(find "$transaction_root" -mindepth 1 -maxdepth 2 -print | wc -l)
fi
[ "$transaction_entries" -eq 0 ] || fail transaction-not-clean

printf '%s\n' \
  'MAINTENANCE_CANARY_HOST_PREFLIGHT_OK' \
  "AGENT_CN=$cert_cn" \
  'SERVICE=active' \
  'AGENT_ARCH=amd64' \
  'DAEMON_MAINTENANCE_CAPABILITY=present' \
  'TOOL_ARCH=amd64' \
  "CURRENT_TOOL_SHA256=$tool_hash" \
  "CURRENT_TOOL_SIZE=$tool_size" \
  "CURRENT_TOOL_META=$tool_meta" \
  "TX_ENTRIES=$transaction_entries"
