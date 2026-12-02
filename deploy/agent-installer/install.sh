#!/bin/sh

# SentinelEDR Agent package installer. The package is assembled by
# deploy/New-AgentInstaller.ps1; enrollment material must never be supplied on
# the command line or fetched from an unauthenticated URL.
set +x
set -eu
umask 077

install_root=/opt/security-agent
unit_path=/etc/systemd/system/security-agent.service
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
payload_dir=$script_dir/payload
manifest=$payload_dir/checksums.sha256
verify_only=0
created_install=0
created_unit=0
completed=0

fixed_error() {
  printf '%s\n' "SentinelEDR Agent installation failed" >&2
}

# shellcheck disable=SC2329 # invoked by trap
rollback() {
  code=$?
  if [ "$code" -ne 0 ] && [ "$completed" -eq 0 ]; then
    fixed_error
    if [ "$created_unit" -eq 1 ]; then
      systemctl disable --now security-agent.service >/dev/null 2>&1 || true
      rm -f -- "$unit_path"
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ "$created_install" -eq 1 ] && [ "$install_root" = /opt/security-agent ]; then
      rm -rf -- "$install_root"
    fi
  fi
  exit "$code"
}
trap rollback EXIT HUP INT TERM

case ${1-} in
  '') ;;
  --verify-only) verify_only=1 ;;
  *) fixed_error; exit 2 ;;
esac

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    fixed_error
    exit 1
  }
}

require_regular_file() {
  [ -f "$1" ] && [ ! -L "$1" ] || {
    fixed_error
    exit 1
  }
}

require_command sha256sum
require_regular_file "$manifest"
require_regular_file "$payload_dir/security-agent"
require_regular_file "$payload_dir/security-agent-updater"
require_regular_file "$payload_dir/security-agent-retentionctl"
require_regular_file "$payload_dir/security-agent-quarantinekeyctl"
require_regular_file "$payload_dir/agent.yaml"
require_regular_file "$payload_dir/ca.crt"
require_regular_file "$payload_dir/release-signing.pub"
require_regular_file "$payload_dir/config-signing.pub"
require_regular_file "$payload_dir/security-agent.service"
if [ -e "$payload_dir/expected-hostname" ]; then
  require_regular_file "$payload_dir/expected-hostname"
fi

(
  cd -- "$script_dir"
  sha256sum -c payload/checksums.sha256 >/dev/null
) || {
  fixed_error
  exit 1
}

grep -q '^-----BEGIN CERTIFICATE-----$' "$payload_dir/ca.crt" || {
  fixed_error
  exit 1
}
grep -q '^sentineledr-agent-release-v1 [A-Za-z0-9+/]\{43\}$' "$payload_dir/release-signing.pub" || {
  fixed_error
  exit 1
}
grep -q '^sentineledr-agent-config-v1 [A-Za-z0-9+/]\{43\}$' "$payload_dir/config-signing.pub" || {
  fixed_error
  exit 1
}
grep -q '^  endpoint: "https://' "$payload_dir/agent.yaml" || {
  fixed_error
  exit 1
}
grep -q '^  enroll_token: "[^"[:space:]][^"]*"$' "$payload_dir/agent.yaml" || {
  fixed_error
  exit 1
}

chmod 0755 "$payload_dir/security-agent"
"$payload_dir/security-agent" --version >/dev/null 2>&1 || {
  fixed_error
  exit 1
}

if [ "$verify_only" -eq 1 ]; then
  completed=1
  trap - EXIT HUP INT TERM
  printf '%s\n' "SentinelEDR Agent package verification passed"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || {
  fixed_error
  exit 1
}
[ "$(uname -s)" = Linux ] || {
  fixed_error
  exit 1
}
require_command systemctl
require_command install
require_command awk

# Host-bound packages fail before filesystem mutation or network I/O when
# copied to a different machine. Center repeats this check during token claim.
if [ -f "$payload_dir/expected-hostname" ]; then
  require_command hostname
  require_command tr
  IFS= read -r expected_hostname <"$payload_dir/expected-hostname" || exit 1
  actual_hostname=$(hostname | tr '[:upper:]' '[:lower:]')
  [ -n "$expected_hostname" ] && [ "$actual_hostname" = "$expected_hostname" ] || {
    fixed_error
    exit 1
  }
fi

if [ -e "$install_root" ] || [ -e "$unit_path" ]; then
  printf '%s\n' "SentinelEDR Agent is already installed; this first-install package will not overwrite it" >&2
  exit 1
fi

install -d -m 0700 \
  "$install_root" \
  "$install_root/bin" \
  "$install_root/configs" \
  "$install_root/certs" \
  "$install_root/data" \
  "$install_root/logs" \
  "$install_root/quarantine"
install -d -m 0700 "$install_root/update" "$install_root/config-update"
created_install=1

install -m 0755 "$payload_dir/security-agent" "$install_root/bin/security-agent"
install -m 0700 "$payload_dir/security-agent-updater" "$install_root/bin/security-agent-updater"
install -m 0700 "$payload_dir/security-agent-retentionctl" "$install_root/bin/security-agent-retentionctl"
install -m 0700 "$payload_dir/security-agent-quarantinekeyctl" "$install_root/bin/security-agent-quarantinekeyctl"
install -m 0600 "$payload_dir/agent.yaml" "$install_root/configs/agent.yaml"
install -m 0644 "$payload_dir/ca.crt" "$install_root/certs/ca.crt"
install -m 0644 "$payload_dir/release-signing.pub" "$install_root/certs/release-signing.pub"
install -m 0644 "$payload_dir/config-signing.pub" "$install_root/certs/config-signing.pub"
install -m 0644 "$payload_dir/security-agent.service" "$unit_path"
created_unit=1

systemctl daemon-reload
systemctl enable --now security-agent.service >/dev/null

enrolled=0
attempt=0
while [ "$attempt" -lt 45 ]; do
  if [ -s "$install_root/certs/client.crt" ] && \
     [ -s "$install_root/certs/client.key" ] && \
     systemctl is-active --quiet security-agent.service; then
    enrolled=1
    break
  fi
  attempt=$((attempt + 1))
  sleep 2
done
[ "$enrolled" -eq 1 ] || exit 1

# Enrollment succeeded. Remove the one-time plaintext token atomically before
# the package can be considered installed. No token value appears in argv or
# diagnostic output.
config_path=$install_root/configs/agent.yaml
config_tmp=$install_root/configs/.agent.yaml.tmp.$$
awk '
  BEGIN { replaced = 0 }
  /^  enroll_token:/ {
    print "  enroll_token: \"\"       # enrollment completed; token removed"
    replaced++
    next
  }
  { print }
  END { if (replaced != 1) exit 42 }
' "$config_path" >"$config_tmp" || {
  rm -f -- "$config_tmp"
  exit 1
}
chmod 0600 "$config_tmp"
mv -f -- "$config_tmp" "$config_path"

systemctl restart security-agent.service
attempt=0
while [ "$attempt" -lt 15 ]; do
  if systemctl is-active --quiet security-agent.service; then
    completed=1
    trap - EXIT HUP INT TERM
    printf '%s\n' "SentinelEDR Agent installed and enrolled successfully"
    printf '%s\n' "Service: security-agent.service"
    exit 0
  fi
  attempt=$((attempt + 1))
  sleep 1
done
exit 1
