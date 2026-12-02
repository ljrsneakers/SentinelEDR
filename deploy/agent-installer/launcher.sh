#!/bin/sh

# Self-extracting launcher. The base64 tar archive is appended by
# New-AgentInstaller.ps1 after the marker at the end of this file.
set +x
set -eu
umask 077

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/sentineledr-agent.XXXXXX") || exit 1
# shellcheck disable=SC2329 # invoked by trap
cleanup() {
  rm -rf -- "$tmp_dir"
}
trap cleanup EXIT HUP INT TERM

archive_line=$(awk '/^__SENTINELEDR_ARCHIVE_BELOW__$/ { print NR + 1; exit }' "$0")
[ -n "$archive_line" ] || exit 1
tail -n "+$archive_line" "$0" | base64 -d >"$tmp_dir/package.tar.gz"
tar -xzf "$tmp_dir/package.tar.gz" -C "$tmp_dir"
sh "$tmp_dir/sentineledr-agent/install.sh" "$@"
status=$?
exit "$status"

# shellcheck disable=SC2317 # data marker; the builder appends the archive here
__SENTINELEDR_ARCHIVE_BELOW__
