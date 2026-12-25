#!/usr/bin/env bash
# Backtraces of Directory Server on the IPA servers of a running ci-freeipa
# nested environment, to diagnose a test that hangs because ns-slapd does.
#
#   contrib/ci/freeipa/dirsrv-backtrace.sh prepare WORKDIR
#       install gdb and debug symbols; run it before the tests, since a server
#       whose Directory Server hangs may not resolve names
#   contrib/ci/freeipa/dirsrv-backtrace.sh capture WORKDIR
#       write WORKDIR/logs/dirsrv-backtrace-HOST.txt for every server
#
# A host that fails gives a warning only: this must not fail the tests or hide
# their result.
set -euo pipefail

usage="usage: $0 prepare|capture WORKDIR"
action="${1:?$usage}"
workdir="${2:?$usage}"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

# Run stdin as a script on host $1, for at most $2 seconds.
on_host() {
    timeout "$2" ssh -F "$cfg" -o ConnectTimeout=20 "$1" bash -s
}

prepare() {
    on_host "$1" 600 <<'EOF'
rpm -q 389-ds-base >/dev/null || { echo "no 389-ds-base, skipping"; exit 0; }
# the symbols must be of the installed builds
symbols=$(for p in 389-ds-base 389-ds-base-libs slapi-nis lmdb-libs freeipa-server; do
    rpm -q --qf '%{NAME}-debuginfo-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$p" | grep -v 'not installed'
done)
dnf -y install --enablerepo='*-debuginfo' --skip-unavailable gdb-headless $symbols
EOF
}

capture() {
    mkdir -p "$workdir/logs"
    on_host "$1" 180 > "$workdir/logs/dirsrv-backtrace-$1.txt" 2>&1 <<'EOF'
pids=$(pgrep -x ns-slapd) || { echo "ns-slapd is not running"; exit 0; }
rpm -q 389-ds-base slapi-nis lmdb-libs freeipa-server
for pid in $pids; do
    date -u
    # gdb-headless has no gdb in PATH
    DEBUGINFOD_URLS= /usr/libexec/gdb -p "$pid" -batch -ex 'set pagination off' \
        -ex 'thread apply all bt full' </dev/null
done
EOF
}

case "$action" in prepare|capture) ;; *) echo "$usage" >&2; exit 2 ;; esac

for host in $(awk '$1 == "Host" && $2 !~ /^client/ { print $2 }' "$cfg"); do
    echo "== $host: $action"
    "$action" "$host" || echo "::warning::$host: dirsrv-backtrace $action failed"
done
