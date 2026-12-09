#!/bin/sh
# proxy.reload_command of the integration test (there is no systemd in the
# container): start HAProxy in master-worker mode on first use, then reload
# it with SIGUSR2 to the master, which is what `systemctl reload haproxy`
# does on Debian/Ubuntu/RHEL. nfsync sets NFSYNC_PROXY_CONFIG to
# <config_dir>/current/haproxy.cfg.
set -eu
pidf=/run/haproxy.pid
if [ -s "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; then
	kill -USR2 "$(cat "$pidf")"
	exit 0
fi
exec haproxy -W -D -p "$pidf" -S /run/haproxy-master.sock -f "$NFSYNC_PROXY_CONFIG"
