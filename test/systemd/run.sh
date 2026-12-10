#!/usr/bin/env bash
# systemd integration test for proxy mode (`make systemd-integration`): the
# units from packaging/ under a real systemd (PID 1 in a disposable,
# privileged Amazon Linux 2023 container), installed the way the AMI does.
#
# Checks: sysusers creates nfsync-proxy; the handoff directory gets its
# owner and mode from the agent's drop-in; the proxy runs unprivileged
# with only CAP_NET_BIND_SERVICE; Type=notify readiness; `systemctl reload
# nfsync-proxy` hands the sockets to a new main process (MAINPID) without a
# failed connection or a lost established one, and the old process exits
# after draining; restarting the agent leaves the proxy alone; `systemctl
# restart` and `stop` of the proxy; after a "reboot" (empty /run) the proxy
# serves nothing until the agent hands a config over again.
#
# The image is built from amazonlinux:2023 (plus systemd, nftables and
# util-linux) as nfsync-systemd-it:<pid> and removed on exit, with the
# container. Set NFSYNC_SYSTEMD_IT_KEEP_IMAGE=1 to keep it, as
# nfsync-systemd-it:cache, for faster reruns.
#
# Environment:
#   NFSYNC_SYSTEMD_IT_GO_IMAGE      build image (default golang:1.27)
#   NFSYNC_SYSTEMD_IT_BASE_IMAGE    base image (default amazonlinux:2023)
#   NFSYNC_SYSTEMD_IT_MODCACHE_VOLUME optional docker volume for the Go module cache
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
go_image=${NFSYNC_SYSTEMD_IT_GO_IMAGE:-golang:1.27}
base_image=${NFSYNC_SYSTEMD_IT_BASE_IMAGE:-amazonlinux:2023}
p=nfsync-systemd-it-$$
keep=${NFSYNC_SYSTEMD_IT_KEEP_IMAGE:-}
image=nfsync-systemd-it:$$
[[ -n $keep ]] && image=nfsync-systemd-it:cache
work=$(mktemp -d)

cleanup() {
	status=$?
	if ((status != 0)); then
		echo "systemd-it: FAILED; journal tail:" >&2
		docker exec "$p" journalctl -n 60 --no-pager -u nfsync.service -u nfsync-proxy.service >&2 2>/dev/null || true
	fi
	docker rm -f "$p-build" "$p" >/dev/null 2>&1 || true
	[[ -n $keep ]] || docker rmi "$image" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
fail() {
	echo "systemd-it FAIL: $*" >&2
	exit 1
}
step() { echo "systemd-it: $*"; }

# --- build ------------------------------------------------------------------
cache=()
if [[ -n "${NFSYNC_SYSTEMD_IT_MODCACHE_VOLUME:-}" ]]; then
	cache=(-v "${NFSYNC_SYSTEMD_IT_MODCACHE_VOLUME}:/go/pkg/mod")
fi
docker create --name "$p-build" "${cache[@]}" -w /src -e CGO_ENABLED=0 "$go_image" bash -c '
set -e
mkdir -p /out
go build -buildvcs=false -trimpath -o /out/nfsync ./cmd/nfsync
go build -buildvcs=false -trimpath -o /out/ithelper ./test/proxy/ithelper' >/dev/null
docker cp "$repo/." "$p-build:/src"
docker start -a "$p-build"
docker cp "$p-build:/out/." "$work/"
docker rm -f "$p-build" >/dev/null

if ! docker image inspect "$image" >/dev/null 2>&1; then
	step "building $image from $base_image"
	docker build -q -t "$image" - >/dev/null <<EOF
FROM $base_image
RUN dnf install -y systemd nftables util-linux procps-ng findutils iproute && dnf clean all && \
    systemctl mask systemd-logind.service getty.target console-getty.service systemd-firstboot.service
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
EOF
fi

# --- boot -------------------------------------------------------------------
docker run -d --name "$p" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$image" >/dev/null
x() { docker exec "$p" bash -c "$*"; }
wait_for() { # wait_for SECONDS DESCRIPTION COMMAND...
	local secs=$1 what=$2
	shift 2
	local deadline=$((SECONDS + secs))
	until "$@"; do
		((SECONDS < deadline)) || fail "timed out after ${secs}s waiting for $what"
		sleep 0.5
	done
}
booted() { [[ $(docker exec "$p" systemctl is-system-running 2>/dev/null) =~ ^(running|degraded)$ ]]; }
wait_for 60 "systemd to boot" booted
step "booted: $(x 'systemctl --version | head -1')"

# --- install (what packaging/packer/scripts/install.sh does) ------------------
docker cp "$work/nfsync" "$p:/usr/bin/nfsync"
docker cp "$work/ithelper" "$p:/usr/local/bin/ithelper"
docker cp "$repo/packaging/." "$p:/opt/packaging"
docker cp "$repo/test/proxy/publish.sh" "$p:/usr/local/bin/publish.sh"
x '
set -e
b=/opt/packaging
install -D -m 0644 $b/sysusers.d/nfsync-proxy.conf /usr/lib/sysusers.d/nfsync-proxy.conf
systemd-sysusers /usr/lib/sysusers.d/nfsync-proxy.conf
install -m 0644 $b/systemd/nfsync.service $b/systemd/nfsync-baseline.service $b/systemd/nfsync-proxy.service /etc/systemd/system/
install -D -m 0644 $b/systemd/nfsync.service.d/proxy.conf /etc/systemd/system/nfsync.service.d/proxy.conf
for u in nfsync nfsync-baseline nfsync-proxy; do
	install -D -m 0644 $b/packer/files/require-config.conf /etc/systemd/system/$u.service.d/10-require-config.conf
done
install -D -m 0644 $b/packer/files/nfsync-proxy-ami.conf /etc/systemd/system/nfsync-proxy.service.d/20-nfsync-ami.conf
# The test drains quickly: 5s instead of the defaults.
printf "[Service]\nEnvironment=NFSYNC_PROXY_STOP_GRACE=0s NFSYNC_PROXY_DRAIN_TIMEOUT=5s NFSYNC_PROXY_UPGRADE_DRAIN_TIMEOUT=5s\n" \
	>/etc/systemd/system/nfsync-proxy.service.d/90-test.conf
systemctl daemon-reload
systemctl enable nfsync-baseline.service nfsync.service nfsync-proxy.service
# The backends: transient units.
systemd-run --unit it-echo ithelper echo -listen 127.0.0.1:9000 -id b1
systemd-run --unit it-hold ithelper echo -listen 127.0.0.1:9001 -id b1 -hold
mkdir -p /srv/nfsync/lists'
id_out=$(x 'id nfsync-proxy') || fail "no nfsync-proxy user"
step "user: $id_out"

# --- agent config and first manifest -----------------------------------------
x 'nfsync keygen --key-id it --out /root/key.pem >/root/keygen.out'
pub=$(x "sed -n 's/.*\"public_key\": \"\\(.*\\)\".*/\\1/p' /root/keygen.out")
docker exec -i "$p" sh -c 'install -d -m 0755 /etc/nfsync && cat >/etc/nfsync/agent.json && chmod 0600 /etc/nfsync/agent.json' <<JSON
{
  "environment": "proxy-it",
  "mode": "proxy",
  "source": { "type": "file", "url": "/srv/nfsync" },
  "trigger": { "type": "pull", "interval": "1s", "jitter_percent": 0 },
  "signing": { "public_keys": [ { "key_id": "it", "public_key": "$pub" } ] },
  "listen": "127.0.0.1:9180",
  "safe_list": [ { "name": "all", "proto": "tcp", "ports": [22], "sources": ["0.0.0.0/0"] } ],
  "log": { "format": "json" }
}
JSON
# publish.sh writes to /w/src and signs with /w/key.pem.
x 'mkdir -p /w && ln -sfn /srv/nfsync /w/src && ln -sfn /root/key.pem /w/key.pem && ln -sfn /usr/bin/nfsync /w/nfsync'
publish() { x "DENIED_IP=192.0.2.1 LB_IP=127.0.0.1 /usr/local/bin/publish.sh $1 127.0.0.1"; }
code() { x "ithelper get http://127.0.0.1:$1/healthz | head -1"; }
mainpid() { x 'systemctl show -p MainPID --value nfsync-proxy.service'; }

step "1. units start; the proxy reports 503 until the agent hands a config over"
publish 1
x 'systemctl start nfsync-baseline.service nfsync-proxy.service'
[[ $(code 9181) == 503 ]] || fail "proxy healthz before the agent: $(code 9181)"
x 'systemctl start nfsync.service'
wait_for 30 "proxy healthz 200" bash -c "[[ \$(docker exec $p ithelper get http://127.0.0.1:9181/healthz | head -1) == 200 ]]"
[[ $(x 'stat -c "%U:%G %a" /run/nfsync/proxy') == "root:nfsync-proxy 2750" ]] || fail "handoff dir: $(x 'stat -c "%U:%G %a" /run/nfsync/proxy')"
[[ $(x 'stat -c "%U:%G %a" /run/nfsync/proxy/config.json') == "root:nfsync-proxy 640" ]] || fail "config.json mode"
[[ $(x 'stat -c "%U %a" /run/nfsync-proxy') == "nfsync-proxy 755" ]] || fail "status dir"
pid=$(mainpid)
[[ $(x "stat -c %U /proc/$pid") == nfsync-proxy ]] || fail "proxy not running as nfsync-proxy"
capeff=$(x "grep CapEff /proc/$pid/status | awk '{print \$2}'")
[[ $capeff == 0000000000000400 ]] || fail "proxy capabilities: CapEff=$capeff (want only cap_net_bind_service)"
[[ $(x 'ithelper client -addr 127.0.0.1:8443') == "ok b1" ]] || fail "forwarding: $(x 'ithelper client -addr 127.0.0.1:8443')"
# Go sizes the accept backlog from /proc/sys/net/core/somaxconn, which the
# unit's ProcSubset=pid hides; the proxy raises it itself (else 128).
backlog=$(x "ss -Hltn 'sport = :8443'" | awk '{print $3}')
((backlog > 128)) || fail "listen backlog $backlog (Go's fallback without /proc/sys)"
step "   proxy pid $pid, user nfsync-proxy, CapEff $capeff, backlog $backlog; forwarding ok"

step "2. systemctl reload: new main process, no failed or lost connection"
x 'ithelper loop -addr 127.0.0.1:8443 -duration 6s -interval 20ms >/tmp/loop.out 2>&1 &
ithelper hold -addr 127.0.0.1:8446 -proxy-src 198.51.100.8:40000 -duration 6s >/tmp/hold.out 2>&1 &'
sleep 1.5
x 'systemctl reload nfsync-proxy.service' || fail "reload failed"
new=$(mainpid)
[[ $new != "$pid" && $new != 0 ]] || fail "MainPID after reload: $new (was $pid)"
[[ $(x 'systemctl is-active nfsync-proxy.service') == active ]] || fail "not active after reload"
sleep 5
loop=$(x 'cat /tmp/loop.out')
grep -q '^ok=[0-9]* fail=0 ' <<<"$loop" || fail "connections failed during reload: $loop"
[[ $(x 'cat /tmp/hold.out') == "open b1" ]] || fail "held connection: $(x 'cat /tmp/hold.out')"
wait_for 15 "the old process to exit" bash -c "! docker exec $p kill -0 $pid 2>/dev/null"
[[ $(x 'systemctl is-active nfsync-proxy.service') == active ]] || fail "not active after the old process exited"
# Not `journalctl | grep -q`: grep exits at the first match, journalctl
# gets SIGPIPE and pipefail fails the check.
journal=$(x 'journalctl -u nfsync-proxy.service --no-pager -o cat')
grep -q '"event":"proxy_upgrade"' <<<"$journal" || fail "no proxy_upgrade event"
step "   $pid -> $new; $(head -1 <<<"$loop")"

step "3. agent restart leaves the proxy alone"
x 'systemctl restart nfsync.service'
wait_for 30 "agent healthz 200" bash -c "[[ \$(docker exec $p ithelper get http://127.0.0.1:9180/healthz | head -1) == 200 ]]"
[[ $(mainpid) == "$new" ]] || fail "proxy restarted with the agent"
[[ $(code 9181) == 200 ]] || fail "proxy healthz after agent restart"

step "4. systemctl restart and stop"
x 'systemctl restart nfsync-proxy.service'
[[ $(mainpid) != "$new" ]] || fail "restart kept the pid"
wait_for 10 "proxy healthz 200 after restart" bash -c "[[ \$(docker exec $p ithelper get http://127.0.0.1:9181/healthz | head -1) == 200 ]]"
[[ $(x 'ithelper client -addr 127.0.0.1:8443') == "ok b1" ]] || fail "forwarding after restart"
x 'systemctl stop nfsync-proxy.service'
[[ $(x 'systemctl is-active nfsync-proxy.service' || true) == inactive ]] || fail "stop: $(x 'systemctl status nfsync-proxy.service' || true)"
[[ $(x 'ithelper client -addr 127.0.0.1:8443') != "ok b1" ]] || fail "still forwarding after stop"

step "5. reboot (empty /run): no config until the agent hands one over"
x 'systemctl stop nfsync.service; rm -rf /run/nfsync /run/nfsync-proxy'
x 'systemctl start nfsync-proxy.service'
[[ $(code 9181) == 503 ]] || fail "proxy healthz with no handoff: $(code 9181)"
[[ $(x 'ithelper client -addr 127.0.0.1:8443') != "ok b1" ]] || fail "forwarding with no handoff"
x 'systemctl start nfsync.service'
wait_for 30 "proxy healthz 200 after the agent" bash -c "[[ \$(docker exec $p ithelper get http://127.0.0.1:9181/healthz | head -1) == 200 ]]"
[[ $(x 'ithelper client -addr 127.0.0.1:8443') == "ok b1" ]] || fail "forwarding after the handoff"

echo "SYSTEMD-IT PASS"
