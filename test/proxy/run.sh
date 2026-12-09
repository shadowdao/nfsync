#!/usr/bin/env bash
# Proxy-mode integration test (`make proxy-integration`, spec section 14,
# decision D18): the real nfsync binary in mode "proxy" with CAP_NET_ADMIN,
# a real HAProxy, two TCP echo backends and three client containers with
# fixed source addresses, on a private Docker network:
#
#   client  (.21) --\                         /-- b1 (.11:9000)
#   denied  (.22) ---+--> proxy (.2) nftables +
#   lb      (.30) --/     + HAProxy :8443/:8444\-- b2 (.12:9000)
#                          + nfsync run (file source, signed manifests)
#
# Checks: /healthz 503 before the first manifest and 200 once filter and
# proxy are applied; client -> HAProxy -> backend; a client in the filter
# deny list is dropped by nftables on the listener port; on the
# accept_proxy listener, HAProxy ACLs evaluate the PROXY v2 source address
# (deny beats allow, others rejected) while nftables only lets the LB in;
# a manifest update switches the backend server and reloads HAProxy
# without a failed connection; a manifest whose HAProxy config fails
# `haproxy -c` is rejected with nothing changed; restart reuses
# last-known-good; /status and /metrics report the proxy.
#
# Everything is built and run in containers (the repository is copied in
# with docker cp, so a remote Docker daemon works). Containers and the
# network are named nfsync-proxy-it-<pid>* and removed on exit. No image is
# pulled unless missing locally; images are never removed.
#
# Environment:
#   NFSYNC_PROXY_IT_GO_IMAGE       build image (default golang:1.27)
#   NFSYNC_PROXY_IT_HAPROXY_IMAGE  runtime image with haproxy (default haproxy:3.2,
#                                  the official image; Debian based)
#   NFSYNC_PROXY_IT_MODCACHE_VOLUME optional docker volume for the Go module cache
#
# Exit status 0 when every check passes.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
go_image=${NFSYNC_PROXY_IT_GO_IMAGE:-golang:1.27}
hap_image=${NFSYNC_PROXY_IT_HAPROXY_IMAGE:-haproxy:3.2}
p=nfsync-proxy-it-$$
net=$p
work=$(mktemp -d)
containers=("$p-build" "$p-proxy" "$p-b1" "$p-b2" "$p-client" "$p-denied" "$p-lb")

cleanup() {
	status=$?
	if ((status != 0)); then
		echo "proxy-it: FAILED; nfsync log tail:" >&2
		docker exec "$p-proxy" tail -n 40 /w/nfsync.log >&2 2>/dev/null || true
	fi
	docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

fail() {
	echo "proxy-it FAIL: $*" >&2
	exit 1
}
step() { echo "proxy-it: $*"; }

# --- network with a free /24 (fixed addresses need a configured subnet) ----
subnet=
for _ in $(seq 20); do
	cand="10.$((200 + RANDOM % 50)).$((RANDOM % 250)).0/24"
	if docker network create --subnet "$cand" "$net" >/dev/null 2>&1; then
		subnet=$cand
		break
	fi
done
[[ -n $subnet ]] || fail "could not create a network"
pre=${subnet%.0/24}
proxy_ip=$pre.2 b1_ip=$pre.11 b2_ip=$pre.12 client_ip=$pre.21 denied_ip=$pre.22 lb_ip=$pre.30
step "network $net $subnet"

# --- build nfsync and the helper (static) ----------------------------------
cache=()
if [[ -n "${NFSYNC_PROXY_IT_MODCACHE_VOLUME:-}" ]]; then
	cache=(-v "${NFSYNC_PROXY_IT_MODCACHE_VOLUME}:/go/pkg/mod")
fi
docker create --name "$p-build" "${cache[@]}" -w /src -e CGO_ENABLED=0 "$go_image" bash -c '
set -e
go version
mkdir -p /out
go build -buildvcs=false -trimpath -o /out/nfsync ./cmd/nfsync
go build -buildvcs=false -trimpath -o /out/ithelper ./test/proxy/ithelper' >/dev/null
docker cp "$repo/." "$p-build:/src"
docker start -a "$p-build"
docker cp "$p-build:/out/." "$work/"
docker rm -f "$p-build" >/dev/null

# --- containers -------------------------------------------------------------
# run NAME IP [docker args...] -- CMD...: create, copy the helper in, start.
run() {
	local name=$1 ip=$2
	shift 2
	local dargs=()
	while [[ $1 != -- ]]; do
		dargs+=("$1")
		shift
	done
	shift
	docker create --name "$name" --network "$net" --ip "$ip" --user root "${dargs[@]}" "$hap_image" "$@" >/dev/null
	docker cp "$work/ithelper" "$name:/usr/local/bin/ithelper"
	docker start "$name" >/dev/null
}
run "$p-b1" "$b1_ip" --entrypoint /usr/local/bin/ithelper -- echo -listen :9000 -id b1
run "$p-b2" "$b2_ip" --entrypoint /usr/local/bin/ithelper -- echo -listen :9000 -id b2
for c in client:$client_ip denied:$denied_ip lb:$lb_ip; do
	run "$p-${c%%:*}" "${c#*:}" --entrypoint sleep -- infinity
done
run "$p-proxy" "$proxy_ip" --cap-add NET_ADMIN -e "DENIED_IP=$denied_ip" -e "LB_IP=$lb_ip" --entrypoint sleep -- infinity
docker exec "$p-proxy" mkdir -p /w/src /w/state
docker cp "$work/nfsync" "$p-proxy:/w/nfsync"
docker cp "$repo/test/proxy/reload.sh" "$p-proxy:/w/reload.sh"
docker cp "$repo/test/proxy/publish.sh" "$p-proxy:/w/publish.sh"
step "$(docker exec "$p-proxy" haproxy -v | head -1)"

px() { docker exec "$p-proxy" bash -c "$*"; }
on() { # on CONTAINER ithelper-args...
	local c=$1
	shift
	docker exec "$p-$c" ithelper "$@"
}
healthz() { px 'ithelper get http://127.0.0.1:9180/healthz | head -1'; }
status() { px 'ithelper get http://127.0.0.1:9180/status | tail -n +2'; }
wait_for() { # wait_for SECONDS DESCRIPTION COMMAND...
	local secs=$1 what=$2
	shift 2
	local deadline=$((SECONDS + secs))
	until "$@"; do
		((SECONDS < deadline)) || fail "timed out after ${secs}s waiting for $what"
		sleep 0.5
	done
}
expect() { # expect WANT CONTAINER ithelper-args...: the first line of output must equal WANT
	local want=$1 c=$2
	shift 2
	local got
	got=$(on "$c" "$@" | head -1)
	[[ $got == "$want" ]] || fail "$c ithelper $*: got '$got', want '$want'"
	echo "proxy-it:   $c $* -> $got"
}

# --- agent ------------------------------------------------------------------
px '/w/nfsync keygen --key-id it --out /w/key.pem >/w/keygen.out'
pub=$(px "sed -n 's/.*\"public_key\": \"\\(.*\\)\".*/\\1/p' /w/keygen.out")
docker exec -i "$p-proxy" sh -c 'cat >/w/agent.json' <<JSON
{
  "environment": "proxy-it",
  "mode": "proxy",
  "source": { "type": "file", "url": "/w/src" },
  "trigger": { "type": "pull", "interval": "1s", "jitter_percent": 0 },
  "signing": { "public_keys": [ { "key_id": "it", "public_key": "$pub" } ] },
  "state_dir": "/w/state",
  "listen": "127.0.0.1:9180",
  "rollback": { "window": "2s", "check_interval": "1s" },
  "proxy": {
    "config_dir": "/etc/haproxy/nfsync",
    "reload_command": ["/w/reload.sh"],
    "check_timeout": "5s"
  }
}
JSON
start_agent() { docker exec -d "$p-proxy" sh -c 'echo $$ >/w/nfsync.pid; exec /w/nfsync run --config /w/agent.json >>/w/nfsync.log 2>&1'; }

step "1. no manifest yet: baseline, /healthz 503"
start_agent
wait_for 20 "the status listener" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) =~ ^[0-9]{3}$ ]]"
[[ $(healthz) == 503 ]] || fail "healthz before any manifest: $(healthz)"

step "2. publish v1 (server b1): filter + proxy applied, /healthz 200"
px "/w/publish.sh 1 $b1_ip:9000"
wait_for 30 "healthz 200" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) == 200 ]]"
st=$(status)
grep -q '"config_version": 1' <<<"$st" || fail "status: $st"
grep -q '"applied": true' <<<"$st" || fail "proxy not applied: $st"
px 'readlink /etc/haproxy/nfsync/current | grep -q ^cfg-' || fail "no current symlink"
px 'haproxy -c -q -f /etc/haproxy/nfsync/current/haproxy.cfg' || fail "live config does not validate"

step "3. traffic through HAProxy; nftables filters direct clients"
wait_for 15 "backend b1 through the proxy" bash -c "[[ \$(docker exec $p-client ithelper client -addr $proxy_ip:8443) == 'ok b1' ]]"
expect "ok b1" client client -addr "$proxy_ip:8443"
expect "timeout" denied client -addr "$proxy_ip:8443"            # filter deny list (nftables drop)
expect "timeout" client client -addr "$proxy_ip:8444"            # allow_listed: only the LB

step "4. accept_proxy listener: HAProxy ACLs on the PROXY v2 source"
expect "ok b1" lb client -addr "$proxy_ip:8444" -proxy-src 198.51.100.7:40000   # in clients-ok
expect "closed" lb client -addr "$proxy_ip:8444" -proxy-src 203.0.113.9:40000   # clients-bad beats clients-ok
expect "closed" lb client -addr "$proxy_ip:8444" -proxy-src 192.0.2.50:40000    # not in an allow list
expect "timeout" lb client -addr "$proxy_ip:8444"                               # no PROXY header: never forwarded

step "5. update v2 (server b2): reload without a failed connection"
docker exec "$p-client" sh -c "ithelper loop -addr $proxy_ip:8443 -duration 10s -interval 50ms >/tmp/loop.out 2>&1" &
loop_pid=$!
sleep 2
px "/w/publish.sh 2 $b2_ip:9000"
wait_for 30 "backend b2 through the proxy" bash -c "[[ \$(docker exec $p-client ithelper client -addr $proxy_ip:8443) == 'ok b2' ]]"
wait "$loop_pid"
loop=$(docker exec "$p-client" cat /tmp/loop.out)
echo "proxy-it:   loop: $(head -1 <<<"$loop")"
grep -q '^ok=[0-9]* fail=0 ids=b1,b2$' <<<"$loop" || fail "connections failed or wrong backends during the reload: $loop"
status | grep -q '"config_version": 2' || fail "status after v2: $(status)"

step "6. v3 fails haproxy -c (unresolvable server): rejected, nothing changes"
px "/w/publish.sh 3 nonexistent.invalid:9000"
wait_for 30 "the haproxy -c rejection" bash -c "docker exec $p-proxy ithelper get http://127.0.0.1:9180/status | grep -q 'haproxy -c'"
st=$(status)
grep -q '"config_version": 2' <<<"$st" || fail "v3 applied: $st"
[[ $(healthz) == 200 ]] || fail "healthz after a rejected manifest: $(healthz)"
expect "ok b2" client client -addr "$proxy_ip:8443"
expect "timeout" denied client -addr "$proxy_ip:8443"

step "7. metrics"
m=$(px 'ithelper get http://127.0.0.1:9180/metrics')
grep -q '^nfsync_proxy_applied 1$' <<<"$m" || fail "metrics: $m"
grep -q '^nfsync_proxy_config_version 2$' <<<"$m" || fail "metrics: $m"
reloads=$(sed -n 's/^nfsync_proxy_reload_total{result="success"} //p' <<<"$m")
((reloads >= 2)) || fail "proxy reloads: $reloads"

step "8. restart: last-known-good, HAProxy untouched, healthy at once"
px 'pid=$(cat /w/nfsync.pid); kill $pid; while kill -0 $pid 2>/dev/null; do sleep 0.1; done'
px "/w/publish.sh 4 $b2_ip:9000" # valid again, same proxy config as v2
before=$(px 'cat /run/haproxy.pid; readlink /etc/haproxy/nfsync/current')
start_agent
wait_for 20 "healthz 200 after restart" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) == 200 ]]"
wait_for 20 "version 4" bash -c "docker exec $p-proxy ithelper get http://127.0.0.1:9180/status | grep -q '\"config_version\": 4'"
after=$(px 'cat /run/haproxy.pid; readlink /etc/haproxy/nfsync/current')
[[ $before == "$after" ]] || fail "restart changed HAProxy: $before -> $after"
grep -q '"last_reload"' <<<"$(status)" && fail "identical proxy config reloaded HAProxy after restart"
expect "ok b2" client client -addr "$proxy_ip:8443"

echo "PROXY-IT PASS"
