#!/usr/bin/env bash
# Proxy-mode integration test (`make proxy-integration`, spec section 14,
# docs/design/builtin-proxy.md): the real nfsync binary as the agent (mode
# "proxy", CAP_NET_ADMIN) and as the built-in proxy (`nfsync proxy`, an
# unprivileged user), two TCP echo backends and three client containers with
# fixed source addresses, on a private Docker network:
#
#   client  (.21) --\                          /-- b1 (.11:9000, :9001 hold)
#   denied  (.22) ---+--> proxy (.2) nftables  +
#   lb      (.30) --/     + nfsync proxy :8443/:8444/:8446 (+ :9181 health)
#                          + nfsync run (file source, signed manifests)
#                                                \-- b2 (.12:9000, :9001 hold)
#
# Checks: both /healthz 503 before the first manifest, 200 once applied;
# client -> proxy -> backend; nftables drops a client in the filter deny
# list; UDP flows, routing by TLS server name, drain and ready; on
# accept_proxy listeners the proxy evaluates lists on the PROXY v2
# source (deny beats allow); a manifest update switches the backend in place
# without a failed connection; a manifest whose listener cannot bind is
# rejected by the proxy and rolled back by the agent; an established
# connection is revoked when its client is added to a deny list; the health
# endpoint accepts the NLB's PROXY v2 LOCAL header; metrics; an agent
# restart leaves the proxy and its connections untouched; a zero-downtime
# upgrade (`nfsync proxy reload`) under load; a proxy restart while the agent
# is stopped serves from the handoff.
#
# Everything is built and run in containers (the repository is copied in
# with docker cp, so a remote Docker daemon works). Containers and the
# network are named nfsync-proxy-it-<pid>* and removed on exit. No image is
# pulled unless missing locally; images are never removed.
#
# Environment:
#   NFSYNC_PROXY_IT_GO_IMAGE        build and runtime image (default golang:1.27)
#   NFSYNC_PROXY_IT_MODCACHE_VOLUME optional docker volume for the Go module cache
#
# Exit status 0 when every check passes.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
go_image=${NFSYNC_PROXY_IT_GO_IMAGE:-golang:1.27}
p=nfsync-proxy-it-$$
net=$p
work=$(mktemp -d)
containers=("$p-build" "$p-proxy" "$p-b1" "$p-b2" "$p-client" "$p-denied" "$p-lb")

cleanup() {
	status=$?
	if ((status != 0)); then
		echo "proxy-it: FAILED; agent log tail:" >&2
		docker exec "$p-proxy" tail -n 40 /w/nfsync.log >&2 2>/dev/null || true
		echo "proxy-it: proxy log tail:" >&2
		docker exec "$p-proxy" tail -n 40 /w/proxy.log >&2 2>/dev/null || true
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
	docker create --name "$name" --network "$net" --ip "$ip" --user root "${dargs[@]}" "$go_image" "$@" >/dev/null
	docker cp "$work/ithelper" "$name:/usr/local/bin/ithelper"
	docker start "$name" >/dev/null
}
for b in b1:$b1_ip b2:$b2_ip; do
	run "$p-${b%%:*}" "${b#*:}" --entrypoint bash -- -c "ithelper echo -listen :9000 -id ${b%%:*} & ithelper udpecho -listen :9002 -id ${b%%:*} & exec ithelper echo -listen :9001 -id ${b%%:*} -hold"
done
for c in client:$client_ip denied:$denied_ip lb:$lb_ip; do
	run "$p-${c%%:*}" "${c#*:}" --entrypoint sleep -- infinity
done
# --init: an upgraded proxy is reparented to PID 1, which must reap it
# (systemd does on a host; `sleep` would leave a zombie).
run "$p-proxy" "$proxy_ip" --init --cap-add NET_ADMIN -e "DENIED_IP=$denied_ip" -e "LB_IP=$lb_ip" -e "B1_IP=$b1_ip" -e "B2_IP=$b2_ip" --entrypoint sleep -- infinity
docker exec "$p-proxy" mkdir -p /w/src /w/state
docker cp "$work/nfsync" "$p-proxy:/w/nfsync"
docker cp "$repo/test/proxy/publish.sh" "$p-proxy:/w/publish.sh"
# What systemd does for the two units: the proxy's user, the handoff
# directory (agent drop-in) and the proxy's runtime directory.
docker exec "$p-proxy" bash -c '
set -e
useradd --system --no-create-home --shell /usr/sbin/nologin nfsync-proxy
install -d -m 0755 -o root -g root /run/nfsync
install -d -m 2750 -o root -g nfsync-proxy /run/nfsync/proxy
install -d -m 0755 -o nfsync-proxy -g nfsync-proxy /run/nfsync-proxy
install -m 0755 /w/nfsync /usr/local/bin/nfsync'

px() { docker exec "$p-proxy" bash -c "$*"; }
on() { # on CONTAINER ithelper-args...
	local c=$1
	shift
	docker exec "$p-$c" ithelper "$@"
}
healthz() { px 'ithelper get http://127.0.0.1:9180/healthz | head -1'; }
status() { px 'ithelper get http://127.0.0.1:9180/status | tail -n +2'; }
phealthz() { px 'ithelper get http://127.0.0.1:9181/healthz | head -1'; }
ppid() { px 'sed -n "s/.*\"pid\": *\([0-9]*\).*/\1/p" /run/nfsync-proxy/status.json'; }
agent_version() { status | grep -q "\"config_version\": $1"; }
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

# --- agent and proxy ---------------------------------------------------------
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
  "proxy": { "check_timeout": "5s" }
}
JSON
start_agent() { docker exec -d "$p-proxy" sh -c 'echo $$ >/w/nfsync.pid; exec /w/nfsync run --config /w/agent.json >>/w/nfsync.log 2>&1'; }
gone() { ! docker exec "$p-proxy" kill -0 "$1" 2>/dev/null; }
stop_pid() { # stop_pid PID: SIGTERM, wait up to 30s for it to exit
	px "kill $1"
	wait_for 30 "pid $1 to exit" gone "$1"
}
stop_agent() { stop_pid "$(px 'cat /w/nfsync.pid')"; }
# The proxy as its own user, as nfsync-proxy.service runs it (setpriv
# instead of User=). Called by absolute path: an upgrade re-executes the
# binary at that path.
start_proxy() {
	docker exec -d "$p-proxy" sh -c 'exec setpriv --reuid=nfsync-proxy --regid=nfsync-proxy --init-groups \
		/usr/local/bin/nfsync proxy --listen 0.0.0.0:9181 --drain-timeout 5s --upgrade-drain-timeout 30s >>/w/proxy.log 2>&1'
}
# hold_bg NAME SRC SECONDS: a long-lived PROXY v2 connection from the lb
# container to the via-lb-h listener, in the background; hold_result NAME.
declare -A holds
hold_bg() {
	docker exec "$p-lb" sh -c "ithelper hold -addr $proxy_ip:8446 -proxy-src $2 -duration ${3}s >/tmp/hold-$1.out" &
	holds[$1]=$!
}
hold_result() { # sets r; not in $(...): wait needs the parent shell
	wait "${holds[$1]}"
	r=$(docker exec "$p-lb" cat "/tmp/hold-$1.out")
}

step "1. no manifest yet: baseline, both /healthz 503"
start_proxy
start_agent
wait_for 20 "the agent's status listener" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) =~ ^[0-9]{3}$ ]]"
wait_for 20 "the proxy's status listener" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9181/healthz | head -1) =~ ^[0-9]{3}$ ]]"
[[ $(healthz) == 503 ]] || fail "healthz before any manifest: $(healthz)"
[[ $(phealthz) == 503 ]] || fail "proxy healthz before any manifest: $(phealthz)"

step "2. publish v1 (server b1): filter + proxy applied, both /healthz 200"
px "/w/publish.sh 1 $b1_ip"
wait_for 30 "healthz 200" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) == 200 ]]"
wait_for 10 "proxy healthz 200" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9181/healthz | head -1) == 200 ]]"
agent_version 1 || fail "status: $(status)"
[[ $(px 'stat -c "%U:%G %a" /run/nfsync/proxy/config.json') == "root:nfsync-proxy 640" ]] || fail "handoff file mode: $(px 'stat -c "%U:%G %a" /run/nfsync/proxy/config.json')"

step "3. traffic through the proxy; nftables filters direct clients"
wait_for 15 "backend b1 through the proxy" bash -c "[[ \$(docker exec $p-client ithelper client -addr $proxy_ip:8443) == 'ok b1' ]]"
expect "ok b1" client client -addr "$proxy_ip:8443"
expect "timeout" denied client -addr "$proxy_ip:8443" # filter deny list (nftables drop)
expect "timeout" client client -addr "$proxy_ip:8444" # allow_listed: only the LB

step "4. accept_proxy listener: lists on the PROXY v2 source"
expect "ok b1" lb client -addr "$proxy_ip:8444" -proxy-src 198.51.100.7:40000 # in clients-ok
expect "closed" lb client -addr "$proxy_ip:8444" -proxy-src 203.0.113.9:40000 # clients-bad beats clients-ok
expect "closed" lb client -addr "$proxy_ip:8444" -proxy-src 192.0.2.50:40000  # not in an allow list
expect "timeout" lb client -addr "$proxy_ip:8444"                             # no PROXY header: never forwarded

step "5. update v2 (server b2): applied in place without a failed connection"
docker exec "$p-client" sh -c "ithelper loop -addr $proxy_ip:8443 -duration 10s -interval 50ms >/tmp/loop.out 2>&1" &
loop_pid=$!
sleep 2
px "/w/publish.sh 2 $b2_ip"
wait_for 30 "backend b2 through the proxy" bash -c "[[ \$(docker exec $p-client ithelper client -addr $proxy_ip:8443) == 'ok b2' ]]"
wait "$loop_pid"
loop=$(docker exec "$p-client" cat /tmp/loop.out)
echo "proxy-it:   loop: $(head -1 <<<"$loop")"
grep -q '^ok=[0-9]* fail=0 ids=b1,b2$' <<<"$loop" || fail "connections failed or wrong backends during the update: $loop"
agent_version 2 || fail "status after v2: $(status)"

step "5b. UDP flows, routing by TLS server name, drain and ready"
wait_for 15 "UDP through the proxy" bash -c "[[ \$(docker exec $p-client ithelper client -udp -addr $proxy_ip:8448) == 'ok b2' ]]"
expect "ok b2" client client -udp -addr "$proxy_ip:8448"
expect "timeout" denied client -udp -addr "$proxy_ip:8448" # filter deny list (nftables drop)
expect "ok b1" client client -addr "$proxy_ip:8447" -sni api.other.test
expect "ok b2" client client -addr "$proxy_ip:8447" -sni www.example.test
expect "ok b2" client client -addr "$proxy_ip:8447" # no ClientHello: the default after client_hello
px "/usr/local/bin/nfsync proxy server drain app s1" || fail "drain"
expect "closed" client client -addr "$proxy_ip:8443"
px "/usr/local/bin/nfsync proxy server ready app s1" || fail "ready"
expect "ok b2" client client -addr "$proxy_ip:8443"
px "/usr/local/bin/nfsync proxy server drain app nope" 2>/dev/null && fail "drain of an unknown server succeeded"

step "6. v3 adds a listener on a busy port: the proxy rejects it, nothing changes"
docker exec -d "$p-proxy" ithelper echo -listen :8445 -id squatter
px "EXTRA_PORT=8445 /w/publish.sh 3 $b2_ip"
wait_for 30 "the rejection" bash -c "docker exec $p-proxy ithelper get http://127.0.0.1:9180/status | grep -q 'address already in use'"
sleep 3 # past the rollback window
agent_version 2 || fail "v3 applied: $(status)"
[[ $(healthz) == 200 ]] || fail "healthz after a rejected manifest: $(healthz)"
[[ $(phealthz) == 200 ]] || fail "proxy healthz after a rejected manifest: $(phealthz)"
expect "ok b2" client client -addr "$proxy_ip:8443"
expect "timeout" denied client -addr "$proxy_ip:8443"

step "7. revocation: an established connection is closed when its client is denied"
px "/w/publish.sh 4 $b2_ip"
wait_for 30 "version 4" agent_version 4
hold_bg revoked 198.51.100.7:40010 20
hold_bg kept 198.51.100.8:40011 8
sleep 2
px "EXTRA_BAD=198.51.100.7/32 /w/publish.sh 5 $b2_ip"
hold_result revoked
[[ $r == "closed after"* ]] || fail "denied client kept its connection: $r"
echo "proxy-it:   revoked: $r"
hold_result kept
[[ $r == "open b2" ]] || fail "other client lost its connection: $r"
expect "closed" lb client -addr "$proxy_ip:8444" -proxy-src 198.51.100.7:40012

step "8. health with the NLB's PROXY v2 LOCAL header; metrics; events"
[[ $(px 'ithelper get -proxy-local http://127.0.0.1:9181/healthz | head -1') == 200 ]] || fail "healthz with a PROXY header"
pm=$(px 'ithelper get http://127.0.0.1:9181/metrics')
for re in '^nfsync_proxy_connections_total{listener="direct",verdict="allow"} [1-9]' \
	'^nfsync_proxy_connections_total{listener="via-lb",verdict="deny"} [1-9]' \
	'^nfsync_proxy_revoked_connections_total{listener="via-lb-h"} 1$'; do
	grep -q "$re" <<<"$pm" || fail "proxy metrics lack $re: $pm"
done
px 'grep -q "\"event\":\"proxy_conn\"" /w/proxy.log' || fail "no proxy_conn events"
px 'grep -q "\"event\":\"proxy_revoke\"" /w/proxy.log' || fail "no proxy_revoke event"

step "9. agent restart: the proxy and its connections are untouched"
hold_bg restart 198.51.100.8:40020 8
before=$(ppid)
stop_agent
start_agent
wait_for 20 "healthz 200 after restart" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9180/healthz | head -1) == 200 ]]"
hold_result restart
[[ $r == "open b2" ]] || fail "connection lost over an agent restart: $r"
[[ $(ppid) == "$before" ]] || fail "proxy restarted with the agent"
expect "ok b2" client client -addr "$proxy_ip:8443"

step "10. zero-downtime upgrade under load (nfsync proxy reload)"
old=$(ppid)
docker exec "$p-client" sh -c "ithelper loop -addr $proxy_ip:8443 -duration 8s -interval 20ms >/tmp/loop2.out 2>&1" &
loop_pid=$!
hold_bg upgrade 198.51.100.8:40030 8
sleep 2
px "setpriv --reuid=nfsync-proxy --regid=nfsync-proxy --init-groups /usr/local/bin/nfsync proxy reload --pid $old --timeout 30s" ||
	fail "reload failed"
new=$(ppid)
[[ -n $new && $new != "$old" ]] || fail "pid after the upgrade: '$new' (was $old)"
wait "$loop_pid"
loop=$(docker exec "$p-client" cat /tmp/loop2.out)
echo "proxy-it:   loop: $(head -1 <<<"$loop")"
grep -q '^ok=[0-9]* fail=0 ids=b2$' <<<"$loop" || fail "connections failed during the upgrade: $loop"
hold_result upgrade
[[ $r == "open b2" ]] || fail "established connection lost in the upgrade: $r"
[[ $(phealthz) == 200 ]] || fail "proxy healthz after the upgrade: $(phealthz)"
expect "ok b2" client client -udp -addr "$proxy_ip:8448" # the UDP socket went over too
px "/usr/local/bin/nfsync proxy server drain app s1 && /usr/local/bin/nfsync proxy server ready app s1" ||
	fail "control socket after the upgrade"
wait_for 15 "the old process to exit after its drain" gone "$old"

step "11. agent stopped, proxy restarted: serves from the handoff"
stop_agent
stop_pid "$new"
start_proxy
wait_for 20 "proxy healthz 200 without the agent" bash -c "[[ \$(docker exec $p-proxy ithelper get http://127.0.0.1:9181/healthz | head -1) == 200 ]]"
expect "ok b2" client client -addr "$proxy_ip:8443"

echo "PROXY-IT PASS"
