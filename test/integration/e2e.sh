#!/usr/bin/env bash
# End-to-end test of the real binary, run inside the integration container
# (CAP_NET_ADMIN) by run.sh after the Go tests. Exercises: keygen, sign,
# validate, apply-baseline, run --once (file source), last-known-good reload,
# rejection of a tampered manifest, the rollback timer (a structural change
# whose self-check fails is reverted and not persisted), and the /healthz
# semantics and the /metrics endpoint.
set -euo pipefail

bin=/tmp/nfsync
go build -buildvcs=false -o "$bin" ./cmd/nfsync
w=$(mktemp -d)
src=$w/src
mkdir -p "$src/lists" "$w/state"
nftq() { local pat=$1; shift; local out; out=$(nft "$@" 2>/dev/null) || return 1; grep -q -- "$pat" <<<"$out"; }
fail() { echo "E2E FAIL: $*" >&2; nft list table inet nfsync >&2 || true; exit 1; }

# Signing key and agent config.
"$bin" keygen --key-id e2e --out "$w/key.pem" >"$w/keygen.out"
pub=$(sed -n 's/.*"public_key": "\(.*\)".*/\1/p' "$w/keygen.out")
cat >"$w/agent.json" <<JSON
{
  "environment": "e2e",
  "source": { "type": "file", "url": "$src" },
  "signing": { "public_keys": [ { "key_id": "e2e", "public_key": "$pub" } ] },
  "safe_list": [ { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] } ],
  "state_dir": "$w/state",
  "listen": "127.0.0.1:19180",
  "rollback": { "window": "2s", "check_interval": "1s" }
}
JSON

publish() { # version blocklist-content [web-ports, default "443"]
	printf '%s\n' "$2" >"$w/block.txt"
	sha=$("$bin" hash "$w/block.txt" | cut -d' ' -f1)
	cp "$w/block.txt" "$src/lists/block.$sha.txt"
	expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
	cat >"$src/config.json" <<JSON
{
  "schema_version": 1, "version": $1, "environment": "e2e", "expires": "$expires",
  "filter": {
    "policies": [ { "name": "web", "ports": { "tcp": [${3:-443}] }, "mode": "deny_listed", "deny": ["block"] } ],
    "lists": { "block": { "ref": "lists/block.$sha.txt", "sha256": "$sha" } }
  }
}
JSON
	"$bin" validate --environment e2e "$src/config.json" >/dev/null
	"$bin" sign --key "$w/key.pem" "$src/config.json" >/dev/null
}

nft delete table inet nfsync 2>/dev/null || true

# 1. Baseline: no state yet → drop-all plus the safe list.
"$bin" apply-baseline --config "$w/agent.json"
nftq 'default_inbound:drop' list chain inet nfsync inbound || fail "baseline has no final drop"
nftq 'pol_' list table inet nfsync && fail "baseline has policies"

# 2. run --once applies the signed manifest.
publish 1 "192.0.2.0/24"
"$bin" run --once --config "$w/agent.json"
nftq '192.0.2.0/24' list set inet nfsync list_block_v4 || fail "deny list not applied"
[ -f "$w/state/state.json" ] || fail "last-known-good not persisted"

# 3. Reboot: kernel state gone; apply-baseline restores last-known-good.
nft delete table inet nfsync
"$bin" apply-baseline --config "$w/agent.json"
nftq '192.0.2.0/24' list set inet nfsync list_block_v4 || fail "LKG not restored at boot"

# 4. A tampered manifest is rejected and enforcement is unchanged.
publish 2 "198.51.100.0/24"
sed -i 's/"version": 2/"version": 3/' "$src/config.json" # breaks the signature
if "$bin" run --once --config "$w/agent.json" 2>"$w/err"; then fail "tampered manifest accepted"; fi
grep -qi signature "$w/err" || fail "unexpected error: $(cat "$w/err")"
nftq '192.0.2.0/24' list set inet nfsync list_block_v4 || fail "enforcement changed after rejection"

# 5. A correctly signed update applies.
publish 3 "198.51.100.0/24"
"$bin" run --once --config "$w/agent.json"
nftq '198.51.100.0/24' list set inet nfsync list_block_v4 || fail "update not applied"

# 5b. Rollback timer: a structural change (extra port) whose self-check
#     command fails is reverted to the previous ruleset and not persisted.
statever() { grep -Eq "\"version\": *$1[,}[:space:]]" "$w/state/state.json"; }
publish 4 "198.51.100.0/24" "443, 8443"
if NFSYNC_ROLLBACK_COMMAND=/bin/false "$bin" run --once --config "$w/agent.json" 2>"$w/err"; then
	fail "structural change with a failing self-check accepted"
fi
grep -q rollback "$w/err" || fail "unexpected error: $(cat "$w/err")"
nftq '8443' list table inet nfsync && fail "rolled-back ruleset still in the kernel"
nftq '198.51.100.0/24' list set inet nfsync list_block_v4 || fail "previous ruleset not restored"
statever 3 || fail "state.json changed by a rolled-back config: $(cat "$w/state/state.json")"

# 5c. The same structural change with a passing check is applied and persisted.
publish 5 "198.51.100.0/24" "443, 8443"
NFSYNC_ROLLBACK_COMMAND=/bin/true "$bin" run --once --config "$w/agent.json"
nftq '8443' list table inet nfsync || fail "structural change not applied"
statever 5 || fail "state.json not updated: $(cat "$w/state/state.json")"

# 6. Daemon: healthz 200 with config, status shows version 3; source outage
#    keeps enforcing and stays healthy.
rm -rf "$src"
"$bin" run --config "$w/agent.json" 2>"$w/daemon.log" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -fsS http://127.0.0.1:19180/healthz >/dev/null 2>&1 && break; sleep 0.1; done
curl -fsS http://127.0.0.1:19180/healthz >/dev/null || fail "healthz not 200 with last-known-good"
status=$(curl -fsS http://127.0.0.1:19180/status); grep -q '"config_version": 5' <<<"$status" || fail "status: $(curl -s http://127.0.0.1:19180/status)"
# Revocation capabilities are probed at startup and reported (spec 8).
grep -A3 '"conntrack": {' <<<"$status" | grep -q '"supported": true' || fail "conntrack revocation not reported as supported: $status"
grep -q 'revocation capabilities' "$w/daemon.log" || fail "capability detection not logged"
grep -q '"last_error"' <<<"$status" || fail "source outage not reported"
nftq '198.51.100.0/24' list set inet nfsync list_block_v4 || fail "outage changed enforcement"
# Prometheus metrics on the same listener (spec 11).
ctype=$(curl -fsS -o "$w/metrics" -w '%{content_type}' http://127.0.0.1:19180/metrics) || fail "GET /metrics failed"
grep -q 'version=0.0.4' <<<"$ctype" || fail "metrics content type: $ctype"
metric() { grep -E "^$1 " "$w/metrics" | awk '{print $2}'; }
[ "$(metric nfsync_configured)" = 1 ] || fail "metrics: configured != 1: $(cat "$w/metrics")"
[ "$(metric nfsync_config_version)" = 5 ] || fail "metrics: config_version != 5: $(cat "$w/metrics")"
[ "$(metric 'nfsync_enforcement\{mode="closed"\}')" = 1 ] || fail "metrics: enforcement not closed"
applies=$(grep -E '^nfsync_apply_total\{mode="(full|elements|noop)"\} ' "$w/metrics" | awk '{s += $2} END {print s + 0}')
[ "$applies" -ge 1 ] || fail "metrics: apply_total = $applies: $(cat "$w/metrics")"
grep -q '^# TYPE nfsync_apply_total counter$' "$w/metrics" || fail "metrics: apply_total not a counter"
grep -q '^nfsync_build_info{version=' "$w/metrics" || fail "metrics: no build_info"
[ "$(metric 'nfsync_revocation_capability\{method="conntrack"\}')" = 1 ] || fail "metrics: conntrack capability not 1"
kill $pid
wait $pid 2>/dev/null || true
nft list table inet nfsync >/dev/null || fail "table removed on shutdown"

# 7. Restart with an unusable last-known-good keeps the enforced ruleset
#    instead of replacing it with the baseline (issue #1).
for f in "$w"/state/*.sig; do printf 'garbage' >"$f"; done
"$bin" run --once --config "$w/agent.json" 2>"$w/err" && fail "run --once succeeded without source or LKG"
grep -q 'keeping the ruleset already in the kernel' "$w/err" || fail "kernel ruleset not kept: $(cat "$w/err")"
nftq '198.51.100.0/24' list set inet nfsync list_block_v4 || fail "enforced ruleset replaced after a corrupt LKG"
nftq '8443' list table inet nfsync || fail "enforced policy lost after a corrupt LKG"
#    ...but not when the local safe list changed since the table was written.
sed 's|"10.0.0.0/8"|"10.1.0.0/16"|' "$w/agent.json" >"$w/agent2.json"
"$bin" run --once --config "$w/agent2.json" 2>"$w/err" && fail "run --once succeeded without source or LKG"
nftq 'pol_' list table inet nfsync && fail "ruleset with a different safe list kept"
nftq '10.1.0.0/16' list table inet nfsync || fail "baseline with the new safe list not applied"

# 8. seed-state fills a state dir without touching the kernel; a "new
#    instance" with that state dir boots into the published policy with the
#    source down (issue #1).
mkdir -p "$src/lists" "$w/seed"
publish 6 "203.0.113.0/24"
sed "s|\"state_dir\": \"$w/state\"|\"state_dir\": \"$w/seed\"|" "$w/agent.json" >"$w/seed.json"
grep -q "$w/seed" "$w/seed.json" || fail "seed config not written"
before=$(nft list ruleset)
"$bin" seed-state --config "$w/seed.json"
[ "$(nft list ruleset)" = "$before" ] || fail "seed-state changed the kernel"
rm -rf "$src"
nft delete table inet nfsync
"$bin" apply-baseline --config "$w/seed.json"
nftq '203.0.113.0/24' list set inet nfsync list_block_v4 || fail "seeded LKG not restored at boot"

# 9. JSON logs with events, and drop logging: the daemon binds the NFLOG
#    group, renders log rules and reports it in /status.
NFSYNC_LOG_FORMAT=json NFSYNC_LOG_DROPS_ENABLED=true NFSYNC_LOG_DROPS_DEFAULT_INBOUND=true \
	"$bin" run --config "$w/seed.json" 2>"$w/json.log" &
pid=$!
for _ in $(seq 50); do curl -fsS http://127.0.0.1:19180/status >/dev/null 2>&1 && break; sleep 0.1; done
status=$(curl -fsS http://127.0.0.1:19180/status) || fail "status not served"
grep -A3 '"drop_logging"' <<<"$status" | grep -q '"listening": true' || fail "drop logging not listening: $status"
nftq 'log prefix "nfsync policy:web deny block" group 2710' list table inet nfsync || fail "no drop-log rule for the deny list"
nftq 'log prefix "nfsync default_inbound:drop"' list table inet nfsync || fail "no drop-log rule for the default drop"
head -1 "$w/json.log" | grep -q '"event":"start"' || fail "first log line is not a JSON start event: $(head -1 "$w/json.log")"
grep -q '"event":"lkg_applied"' "$w/json.log" || fail "no lkg_applied event: $(cat "$w/json.log")"
curl -fsS http://127.0.0.1:19180/metrics | grep -q '^nfsync_drop_events_suppressed_total 0' || fail "drop metrics missing"
kill $pid
wait $pid 2>/dev/null || true
grep -q '"event":"stop"' "$w/json.log" || fail "no stop event"
echo "E2E PASS"
