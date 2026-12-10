#!/bin/bash
# Runs in the proxy container: writes, validates and signs a manifest into
# the file source /w/src. Usage: publish.sh VERSION SERVER_HOST
#   EXTRA_PORT=8445  adds a listener on that port (the bind-failure test)
#   EXTRA_BAD=CIDR   adds CIDR to clients-bad (the revocation test)
#
# Filter stanza (nftables on the proxy host):
#   direct  tcp/8443,8445  deny_listed,  deny  [blocked]  (clients connect directly)
#   from-lb tcp/8444,8446  allow_listed, allow [lbs]      (only the PROXY-sending LB)
# Proxy stanza (built-in proxy):
#   listener direct   :8443 -> app
#   listener via-lb   :8444 accept_proxy, deny [clients-bad], allow [clients-ok] -> app
#   listener via-lb-h :8446 the same lists -> hold (long-lived connections)
#   listener sni      :8447 routes *.other.test -> other, else app
#   listener udp      :8448 (udp) -> dns
#   backend app: SERVER_HOST:9000; backend hold: SERVER_HOST:9001;
#   backend other: the other backend host:9000; backend dns: SERVER_HOST:9002 (udp)
set -euo pipefail
version=$1 server=$2
other=$B1_IP
[[ $server == "$B1_IP" ]] && other=$B2_IP
src=/w/src
mkdir -p "$src/lists"
declare -A refs
list() { # name content
	printf '%s\n' "$2" >"/w/$1.txt"
	local sha
	sha=$(/w/nfsync hash "/w/$1.txt" | cut -d' ' -f1)
	cp "/w/$1.txt" "$src/lists/$1.$sha.txt"
	refs[$1]="{ \"ref\": \"lists/$1.$sha.txt\", \"sha256\": \"$sha\" }"
}
list blocked "$DENIED_IP"
list lbs "$LB_IP"
list clients-ok "198.51.100.0/24
203.0.113.9"
bad="203.0.113.0/24"
[[ -n ${EXTRA_BAD:-} ]] && bad="$bad
$EXTRA_BAD"
list clients-bad "$bad"
extra=""
if [[ -n ${EXTRA_PORT:-} ]]; then
	extra=", { \"name\": \"extra\", \"port\": $EXTRA_PORT, \"backend\": \"app\" }"
fi
expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
cat >"$src/config.json" <<JSON
{
  "schema_version": 1, "version": $version, "environment": "proxy-it", "expires": "$expires",
  "filter": {
    "policies": [
      { "name": "direct", "ports": { "tcp": [8443, 8445, 8447], "udp": [8448] }, "mode": "deny_listed", "deny": ["blocked"] },
      { "name": "from-lb", "ports": { "tcp": [8444, 8446] }, "mode": "allow_listed", "allow": ["lbs"] }
    ],
    "lists": {
      "blocked": ${refs[blocked]},
      "lbs": ${refs[lbs]},
      "clients-ok": ${refs[clients-ok]},
      "clients-bad": ${refs[clients-bad]}
    }
  },
  "proxy": {
    "listeners": [
      { "name": "direct", "port": 8443, "backend": "app" },
      { "name": "via-lb", "port": 8444, "backend": "app", "accept_proxy": true,
        "allow": ["clients-ok"], "deny": ["clients-bad"] },
      { "name": "via-lb-h", "port": 8446, "backend": "hold", "accept_proxy": true,
        "allow": ["clients-ok"], "deny": ["clients-bad"] },
      { "name": "sni", "port": 8447, "backend": "app",
        "routes": [ { "sni": ["*.other.test"], "backend": "other" } ] },
      { "name": "udp", "port": 8448, "mode": "udp", "backend": "dns" }$extra
    ],
    "backends": [
      { "name": "app", "servers": [ { "name": "s1", "address": "$server:9000" } ],
        "health_check": { "interval": "1s", "fall": 2, "rise": 1 } },
      { "name": "hold", "servers": [ { "name": "s1", "address": "$server:9001" } ],
        "health_check": { "interval": "1s", "fall": 2, "rise": 1 } },
      { "name": "other", "servers": [ { "name": "s1", "address": "$other:9000" } ],
        "health_check": { "interval": "1s", "fall": 2, "rise": 1 } },
      { "name": "dns", "servers": [ { "name": "s1", "address": "$server:9002" } ],
        "health_check": { "type": "udp", "send": "ping", "interval": "1s", "fall": 2, "rise": 1 } }
    ],
    "timeouts": { "connect": "2s", "client": "30s", "server": "30s", "client_hello": "1s", "udp": "10s" }
  }
}
JSON
/w/nfsync validate --environment proxy-it "$src/config.json" >/dev/null
/w/nfsync sign --key /w/key.pem "$src/config.json" >/dev/null
