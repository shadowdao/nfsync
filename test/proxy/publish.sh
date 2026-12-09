#!/bin/bash
# Runs in the proxy container: writes, validates and signs a manifest into
# the file source /w/src. Usage: publish.sh VERSION SERVER_ADDRESS
#
# Filter stanza (nftables on the proxy host):
#   direct  tcp/8443  deny_listed,  deny  [blocked]  (clients connect directly)
#   from-lb tcp/8444  allow_listed, allow [lbs]      (only the PROXY-sending LB)
# Proxy stanza (HAProxy):
#   listener direct  :8443 -> app
#   listener via-lb  :8444 accept_proxy, deny [clients-bad], allow [clients-ok] -> app
#   backend app: one server, SERVER_ADDRESS
set -euo pipefail
version=$1 server=$2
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
list clients-bad "203.0.113.0/24"
expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
cat >"$src/config.json" <<JSON
{
  "schema_version": 1, "version": $version, "environment": "proxy-it", "expires": "$expires",
  "filter": {
    "policies": [
      { "name": "direct", "ports": { "tcp": [8443] }, "mode": "deny_listed", "deny": ["blocked"] },
      { "name": "from-lb", "ports": { "tcp": [8444] }, "mode": "allow_listed", "allow": ["lbs"] }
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
        "allow": ["clients-ok"], "deny": ["clients-bad"] }
    ],
    "backends": [
      { "name": "app", "servers": [ { "name": "s1", "address": "$server" } ],
        "health_check": { "interval": "1s", "fall": 2, "rise": 1 } }
    ],
    "timeouts": { "connect": "2s", "client": "30s", "server": "30s" }
  }
}
JSON
/w/nfsync validate --environment proxy-it "$src/config.json" >/dev/null
/w/nfsync sign --key /w/key.pem "$src/config.json" >/dev/null
