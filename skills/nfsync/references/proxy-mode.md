# Proxy mode

## Contents

- [When and how it works](#when-and-how-it-works)
- [Agent settings](#agent-settings)
- [The proxy stanza](#the-proxy-stanza)
- [Listeners](#listeners)
- [Backends, servers, health checks](#backends-servers-health-checks)
- [Timeouts](#timeouts)
- [Source filtering on listeners](#source-filtering-on-listeners)
- [Complete proxy-mode project](#complete-proxy-mode-project)
- [AWS NLB](#aws-nlb)
- [Operating the proxy](#operating-the-proxy)

## When and how it works

For services that can't run the agent. On each proxy host: `nfsync run` (agent, `mode: "proxy"`,
root with `CAP_NET_ADMIN`) applies nftables, then writes the proxy stanza + listener lists to
`/run/nfsync/proxy/config.json`; `nfsync proxy` (`nfsync-proxy.service`, user `nfsync-proxy`,
`CAP_NET_BIND_SERVICE` only) applies it in place and acknowledges. A config the proxy rejects (e.g. a
port it can't bind) rolls back the nftables change of the same manifest too.

- Proxy `/healthz` (default `127.0.0.1:9181`; set `NFSYNC_PROXY_LISTEN=0.0.0.0:9181` in a drop-in
  for a load balancer) is 200 only when it serves a config the agent handed over **in this boot** and
  every listener is bound. Point LB health checks there, not at the agent.
- After a reboot the proxy binds nothing until the agent hands over a config.
- Agent restarts don't touch proxied connections; a proxy crash drops them (restart after 1 s).
- Limits: TCP byte streams and UDP datagrams only; no HTTP mode, no TLS termination; servers see the
  proxy's address unless they accept PROXY v2.
- Proxy-mode agents reject manifests without a `proxy` stanza; give proxy hosts their own
  `environment` and source prefix.

## Agent settings

| Setting | Default | Notes |
|---|---|---|
| `mode` | `filter` | `proxy`. |
| `proxy.check_timeout` | `10s` | Wait for the proxy's acknowledgement; none from a running proxy = rollback. |
| `proxy.handoff_dir` | `/run/nfsync/proxy` | Created by the `proxy.conf` drop-in (`root:nfsync-proxy` `2750`). |
| `proxy.status_dir` | `/run/nfsync-proxy` | Must differ from `handoff_dir`. |
| `proxy.max_connections` | `0` (auto: (`LimitNOFILE` − 512) ÷ 2 ≈ 524,000) | Global limit. |
| `proxy.log_connections` | `all` | `all`, `denied`, `none` (`proxy_conn` events). |
| `proxy.log_rate` | `1000` | Events per second. |
| `revocation.methods` | includes `proxy` | Drop `proxy` to forbid the proxy closing connections. |
| `allow_fail_open` | `false` | Also gates listeners' `on_failure: "open"`. |

Proxy process flags (drop-in for `nfsync-proxy.service`): `--listen` / `NFSYNC_PROXY_LISTEN`
(`127.0.0.1:9181`), `--drain-timeout` (`120s`), `--stop-grace` (`0s`; AMI `25s`),
`--upgrade-drain-timeout` (`1h`), `--handoff-dir`, `--status-dir`, `--log-format` (`json`). Keep
stop grace + drain timeout below the unit's `TimeoutStopSec=180s`.

Template: `templates/agent/agent-proxy.json`.

## The proxy stanza

`proxy` sits next to the policies in the project file (copied unchanged into the manifest):
`listeners`, `backends`, `timeouts`, `resolve_interval`. Fields new in **0.3.0** — listener
`max_connections`, `on_failure`, `max_staleness`, `revocation`, `routes`, `per_client`,
`mode: "udp"`; server `weight`, `backup`, `max_connections`; backend `slow_start`; health check
fields beyond `enabled`/`interval`/`fall`/`rise`; `timeouts.proxy_header`, `queue`,
`client_hello`, `udp`; `resolve_interval` — are rejected by agents older than 0.3.0 (filter-mode
agents included). Publish them only once every agent reading that manifest runs ≥ 0.3.0.

## Listeners

| Field | Default | Notes |
|---|---|---|
| `name` | required | `[a-z][a-z0-9_-]{0,31}`. |
| `port` | required | 1–65535; TCP and UDP listeners may share a port. |
| `address` | all IPv4 | `"::"` = all IPv6 and IPv4. |
| `mode` | `tcp` | `udp` for datagrams; `http` rejected. |
| `backend` | required | Optional with `routes` (unmatched → closed, `verdict: no_route`). |
| `routes` | none | `[{ "sni": ["api.example.com", "*.internal.example.com"], "backend": "api" }]`; first match wins; TCP only. |
| `per_client` | none | `{ "max_connections": 50, "max_rate": 100, "rate_period": "10s" }`; client = IPv4 address or IPv6 /64. |
| `accept_proxy` | `false` | Require PROXY v1/v2 header within `timeouts.proxy_header`. TCP only. |
| `allow`, `deny` | none | `filter.lists` names enforced by the proxy on the client address. |
| `max_connections` | `0` (unlimited) | At the limit the listener stops accepting (kernel accept queue). |
| `on_failure`, `max_staleness`, `revocation` | `closed`, none, `drop_established: true`, `max_kills: 5000` | Only with `allow`/`deny`; `revocation.methods` rejected. |

## Backends, servers, health checks

| Backend field | Default | Notes |
|---|---|---|
| `servers` | required | `{ "name", "address": "host:port" }` (IPv6 in brackets, DNS names re-resolved every `resolve_interval`), optional `weight` (1, 0–256; 0 = drained), `backup`, `max_connections`. |
| `balance` | `roundrobin` | `leastconn`, `source` (rendezvous hash of client address). |
| `health_check` | TCP connect, `2s`/fall `3`/rise `2` | `type` `tcp` (optional `send`/`send_hex`, `expect`/`expect_hex`), `http` (`http.path`, `host`, `expect_status`), `udp` (UDP backends; `send`/`send_hex` required); `port`, `tls`, `enabled: false`. Required on UDP backends. |
| `send_proxy_v2` | `false` | PROXY v2 to servers (health checks send `LOCAL`); UDP: every datagram. |
| `slow_start` | none | Ramp a recovered server from ~5% of its weight. Not with `source`. |

A backend serves TCP or UDP listeners, not both. Failed connects are retried up to 3 times on
different servers. No eligible server → client closed at once (`no_server`). All eligible servers at
`max_connections` → wait in the backend queue up to `timeouts.queue` (UDP: datagram dropped).
Keep below ~10,000 concurrent connections per server address (source-port exhaustion).

## Timeouts

| Field | Default |
|---|---|
| `timeouts.connect` | `5s` |
| `timeouts.client`, `timeouts.server` | `10m` (inactivity) |
| `timeouts.proxy_header` | `3s` |
| `timeouts.queue` | `5s` |
| `timeouts.client_hello` | `5s` (listeners with `routes`) |
| `timeouts.udp` | `30s` (flow idle) |
| `resolve_interval` | `30s` (min `1s`) |

## Source filtering on listeners

- Default and recommended: **nftables filters clients** with a filter policy on the listener port
  (build/validate warn when a listener port has no policy: with `default_inbound: drop` only
  safe-list sources could reach it).
- `accept_proxy: true`: the kernel sees the load balancer, so the policy on that port must admit
  **only the load balancer's addresses** (anyone who can connect can forge a header), and the
  listener's `allow`/`deny` are enforced on the header address: deny first, then allow, else forward.
  `accept_proxy` without lists is a warning (nothing filters the clients).
- List changes revoke established proxied connections of newly denied clients (listener
  `revocation`; agent methods must include `proxy`). Staleness keeps counting while the agent is
  stopped.

## Complete proxy-mode project

Option B (PROXY v2 from the NLB), TLS passthrough with SNI routing, a UDP DNS listener:

<!-- nfsync-check: project -->
```json
{
  "environment": "prod-proxy",
  "expires_in": "168h",
  "policies": [
    { "name": "tls-from-nlb", "ports": { "tcp": [443] }, "mode": "allow_listed", "allow": ["nlb-subnets"] },
    { "name": "dns-clients", "ports": { "udp": [53] }, "mode": "allow_listed", "allow": ["clients"] }
  ],
  "lists": {
    "nlb-subnets": { "file": "lists/nlb-subnets.txt" },
    "clients":     { "file": "lists/clients.txt" },
    "partners":    { "file": "lists/partners.txt" },
    "abuse":       { "file": "lists/abuse.txt" }
  },
  "proxy": {
    "listeners": [
      { "name": "tls", "port": 443, "backend": "web", "accept_proxy": true,
        "allow": ["partners"], "deny": ["abuse"], "max_staleness": "24h", "on_failure": "closed_new",
        "max_connections": 20000,
        "per_client": { "max_connections": 50, "max_rate": 100, "rate_period": "10s" },
        "routes": [ { "sni": ["api.example.com"], "backend": "api" } ] },
      { "name": "dns", "port": 53, "mode": "udp", "backend": "dns" }
    ],
    "backends": [
      { "name": "web", "balance": "leastconn", "slow_start": "30s",
        "health_check": { "type": "http", "port": 8080, "http": { "path": "/healthz", "expect_status": [200] } },
        "servers": [
          { "name": "web-1", "address": "10.0.1.10:443", "weight": 2, "max_connections": 5000 },
          { "name": "web-2", "address": "10.0.1.11:443", "max_connections": 5000 },
          { "name": "web-dr", "address": "10.0.9.10:443", "backup": true }
        ] },
      { "name": "api", "send_proxy_v2": true,
        "servers": [ { "name": "api-1", "address": "api-1.internal.example:443" } ] },
      { "name": "dns", "health_check": { "type": "udp", "send_hex": "0001010000010000000000000000020001", "interval": "5s" },
        "servers": [ { "name": "ns1", "address": "10.0.3.10:53" }, { "name": "ns2", "address": "10.0.3.11:53" } ] }
    ],
    "timeouts": { "connect": "5s", "client": "10m", "server": "10m", "proxy_header": "3s", "queue": "5s" },
    "resolve_interval": "30s"
  }
}
```

`send_hex` above is a DNS query for the root's NS records; use one your servers answer.

The simpler option A starting point (client IP preserved, nftables filters, PostgreSQL to a DNS
name) is `templates/proxy-project/`. Preview what the proxy will get:
`nfsync render --config agent.json --proxy release/config.json`.

## AWS NLB

From docs/aws-nlb-proxy.md. Use the repo's AMI (`packer build -var nfsync_version=0.3.0
packaging/packer`) and Terraform module (`deploy/terraform/modules/nfsync-proxy`; example in
`deploy/terraform/examples/basic`); `terraform output -raw agent_config_json` is the agents' config
for `build`/`publish --agent-config`.

| Choice | Recommendation |
|---|---|
| Client IP | **Option A** (module `client_ip_mode = "preserve"`): instance targets, same VPC. **Option B** (`proxy_protocol_v2`): IP targets w/o preservation, TGW/peering, second LB. |
| Health check | HTTP `/healthz` on **9181**, success `200`, interval 10 s, healthy/unhealthy 2/2 (module defaults). Never a TCP check (passes on a host with no config). |
| Safe list | `nlb-health`: tcp 9181 from the NLB subnets (module adds it). No SSH: Session Manager. |
| NLB subnets | Dedicated /28 per AZ, so "the NLB's subnets" is exact (option B policy list). |
| Security groups | NLB SG (create the NLB **with** one); host SG admits listener ports + 9181 from the NLB SG. |
| Idle timeout | NLB 350 s default (TCP listener 60–6000 s; TLS listener fixed 350 s). Raise it with `timeouts.client`/`server` for idle DB connections, or use client keepalives. |
| Hairpinning | With preservation, a target calling its own NLB fails; avoid or use option B. |
| Stop grace | AMI `25s` > interval × unhealthy threshold (20 s); change together. |
| Upgrades | New AMI + instance refresh (`min_healthy_percentage = 100`, `max_healthy_percentage = 200`); on a host `systemctl reload nfsync-proxy` (zero downtime). |
| Costs | Graviton, no NAT (S3 gateway endpoint), no public IPs, cross-zone off, no Spot for long-lived connections, Savings Plan after the load test. Small 2-AZ `t4g.small` setup ≈ $53/month (docs example). |

A bad manifest never removes healthy hosts from the NLB: existing hosts keep last-known-good; new
hosts stay 503 and an instance refresh stalls. Keep `expires` well ahead.

## Operating the proxy

```sh
curl -s http://127.0.0.1:9181/status | jq '.healthy, .config, .listeners, .backends'
nfsync proxy server drain api api-1      # no new connections; survives reload, not restart
nfsync proxy server ready api api-1
systemctl reload nfsync-proxy            # zero-downtime binary upgrade
journalctl -u nfsync-proxy               # proxy_conn, proxy_config, proxy_limit, proxy_server_state ...
```

Proxy metrics (on 9181): `nfsync_proxy_connections_total{listener,verdict}`,
`nfsync_proxy_active_connections`, `nfsync_proxy_server_up`, `nfsync_proxy_listener_state`,
`nfsync_proxy_limit_reached_total`, `nfsync_proxy_header_errors_total{reason}`,
`nfsync_proxy_revoked_connections_total`. Sizing: [planning-and-recommendations.md](planning-and-recommendations.md#proxy-host-sizing).
