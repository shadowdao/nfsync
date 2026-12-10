# Proxy mode

Proxy mode (`mode: "proxy"`) is for services that cannot run the nfsync agent themselves: managed
databases, appliances, legacy hosts, anything you can't install software on. A small fleet of
**proxy hosts** sits in front of them. On each proxy host, the agent filters clients with nftables
exactly as in filter mode, and the **built-in proxy** (`nfsync proxy`, same binary) forwards TCP
connections as described by the manifest's `proxy` stanza. If the protected system can run the
agent, use filter mode on it instead: it's simpler and has one less hop.

Design: [spec section 14](../nfsync-spec.md#14-proxy-mode-option-2-later), decisions D18 and D27,
and the [built-in proxy design note](design/builtin-proxy.md). Deploying on AWS (NLB, Auto Scaling
group, sizing, costs): [aws-nlb-proxy.md](aws-nlb-proxy.md).

Since 0.3.0 proxy mode no longer uses HAProxy. The agent settings `proxy.haproxy_bin`,
`proxy.config_dir` and `proxy.reload_command` (and their flags and environment variables) are
rejected. Manifests need no change.

## Topology

```
                        ┌───────────────── proxy host (ASG) ───────────────────┐
 clients ──► NLB ──────►│ nftables (table inet nfsync) ──► nfsync proxy        │──► backends
             (TCP,      │   filter policies on the           :443, :5432, ...  │    (cannot run
          client IP     │   listener ports                   :9181 /healthz    │     the agent)
          preserved)    │ nfsync run (mode proxy)  ── config.json ──►          │
                        │   :9180 (loopback)       ◄── status.json ──          │
                        └──────────────────────────────────────────────────────┘
```

- **NLB → ASG of proxy hosts → backends.** Proxy hosts are interchangeable and keep nothing that
  matters: the last-known-good bundle in `state_dir` (local disk or tmpfs). A new host fetches the
  manifest, applies nftables, hands the proxy its config, and only then passes the load balancer's
  health check.
- **Client IP preservation.** An NLB with client IP preservation (the default for instance targets)
  delivers packets with the client's real source address, so the proxy host's nftables policies on
  the listener ports filter real clients, with all of nfsync's guarantees: per-packet evaluation,
  revocation of established connections, fail-closed staleness handling.
- **When something rewrites the source address** (an ALB, a CDN, an NLB with IP targets and
  preservation off, another proxy), nftables only sees the load balancer's addresses. If that hop can
  send the [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt), set
  `accept_proxy: true` on the listener and give it `allow`/`deny` lists: the proxy then filters on the
  client address in the PROXY header, with revocation and staleness handling like nftables (see
  [Source filtering](#source-filtering)). Restrict the listener port to the load balancer's addresses
  with a filter policy.
- **Backends that need the client address** get it with `send_proxy_v2: true` on the backend (the
  backend must accept PROXY protocol v2 on that port).

## Two processes

| | Agent | Proxy |
|---|---|---|
| Command | `nfsync run` | `nfsync proxy` |
| Unit | `nfsync.service` (with the `proxy.conf` drop-in) | `nfsync-proxy.service` |
| Runs as | root with only `CAP_NET_ADMIN` | user `nfsync-proxy` with only `CAP_NET_BIND_SERVICE` |
| Does | fetch, verify, validate, nftables, hand over the proxy config | accept clients, evaluate listener lists, forward to backends |
| Writes | `/run/nfsync/proxy/config.json`, `freshness.json` | `/run/nfsync-proxy/status.json` |
| Endpoint | `127.0.0.1:9180`: `/healthz`, `/status`, `/metrics` | `--listen` (default `127.0.0.1:9181`): `/healthz`, `/status`, `/metrics` |

The agent is still the only component that fetches and verifies manifests. After it has applied
nftables, it writes the proxy stanza (with defaults filled in), the contents of every list a listener
uses and the local proxy settings to `config.json` in the handoff directory. The proxy notices the
new file, applies it in place without a restart, and acknowledges it in `status.json`. The agent
waits up to `proxy.check_timeout` for that acknowledgement.

The units are deliberately independent (no `Requires=`, `BindsTo=` or `PartOf=`):

- **Agent restarts, upgrades and crashes do not affect proxied connections.** The proxy keeps
  serving its last config. An agent restart hands over byte-identical `config.json`, which changes
  nothing.
- **After a reboot the proxy serves nothing until the agent hands over a config.** The handoff
  directory is on tmpfs (`/run`), so it is empty after boot. The proxy starts, binds no listeners and
  answers `503` on `/healthz` until the agent of this boot has enforced nftables and written
  `config.json`. It never serves a config from a previous boot.
- **The proxy can start before or after the agent.** If the agent hands over a config while the proxy
  is not running, it keeps the file in place (no rollback) and reports "proxy not running"; the proxy
  applies the file when it starts.

## Install

The [proxy AMI](../packaging/packer/README.md) does all of this. On another host (any systemd
distribution with nftables; systemd 247 or later for the full sandbox, older versions ignore
`ProtectProc=` and `ProcSubset=` with a warning):

1. Install the `nfsync` binary as `/usr/bin/nfsync` and set up the agent as in filter mode
   (`nfsync-baseline.service`, `nfsync.service`, `/etc/nfsync/agent.json`).
2. Create the proxy's system user and group:

   ```sh
   install -D -m 0644 packaging/sysusers.d/nfsync-proxy.conf /usr/lib/sysusers.d/nfsync-proxy.conf
   systemd-sysusers /usr/lib/sysusers.d/nfsync-proxy.conf
   ```

3. Install the proxy unit and the agent's proxy drop-in:

   ```sh
   install -m 0644 packaging/systemd/nfsync-proxy.service /etc/systemd/system/
   install -D -m 0644 packaging/systemd/nfsync.service.d/proxy.conf \
       /etc/systemd/system/nfsync.service.d/proxy.conf
   systemctl daemon-reload
   ```

   The drop-in creates `/run/nfsync/proxy` (`root:nfsync-proxy`, mode `2750`) before the agent
   starts and makes it writable in the agent's sandbox. It is not a `RuntimeDirectory=` of
   `nfsync.service`, because that would be removed when the agent stops. The proxy unit's
   `RuntimeDirectory=` is `/run/nfsync-proxy` (mode `0755`, so the agent can read `status.json`). If
   you change `proxy.handoff_dir` or `proxy.status_dir`, change the drop-in and the proxy's
   `--handoff-dir`/`--status-dir` to match.
4. Configure the agent with `mode: "proxy"` (see [Agent settings](#agent-settings)) and, for a load
   balancer, the proxy's health endpoint (see
   [Load balancer health check](#load-balancer-health-check-and-the-safe-list)).
5. Enable and start everything:

   ```sh
   systemctl enable --now nfsync-baseline.service nfsync.service nfsync-proxy.service
   ```

The proxy needs no SELinux boolean: like the agent, it runs as `unconfined_service_t`.

### Proxy flags

`nfsync proxy` takes its process settings from flags or environment variables (a flag wins); set
them with a drop-in for `nfsync-proxy.service`, e.g.
`/etc/systemd/system/nfsync-proxy.service.d/listen.conf` with
`[Service]` / `Environment=NFSYNC_PROXY_LISTEN=0.0.0.0:9181`.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--listen` | `NFSYNC_PROXY_LISTEN` | `127.0.0.1:9181` | Address of the proxy's `/healthz`, `/status` and `/metrics`. |
| `--handoff-dir` | `NFSYNC_PROXY_HANDOFF_DIR` | `/run/nfsync/proxy` | Where the agent writes `config.json` (the agent's `proxy.handoff_dir`). |
| `--status-dir` | `NFSYNC_PROXY_STATUS_DIR` | `/run/nfsync-proxy` | Where the proxy writes `status.json` (the agent's `proxy.status_dir`). |
| `--log-format` | `NFSYNC_LOG_FORMAT` | `json` | `json` or `text`. |
| `--drain-timeout` | `NFSYNC_PROXY_DRAIN_TIMEOUT` | `120s` | On stop, and for listeners removed from the config: how long established connections may continue before they are closed. |
| `--stop-grace` | `NFSYNC_PROXY_STOP_GRACE` | `0s` | On stop: how long to keep accepting after `/healthz` turns `503`, so a load balancer can stop sending new connections first. The AMI sets `25s`. |
| `--upgrade-drain-timeout` | `NFSYNC_PROXY_UPGRADE_DRAIN_TIMEOUT` | `1h` | After a zero-downtime upgrade: how long the old process keeps its connections. |

The unit's `TimeoutStopSec=180s` covers stop grace plus drain timeout; raise it with the two
timeouts. The policy-related settings (connection limits, logging, revocation, fail-open) are agent
settings and reach the proxy through `config.json`.

### Load balancer health check and the safe list

Point the load balancer's health check at the **proxy's** `/healthz`. It returns `200` only once the
proxy serves a config that the agent of this boot handed over (so nftables is enforced) and every
listener of that config is bound: spec 14's "a node passes only after it applied its config". It
stays `200` while the config source is unreachable or the agent is stopped (healthy but stale), so a
source outage or an agent upgrade never makes the whole group fail its checks at once.

The proxy's endpoint accepts an optional PROXY protocol v1 or v2 header (its addresses are ignored),
so the same HTTP check works when the load balancer sends PROXY v2 to its targets (an AWS NLB target
group with `proxy_protocol_v2` sends the header on health checks too).

For a load balancer, listen on all addresses and allow the health checks in the safe list:

```json
{
  "safe_list": [
    { "name": "lb-health", "proto": "tcp", "ports": [9181], "sources": ["10.0.0.0/16"] }
  ]
}
```

with `NFSYNC_PROXY_LISTEN=0.0.0.0:9181` in a drop-in for `nfsync-proxy.service`. The safe list is
required: before the first manifest the host is in the baseline (drop everything but the safe list),
and the health check must still get its `503`. Use the VPC/subnet ranges the load balancer's health
checks come from. The endpoints have no authentication: `/status` shows listeners and backend
addresses. Keep the agent's `listen` on loopback (the default `127.0.0.1:9180`).

## Agent settings

The `proxy` block of the agent config is local only: a manifest decides what the proxy serves, never
where the files go or how much it logs.

| Setting | Env var / flag | Default | Description |
|---|---|---|---|
| `mode` | `NFSYNC_MODE` / `--mode` | `filter` | `proxy` enables the handoff to the built-in proxy. |
| `proxy.check_timeout` | `NFSYNC_PROXY_CHECK_TIMEOUT` / `--proxy-check-timeout` | `10s` | How long the agent waits for the proxy to acknowledge a new `config.json`. |
| `proxy.handoff_dir` | `NFSYNC_PROXY_HANDOFF_DIR` / `--proxy-handoff-dir` | `/run/nfsync/proxy` | Where the agent writes `config.json` and `freshness.json`. Must exist, be owned by root and not be writable by group or others (the drop-in creates it). |
| `proxy.status_dir` | `NFSYNC_PROXY_STATUS_DIR` / `--proxy-status-dir` | `/run/nfsync-proxy` | Where the proxy writes `status.json`. Must differ from `handoff_dir`. |
| `proxy.max_connections` | `NFSYNC_PROXY_MAX_CONNECTIONS` / `--proxy-max-connections` | `0` | Global limit on concurrent proxied connections. `0`: automatic, from the proxy's file descriptor limit: (`LimitNOFILE` − 512) ÷ 2, about 524,000 with the unit's `LimitNOFILE=1048576`. |
| `proxy.log_connections` | `NFSYNC_PROXY_LOG_CONNECTIONS` / `--proxy-log-connections` | `all` | `proxy_conn` events: `all`, `denied` (every verdict other than `allow`) or `none`. See [Events](#events). |
| `proxy.log_rate` | `NFSYNC_PROXY_LOG_RATE` / `--proxy-log-rate` | `1000` | Maximum connection events per second. |
| `revocation.methods` | `NFSYNC_REVOCATION_METHODS` / `--revocation-methods` | all, including `proxy` | Leaving out `proxy` (or `revocation.enabled: false`) forbids the proxy to close established connections, whatever the manifest says. |
| `allow_fail_open` | `NFSYNC_ALLOW_FAIL_OPEN` / `--allow-fail-open` | `false` | Also applies to listeners' `on_failure: "open"`. |

```json
{
  "environment": "prod",
  "mode": "proxy",
  "source": { "url": "s3://acme-nfsync/prod-proxy/" },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "..." } ] },
  "safe_list": [
    { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] },
    { "name": "lb-health", "proto": "tcp", "ports": [9181], "sources": ["10.0.0.0/16"] }
  ],
  "proxy": {
    "check_timeout": "10s",
    "log_connections": "all"
  }
}
```

## The `proxy` stanza

The manifest's `proxy` stanza sits next to `filter`, is hashed separately (`section_hashes.proxy` in
`/status`) and is covered by the same signature. Agents in filter mode ignore it (`/status` shows
`"proxy": {"ignored": true}`); agents in proxy mode reject a manifest **without** one, since it
would most likely be a manifest meant for other hosts.

```json
{
  "schema_version": 1, "version": 143, "environment": "prod-proxy", "expires": "2026-12-15T00:00:00Z",
  "filter": {
    "policies": [
      { "name": "db-clients", "ports": { "tcp": [5432] }, "mode": "allow_listed", "allow": ["app-subnets"] },
      { "name": "from-cdn", "ports": { "tcp": [8443] }, "mode": "allow_listed", "allow": ["cdn-nodes"] }
    ],
    "lists": {
      "app-subnets": { "ref": "lists/app-subnets.<sha256>.txt", "sha256": "<sha256>" },
      "cdn-nodes":   { "ref": "lists/cdn-nodes.<sha256>.txt",   "sha256": "<sha256>" },
      "partners":    { "ref": "lists/partners.<sha256>.txt",    "sha256": "<sha256>" },
      "abuse":       { "ref": "lists/abuse.<sha256>.txt",       "sha256": "<sha256>" }
    }
  },
  "proxy": {
    "listeners": [
      { "name": "postgres", "port": 5432, "backend": "db" },
      { "name": "partner-api", "port": 8443, "backend": "api", "accept_proxy": true,
        "allow": ["partners"], "deny": ["abuse"], "max_connections": 20000,
        "max_staleness": "6h", "on_failure": "closed_new" }
    ],
    "backends": [
      { "name": "db", "balance": "leastconn",
        "servers": [ { "name": "primary", "address": "db-1.internal.example:5432" } ] },
      { "name": "api", "send_proxy_v2": true,
        "health_check": { "interval": "2s", "fall": 3, "rise": 2 },
        "servers": [
          { "name": "api-1", "address": "10.0.1.10:443" },
          { "name": "api-2", "address": "[2001:db8::10]:443" }
        ] }
    ],
    "timeouts": { "connect": "5s", "client": "10m", "server": "10m", "proxy_header": "3s" },
    "resolve_interval": "30s"
  }
}
```

Agents before 0.3.0 reject the fields that are new in 0.3.0 (`max_connections`, `on_failure`,
`max_staleness`, `revocation`, `routes` and `per_client` on listeners, `mode: "udp"`, the servers'
`weight`, `backup` and `max_connections`, `slow_start`, the health check fields beyond `enabled`,
`interval`, `fall` and `rise`, `timeouts.proxy_header`, `queue`, `client_hello` and `udp`, and
`resolve_interval`), filter-mode agents included. Use them only once every agent that reads the manifest runs 0.3.0 or later.

### Listeners

| Field | Default | Description |
|---|---|---|
| `name` | required | Unique, `[a-z][a-z0-9_-]{0,31}`. Used in events, `/status` and metric labels. |
| `port` | required | Port, 1-65535. Two listeners of the same mode may share a port only on distinct addresses; a TCP and a UDP listener may share one. Ports below 1024: see [Ports below 1024](#ports-below-1024). |
| `address` | all IPv4 | Local IP to bind. `"::"` binds all IPv6 and IPv4 addresses. |
| `mode` | `tcp` | `tcp`: the proxy forwards the byte stream unchanged (TLS passes through). `udp`: see [UDP](#udp). `http` is rejected. |
| `backend` | required | A backend name from `backends`. On a listener with `routes`, the backend for connections no route matches; optional there (unmatched connections are then closed, `verdict: no_route`). |
| `routes` | none | Choose the backend by TLS server name: see [Routing by server name](#routing-by-server-name). TCP only. |
| `per_client` | none | Limits per client address: see [Per-client limits](#per-client-limits). |
| `accept_proxy` | `false` | Require a PROXY protocol header (v1 or v2) on every connection, complete within `timeouts.proxy_header`. Connections without a valid header are closed without a reply. |
| `allow`, `deny` | none | List names from `filter.lists`, enforced by the proxy on the client address. See [Source filtering](#source-filtering). |
| `max_connections` | `0` (unlimited) | Concurrent connections on this listener. At the limit the listener stops accepting until a connection ends; new connections wait in the kernel's accept queue. The global `proxy.max_connections` applies too. |
| `on_failure` | `closed` | What the listener does when its lists are older than `max_staleness`: `closed`, `closed_new` or `open`, as on filter policies. Only with `allow` or `deny`. |
| `max_staleness` | none | As on filter policies. Only with `allow` or `deny`. |
| `revocation` | `drop_established: true`, `max_kills: 5000` | As on filter policies, without `methods` (rejected: the proxy closes its own connections). Only with `allow` or `deny`. |

### Backends

| Field | Default | Description |
|---|---|---|
| `name` | required | Unique. |
| `servers` | required | At least one `{ "name": ..., "address": "host:port" }`, with optional `weight`, `backup` and `max_connections` (see [Weights, backups, queues and draining](#weights-backups-queues-and-draining)). `host` is an IP (IPv6 in brackets) or a DNS name. The proxy resolves names at load and every `resolve_interval`; a name that doesn't resolve marks that server down (with the error in `/status`), it does not reject the manifest. On a resolution failure the last good address is kept. |
| `balance` | `roundrobin` | `roundrobin` (smooth weighted), `leastconn` (fewest connections relative to weight) or `source` (weighted rendezvous hashing of the client address, so a server going down only moves its own clients). |
| `health_check` | TCP connect | See [Health checks](#health-checks). Required on backends of UDP listeners. |
| `send_proxy_v2` | `false` | Send a PROXY protocol v2 header with the client address to the servers. Health checks then send a v2 `LOCAL` header. On UDP backends every datagram carries one. |
| `slow_start` | none | After a server comes back up, ramp its share of new connections from about 5 % of its weight to all of it over this time. Not used with `source`. |

A backend serves either TCP or UDP listeners, not both. A connection goes to a server that is up,
resolved, not draining, with weight above 0 and below its `max_connections`; backup servers only
while no other server qualifies. A failed connect is retried, up to 3 attempts, each on a different
server while untried ones remain. If no server is eligible, the client connection is closed at once
(`verdict: no_server`); if every eligible server is full, it waits in the backend's queue.

### Health checks

| Field | Default | Description |
|---|---|---|
| `enabled` | `true` | `false`: servers are always up. |
| `interval`, `fall`, `rise` | `2s`, `3`, `2` | A new server starts up; until it has passed one check, a single failed check marks it down. |
| `type` | `tcp` | `tcp`: connect, then optionally `send` and `expect`. `http`: a `GET` request, passing on the expected status. `udp`: send a datagram, pass on a reply (UDP backends only; an ICMP port unreachable fails at once). |
| `port` | the server's | Check this port instead, for example a separate health port. |
| `send`, `send_hex` | none | Bytes written after connecting (`tcp`) or sent (`udp`, required there): text, or hex for binary payloads. At most 1024 bytes. |
| `expect`, `expect_hex` | none | Must occur in what the server sends back within the check's time (the shorter of `interval` and `timeouts.connect`); with `send` unset on `tcp`, a banner check. At most 256 bytes. |
| `http` | `path: "/"` | `path`, `host` (default: the server's host) and `expect_status` (default: any 200-399). |
| `tls` | `false` | Run a `tcp` or `http` check over TLS. Certificates are not verified: the check tests liveness, not identity. |

```json
{ "name": "api", "health_check": { "type": "http", "port": 8080, "http": { "path": "/healthz", "expect_status": [200] } }, "servers": [ ... ] }
{ "name": "redis", "health_check": { "send": "PING\r\n", "expect": "+PONG" }, "servers": [ ... ] }
{ "name": "dns", "health_check": { "type": "udp", "send_hex": "<a DNS query>", "interval": "5s" }, "servers": [ ... ] }
```

### Weights, backups, queues and draining

| Server field | Default | Description |
|---|---|---|
| `weight` | `1` | Share of new connections relative to the other servers, 0-256. `0` sends the server no new connections (a drain written into the manifest). |
| `backup` | `false` | Receives connections only while no other server of the backend is available. |
| `max_connections` | `0` (unlimited) | Concurrent connections (UDP: flows) on this server. |

When every eligible server is at its `max_connections`, a TCP connection waits in the backend's
queue, first come first served, for up to `timeouts.queue`; a connection that ends hands its slot
to the first one waiting. A queue that times out closes the client connection (`verdict:
no_server`, `reason: queue_timeout`). A UDP flow does not wait: its datagram is dropped. Use
`max_connections` to protect a server, and to keep the proxy below about 10,000 concurrent
connections to one server address (see [sizing](aws-nlb-proxy.md#sizing): above that, finding a
free source port costs the kernel more and more CPU).

To take a server out of rotation for maintenance without a manifest change:

```
nfsync proxy server drain api api-1    # no new connections; existing ones continue
nfsync proxy server ready api api-1    # back in rotation
```

The commands talk to the running proxy through `/run/nfsync-proxy/control.sock` (root or the
`nfsync-proxy` user). A drain survives `systemctl reload` but not a restart; `/status` shows it
(`draining`). For a drain that lasts, set `weight: 0` in the manifest.

### Timeouts and resolution

| Field | Default | Description |
|---|---|---|
| `timeouts.connect` | `5s` | Per connect attempt to a server (including writing the PROXY v2 header). |
| `timeouts.client` | `10m` | Inactivity on the client side. |
| `timeouts.server` | `10m` | Inactivity on the server side. |
| `timeouts.proxy_header` | `3s` | Absolute deadline from accept for the complete PROXY header (`accept_proxy` listeners). Trickling bytes does not extend it. |
| `timeouts.queue` | `5s` | How long a connection waits for a server below its `max_connections`. |
| `timeouts.client_hello` | `5s` | Deadline for the TLS ClientHello on listeners with `routes`, after the PROXY header. When it passes, the connection goes to the default backend with whatever arrived (protocols where the server speaks first). |
| `timeouts.udp` | `30s` | A UDP flow ends after this long without a datagram in either direction. |
| `resolve_interval` | `30s` | How often backend DNS names are re-resolved (minimum `1s`). An address change applies to new connections. |

Long-lived idle connections (databases) may need larger `client`/`server` values; a load balancer's
own idle timeout (350 s on an AWS NLB) may be shorter still.

### Routing by server name

A listener with `routes` reads the client's TLS ClientHello, without terminating TLS, and picks the
backend by its server name (SNI). The first route that matches wins; `*.example.com` matches any
name below `example.com` (not `example.com` itself); case is ignored. Connections without a server
name, that are not TLS, or that send nothing within `timeouts.client_hello` go to the listener's
`backend`. The server receives the ClientHello and everything after it unchanged, after the PROXY
header if the backend sends one.

```json
{ "name": "tls", "port": 443, "backend": "web",
  "routes": [
    { "sni": ["api.example.com"], "backend": "api" },
    { "sni": ["*.internal.example.com", "admin.example.com"], "backend": "admin" }
  ] }
```

### Per-client limits

```json
{ "name": "api", "port": 443, "backend": "api", "accept_proxy": true,
  "per_client": { "max_connections": 50, "max_rate": 100, "rate_period": "10s" } }
```

`max_connections` bounds a client's concurrent connections, `max_rate` its new connections per
`rate_period` (default `10s`, 1s-1h; a sliding window, so a client that keeps trying faster than
the limit is let through at the limit's pace). A client is an IPv4 address, or an IPv6 /64 (one
host usually holds a whole /64). On `accept_proxy` listeners the address is the one in the PROXY
header. Connections over a limit are closed after accept (`verdict: limited`, `reason:
per_client_connections` or `per_client_rate`). Each listener tracks up to about a million clients;
beyond that, new clients are not limited (a flood of spoofed or distinct sources cannot lock out
legitimate clients through the table) until idle ones are forgotten. On UDP listeners the limits
count flows.

## Source filtering

**By default nftables filters clients**, with the filter stanza's policies on the listener ports.
This is the normal and recommended setup: a listener port should be covered by a policy, and
`nfsync validate`/`build` warn when it isn't (with `default_inbound: drop`, the default, no client
could reach such a listener except safe-list sources). A port shared by a listener and a policy is
exactly what you want: the policy is what filters the listener's clients.

**With `accept_proxy: true`** the kernel sees the upstream load balancer's address, not the client's,
so nftables cannot filter clients on that port; its policy should only admit the load balancer (as
`from-cdn` does above), because anything that can connect directly can forge a header. The
listener's `allow` and `deny` lists are then enforced by the proxy on the source address from the
PROXY header:

1. a client in any `deny` list is rejected;
2. if the listener has `allow` lists, a client in none of them is rejected;
3. everything else is forwarded.

A rejected client's connection is closed right after the header, before any backend connection is
opened. A PROXY `LOCAL` header (an NLB's own health check on the traffic port) is evaluated with the
TCP peer address. `allow`/`deny` also work without `accept_proxy`; the proxy then filters on the TCP
peer address, in addition to nftables. `accept_proxy` without any list is valid but gives a
validation warning: nothing filters those clients.

The lists are the same `filter.lists` entries the policies use. The agent hands them over in
`config.json` with their entries' expiry times, and the proxy drops expired entries itself. Filtering
by the proxy follows the nftables rules:

- **Revocation.** When a list changes, established connections whose client was allowed and is now
  denied are closed (the client gets a reset). This follows the listener's `revocation`
  (`drop_established`, `max_kills`: above it nothing is closed and the skip is logged) and the agent's
  local `revocation.methods` (must include `proxy`). Nothing is revoked by the first config after the
  proxy starts or by a rollback restore.
- **Staleness.** With `max_staleness`, a listener whose lists are older than that goes to its
  `on_failure` state: `closed` refuses new connections and closes established ones (subject to
  `max_kills`), `closed_new` refuses new connections only, `open` ignores the lists (only if the agent
  has `allow_fail_open: true`, otherwise the manifest is rejected). Staleness counts from the same
  reference as the agent's (last source contact). The agent writes it to `freshness.json` on every
  pass, so it **keeps counting while the agent is stopped**: a long agent outage leads such listeners
  into their `on_failure` state. Without `max_staleness`, nothing changes.

## Failure behaviour

| Situation | What happens |
|---|---|
| New manifest fails signature, hash, schema or stanza validation | Rejected by the agent before any change. Neither nftables nor the proxy changes. |
| The proxy rejects the handoff (failed validation, insecure handoff directory, a listener port it cannot bind) | The proxy keeps serving its previous config. The agent sees `rejected` and **rolls back the nftables change of the same manifest** with the rollback machinery: the previous ruleset and the previous `config.json` are restored, the manifest is not persisted, `rollbacks`/`last_rollback` record it, and the manifest is not tried again until a different one is published (or the agent restarts). |
| The proxy does not acknowledge within `check_timeout`, but its heartbeat is alive | Treated as rejected (rollback). |
| The proxy is not running (no `status.json`, or a heartbeat older than 10 s) | nftables applied, `config.json` written, **no rollback**. The agent's `/status` shows `proxy.applied: false` and why, the agent's `/healthz` is `503`. The proxy applies the file when it starts. |
| The rollback timer reverts a structural nftables change | The previous `config.json` is restored too. No revocation on a restore; closed connections are not resurrected. |
| Config source unreachable | Both keep last-known-good; healthy but stale. Listeners with `max_staleness` reach `on_failure` like policies. |
| Agent stopped or restarting | The proxy keeps serving its last config and its connections. Lists still expire, DNS and health checks continue, staleness keeps counting. |
| Proxy crash | Every proxied connection on the host is lost. systemd restarts it after 1 s; it serves `config.json` again (still in `/run`). `/healthz` is `503` in between. |
| Reboot | `/run` is empty. `nfsync apply-baseline` restores nftables last-known-good early; the proxy binds nothing until `nfsync run` hands over a config. |
| All servers of a backend down or unresolved | New connections closed at once (`verdict: no_server`). The proxy's `/healthz` stays `200`. |
| Connection limit reached | The listener stops accepting; connections wait in the kernel's accept queue. |
| Missing, invalid or late PROXY header | Connection closed without a reply; counted and logged (rate-limited). |
| Handoff directory or file not owned by root, or writable by group or others | The proxy refuses to read it, keeps its config and reports the error (and the agent sees a rejection). |

Why both are rolled back together rather than keeping the new nftables rules with the old proxy
config: the two stanzas are reviewed and signed as one change (a new listener and the policy that
opens its port; lists shared by both), and enforcing half of it is a state nobody reviewed. A proxy
problem never makes the agent fall back to the baseline.

## Health, status and metrics

There are two endpoints. The proxy's (`:9181`) keeps working while the agent is down, which is when
the data path needs watching most; scrape both.

### Proxy (`nfsync proxy`, `--listen`)

`GET /healthz`: `200 ok` when the proxy serves a config from the agent and every listener of it is
bound. Otherwise `503` with the reason (`no config from the agent yet`, `listener <name> not bound`,
`stopping`). Staleness and backends that are down do not make it unhealthy.

`GET /status`:

```json
{
  "version": "0.3.0",
  "pid": 1234,
  "started_at": "2026-12-09T10:00:00Z",
  "healthy": true,
  "config": { "hash": "3f1a…", "manifest_version": 143, "applied_at": "2026-12-09T10:00:02Z" },
  "last_handoff": { "hash": "3f1a…", "result": "applied" },
  "listeners": [
    { "name": "partner-api", "address": "0.0.0.0", "port": 8443, "backend": "api",
      "accept_proxy": true, "proxy_filtering": true, "state": "enforcing", "active_connections": 12 }
  ],
  "backends": [
    { "name": "api", "balance": "roundrobin", "servers": [
      { "name": "api-1", "address": "10.0.1.10:443", "resolved": "10.0.1.10:443", "health_check": true,
        "up": true, "eligible": true, "active_connections": 12 } ] }
  ],
  "active_connections": 12
}
```

`reason` explains `healthy: false`; `last_handoff.error` is set when the last `config.json` was
rejected (the previous config stays in `config`); listener `state` is `enforcing`, `failed_closed`,
`failed_closed_new` or `failed_open`; servers carry `last_error` (health check) and `dns_error`.

`GET /metrics` (Prometheus text format):

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `nfsync_proxy_connections_total` | counter | `listener`, `verdict` | Finished client connections (`allow`, `deny`, `bad_header`, `no_server`, `no_route`, `limited`, `connect_failed`, `fail_closed`). |
| `nfsync_proxy_active_connections` | gauge | `listener` | Open client connections. |
| `nfsync_proxy_bytes_total` | counter | `listener`, `direction` | Bytes forwarded; `in` is client to server. |
| `nfsync_proxy_connection_duration_seconds` | histogram | `listener` | Duration of allowed connections. |
| `nfsync_proxy_backend_connect_seconds` | histogram | `backend` | Time to connect to a server. |
| `nfsync_proxy_backend_connect_errors_total` | counter | `backend`, `server`, `reason` | Failed connect attempts (`refused`, `timeout`, `unreachable`, `header_write`, `other`). |
| `nfsync_proxy_server_up` | gauge | `backend`, `server` | 1 when the server gets new connections (up and resolved). |
| `nfsync_proxy_health_checks_total` | counter | `backend`, `server`, `result` | Health checks (`ok`, `fail`). |
| `nfsync_proxy_dns_errors_total` | counter | `backend`, `server` | Failed resolutions. |
| `nfsync_proxy_header_errors_total` | counter | `listener`, `reason` | Missing or invalid PROXY headers (`timeout`, `eof`, `bad_signature`, `bad_v1`, `bad_version`, `bad_command`, `bad_family`, `too_long`, `bad_tlv`, `crc_mismatch`, `other`). |
| `nfsync_proxy_listener_state` | gauge | `listener`, `state` | 1 for the listener's current state. |
| `nfsync_proxy_revoked_connections_total` | counter | `listener` | Established connections closed because the client became denied. |
| `nfsync_proxy_revocation_skipped_total` | counter | `listener` | Revocations not carried out because they exceeded `max_kills`. |
| `nfsync_proxy_limit_reached_total` | counter | `listener`, `scope` | Times a listener stopped accepting at a limit (`listener` or `global`). |
| `nfsync_proxy_config_info` | gauge | `manifest_version`, `hash` | The served config. |
| `nfsync_proxy_config_applied_timestamp_seconds` | gauge | | When it was applied. |
| `nfsync_proxy_events_suppressed_total` | counter | | Events dropped by the rate limits. |
| `nfsync_proxy_panics_total` | counter | | Panics recovered in connection handlers (each closes one connection; report them). |
| `nfsync_proxy_build_info`, `nfsync_proxy_start_time_seconds` | gauge | `version`, `goversion` | Process information. |

Labels carry listener, backend and server names only, never client addresses.

### Agent (`nfsync run`, `listen`)

The agent's `/healthz` in proxy mode is `200` only when the config is enforced **and** the proxy has
acknowledged the `config.json` handed over for it. While the proxy has not (not running, still
starting), it is `503` with the header `X-Nfsync-Unhealthy: not-applied`; the agent's own rollback
self-check ignores that case, so a stopped proxy never rolls back nftables. For a load balancer, use
the proxy's `/healthz` instead.

`/status` has a `proxy` object:

| Field | Meaning |
|---|---|
| `enabled` | `true` in mode `proxy`. (In filter mode, `"ignored": true` when the manifest has a proxy stanza.) |
| `applied` | The proxy has acknowledged the current `config.json`. |
| `config_version`, `section_sha256` | Manifest version and proxy stanza hash last handed over. |
| `config_hash`, `handoff_path` | sha256 of the `config.json` bytes, and its path. |
| `applied_at` | When the proxy acknowledged it. |
| `listeners` | `name`, `port`, `address`, `backend`, `accept_proxy`, `proxy_filtering` (the proxy enforces lists). |
| `last_handoff`, `last_handoff_result` | When `config.json` was last written, and `applied`, `rejected` or `not_running`. |
| `last_error`, `last_error_at` | Last proxy failure; kept until a different config is acknowledged. |
| `process` | From the proxy's `status.json`: `running`, `reason` (why not), `pid`, `version`, `heartbeat_age_seconds`. |

| Metric | Type | Meaning |
|---|---|---|
| `nfsync_proxy_applied` | gauge | 1 when the proxy has acknowledged the config handed over. |
| `nfsync_proxy_config_version` | gauge | Manifest version of that config (absent until acknowledged). |
| `nfsync_proxy_listeners` | gauge | Listeners in the config handed over. |
| `nfsync_proxy_handoff_total{result}` | counter | `config.json` writes, by `applied`, `rejected`, `not_running`. |
| `nfsync_proxy_last_handoff_timestamp_seconds` | gauge | Last `config.json` write. |
| `nfsync_proxy_last_error_timestamp_seconds` | gauge | When `proxy.last_error` was recorded. |

`nfsync render --config <agent.json> --proxy <config.json>` prints the `config.json` the agent would hand over for a
manifest, and `nfsync diff` lists changed listeners, backends, timeouts and `resolve_interval`.

## Events

The proxy logs JSON lines to the journal (`journalctl -u nfsync-proxy`), with the same conventions
as the agent's [events](agent-config.md#logs): an `event` field with a stable name, snake_case keys.

`proxy_conn` is one event per connection, at close for allowed connections and at refusal for the
rest:

```json
{"time":"2026-12-09T10:15:02.113Z","level":"INFO","msg":"connection closed","event":"proxy_conn",
 "listener":"partner-api","client":"198.51.100.7:51544","peer":"10.20.0.5:31744",
 "proxy_header":"v2","aws_vpce":"vpce-0abc","verdict":"allow","backend":"api","server":"api-1",
 "server_addr":"10.0.1.10:443","connect_ms":1.8,"bytes_in":5120,"bytes_out":880213,
 "duration_ms":61234,"close":"client_fin","manifest_version":143}
```

`client` is the PROXY source or the TCP peer; `peer` is the TCP peer (the load balancer with
`accept_proxy`). `proxy_header` is `v1`, `v2`, `local` or `none`. `reason` is set for refusals
(`deny:<list>`, `not_in_allow`, `stale_closed`, a PROXY header error reason, the connect error) and
is `failed_open` for connections let through by a failed-open listener. `bytes_in` (client to
server), `bytes_out`, `duration_ms` and `close` (`client_fin`, `server_fin`, `client_rst`,
`server_rst`, `idle_timeout`, `revoked`, `drain`, `error`) are only on allowed connections. See the
[event catalogue](agent-config.md#proxy-events) for every proxy event and its fields.

`proxy.log_connections` selects `all` (default), `denied` or `none`. Events are rate-limited:
`proxy.log_rate` per second for all connection events, and 10 per second (burst 50) per listener for
refusals. Dropped events are counted in `nfsync_proxy_events_suppressed_total` and summarised every
10 s in a `proxy_suppressed` event. Metrics are never sampled.

## Upgrades

**The agent** upgrades as in filter mode. Restarting it does not touch the proxy or its connections.

**The proxy**: after the package, the AMI or a copy has replaced `/usr/bin/nfsync`:

```sh
systemctl reload nfsync-proxy      # zero downtime
```

`systemctl reload` runs `nfsync proxy reload --pid $MAINPID --timeout 60s`. The running process
starts the new binary and passes it the listening sockets (the data listeners and `:9181`), so the
ports never close and no connection waiting to be accepted is lost. The new process loads
`config.json`, becomes the unit's main process and starts accepting; the old one stops accepting and
drains its established connections for up to `--upgrade-drain-timeout` (default `1h`), then closes
the rest. Established connections never move between processes. If the new process fails (exits,
cannot load the config, is not ready within 30 s), the old one keeps serving and `systemctl reload`
fails.

`systemctl restart nfsync-proxy` is the drained alternative, and the fallback when a reload fails:
`/healthz` turns `503`, the proxy keeps accepting for `--stop-grace`, closes its listeners, drains for
up to `--drain-timeout` (default `120s`) and exits; the new process binds again. The ports are closed
for a moment, so behind a load balancer set `--stop-grace` to at least the time it needs to mark the
host unhealthy (the AMI sets `25s`). A second `SIGTERM` skips the drain.

Config changes never need either: the proxy applies a new `config.json` in place. Unchanged listeners
keep their sockets; new connections see the new lists, backends and timeouts; existing connections
keep their server (unless revoked). A removed listener's connections are drained for
`--drain-timeout`.

## Ports below 1024

The manifest decides the listener ports, so `nfsync-proxy.service` keeps `CAP_NET_BIND_SERVICE` by
default (it allows binding ports below 1024 and nothing else). Without it, publishing a listener on
port 443 fails to bind, and the agent rolls the manifest back. If every listener uses a high port,
drop the capability with a drop-in:

```ini
# /etc/systemd/system/nfsync-proxy.service.d/no-bind-service.conf
[Service]
AmbientCapabilities=
CapabilityBoundingSet=
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Proxy `/healthz` says `no config from the agent yet` | Is `nfsync.service` running and configured (`nfsync status`)? Does `/run/nfsync/proxy/config.json` exist? Is the agent in `mode: "proxy"` with a manifest that has a proxy stanza? |
| Agent `/healthz` 503, `/status` `proxy.process.running: false` | `systemctl status nfsync-proxy`; `proxy.process.reason` says why (no `status.json`, stale heartbeat). Check `proxy.status_dir` matches the proxy's `--status-dir`. |
| Manifests rolled back with a proxy error | `proxy.last_error` in the agent's `/status`, `last_handoff.error` in the proxy's `/status`, and `proxy_config` events in `journalctl -u nfsync-proxy`. A listener that cannot bind: the port is in use, or below 1024 without `CAP_NET_BIND_SERVICE`. |
| `handoff dir` errors | `/run/nfsync/proxy` and every parent must be owned by root and not writable by group or others; it should be `root:nfsync-proxy` mode `2750`, as the drop-in creates it. |
| Clients are refused | `proxy_conn` events with `verdict` and `reason`; `nfsync_proxy_connections_total` by verdict. `bad_header` on an `accept_proxy` listener: the upstream sends no or a late PROXY header (`nfsync_proxy_header_errors_total{reason}`). |
| `no_server` | Every server of the backend is down or unresolved: `backends[].servers[]` in the proxy's `/status` (`up`, `resolved`, `last_error`, `dns_error`). |
| Listener `state` not `enforcing` | Its lists are older than `max_staleness`: the source is unreachable or the agent is stopped. Check the agent's `stale_seconds`. |
| Connections hang at connect time | A connection limit: `nfsync_proxy_limit_reached_total`, `proxy_limit` events. |
| `systemctl reload nfsync-proxy` fails | `proxy_upgrade` events: the old process keeps serving. Fix the cause or use `systemctl restart`. |

## UDP

A listener with `"mode": "udp"` forwards datagrams:

```json
{ "listeners": [ { "name": "dns", "port": 53, "mode": "udp", "backend": "dns", "allow": ["clients"] } ],
  "backends": [ { "name": "dns", "health_check": { "type": "udp", "send_hex": "<a DNS query>" },
                  "servers": [ { "name": "ns1", "address": "10.0.2.10:53" }, { "name": "ns2", "address": "10.0.2.11:53" } ] } ] }
```

- **Flows.** Each client address and port is a flow, with its own socket to one server, chosen like
  a TCP connection's (balancing, weights, `max_connections`). Replies from that server go back to
  the client from the listener's address. A flow ends after `timeouts.udp` (default 30s) without
  datagrams either way; a client's next datagram may then go to another server. An ICMP "port
  unreachable" from the server ends the flow at once.
- **Filtering and limits.** `allow`/`deny`, staleness and revocation work as on TCP listeners,
  per flow (revocation ends a denied client's flows). `max_connections`, the global limit and
  `per_client` count flows. A datagram that cannot get a flow (denied, at a limit, no server) is
  dropped, as the network would, and counted and logged like a refused connection.
- **What the servers see.** The proxy's address, not the client's: UDP has no PROXY header from
  load balancers, and the proxy does not spoof sources. With `send_proxy_v2` every datagram to a
  server starts with a PROXY v2 header (transport DGRAM); only servers that expect it can use that.
- **Not available:** `accept_proxy` and `routes`. A backend serves either UDP or TCP listeners, and
  needs an explicit `health_check` (a `udp` check, a `tcp` or `http` check on some port, or
  `enabled: false`), since the default TCP connect check would test a different service.
- **Throughput.** One event loop serves each UDP listener, so a listener uses at most one CPU;
  spread heavy UDP traffic over several listeners. Every datagram costs two system calls each way.
- **Upgrades.** `systemctl reload` hands the UDP socket over like TCP listeners. The old process
  keeps delivering replies for its flows until they go idle, while new datagrams, also from
  existing clients, start flows in the new process.

Behind an NLB, a UDP target group preserves the client address, so nftables on the proxy host
filters UDP clients with the filter policies (`ports.udp`), as for TCP listeners without
`accept_proxy`. Where the backends can run the agent, an NLB UDP listener straight to them, with
filter mode there, needs no proxy at all and remains the cheapest option.
