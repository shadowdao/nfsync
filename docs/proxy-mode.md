# Proxy mode

> **Deprecated HAProxy integration.** HAProxy will be replaced by a proxy built into nfsync
> (`nfsync proxy`) in 0.3.0; see the [design note](design/builtin-proxy.md). The manifest's `proxy`
> stanza stays compatible. This page describes the current HAProxy-based implementation.

Proxy mode (`mode: "proxy"`) is for services that cannot run the nfsync agent themselves: managed
databases, appliances, legacy hosts, anything you can't install software on. A small fleet of
**proxy hosts** runs nfsync plus HAProxy in front of them. nfsync filters the clients with nftables,
exactly as in filter mode, and also renders, validates and reloads HAProxy from the same signed
manifest. If the protected system can run the agent, use filter mode on it instead: it's simpler and
has one less hop.

Design notes: [spec section 14](../nfsync-spec.md#14-proxy-mode-option-2-later) and decision D18.
Deploying on AWS (NLB, Auto Scaling group, sizing, costs): [aws-nlb-proxy.md](aws-nlb-proxy.md).

## Topology

```
                        ┌──────────── proxy host (ASG) ─────────────┐
 clients ──► NLB ──────►│ nftables (table inet nfsync)  ──►  HAProxy │──► backends
             (TCP,      │   filter policies on the          :443     │    (cannot run
          client IP     │   listener ports                  :8443    │     the agent)
          preserved)    │ nfsync run (mode proxy)                    │
                        └────────────────────────────────────────────┘
```

- **NLB → ASG of proxy hosts → backends.** Proxy hosts are interchangeable and keep nothing that
  matters: the last-known-good bundle in `state_dir` (local disk or tmpfs) and the rendered HAProxy
  files. A new host fetches the manifest, applies it, and only then passes the load balancer's health
  check.
- **Client IP preservation.** An NLB with client IP preservation (the default for instance targets)
  delivers packets with the client's real source address, so the proxy host's nftables policies on
  the listener ports filter real clients, with all of nfsync's guarantees: per-packet evaluation,
  revocation of established connections, fail-closed staleness handling.
- **When something rewrites the source address** (an ALB, a CDN, an NLB with IP targets and
  preservation off, another proxy), nftables only sees the load balancer's addresses. If that hop can
  send the [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt), set
  `accept_proxy: true` on the listener and give it `allow`/`deny` lists: HAProxy then filters on the
  client address in the PROXY header (see [Source filtering](#source-filtering)). Restrict the
  listener port to the load balancer's addresses with a filter policy.
- **Backends that need the client address** get it with `send_proxy_v2: true` on the backend (the
  backend must accept PROXY protocol v2 on that port).

### Load balancer health check and the safe list

Point the load balancer's health check at the agent's `/healthz`. It returns `200` only once the
host enforces a config **and** HAProxy serves one (spec 14: a node passes only after it applied its
config), and stays `200` while the config source is unreachable (healthy but stale), so a source
outage never makes the whole group fail its checks at once.

`/healthz` listens on `127.0.0.1:9180` by default. For a load balancer:

```json
{
  "listen": "0.0.0.0:9180",
  "safe_list": [
    { "name": "lb-health", "proto": "tcp", "ports": [9180], "sources": ["10.0.0.0/16"] }
  ]
}
```

The safe list is required: before the first manifest the host is in the baseline (drop everything
but the safe list), and the health check must still get its `503`. Use the VPC/subnet ranges the
load balancer's health checks come from.

Health checking the listener port itself (TCP) also works, but then a host counts as healthy as soon
as HAProxy listens, possibly with a config from a previous boot, and the check traffic needs a filter
or safe-list rule on that port.

## Setting up a proxy host

1. Install HAProxy **2.4 or newer** (the rendered config uses `default-path config`). Debian 12+,
   Ubuntu 22.04+, AlmaLinux/Rocky 9 and Amazon Linux 2023 ship a recent enough version.
2. Point HAProxy at the file nfsync maintains, `<config_dir>/current/haproxy.cfg`
   (`/etc/haproxy/nfsync/current/haproxy.cfg` by default). With the distribution's systemd unit, the
   shipped drop-in is enough:

   ```sh
   install -D -m 0644 packaging/systemd/haproxy.service.d/nfsync.conf \
       /etc/systemd/system/haproxy.service.d/nfsync.conf
   ```

   It sets `CONFIG=/etc/haproxy/nfsync/current/haproxy.cfg`, which the Debian/Ubuntu,
   RHEL-family and Amazon Linux 2023 units read; with other units, override `ExecStart`. The
   Amazon Linux 2023 unit also loads `/etc/haproxy/conf.d` (`-f $CFGDIR`): keep that directory
   empty, or files there are merged into nfsync's config.
   Enable HAProxy; until nfsync has written a config it fails to start, which is fine: the reload
   command (`systemctl reload-or-restart haproxy`) starts it on the first apply.

   **If HAProxy is already running** (Debian and Ubuntu start it with the stock config when the
   package is installed), stop it after `systemctl daemon-reload`:
   `systemctl stop haproxy`. A reload never switches to the new `CONFIG`: HAProxy's master process
   re-executes with the arguments it was started with, so it would keep serving
   `/etc/haproxy/haproxy.cfg`. nfsync detects this (its listeners don't accept connections after
   the reload), rolls back and reports the error, but proxy mode stays unhealthy until HAProxy is
   restarted.
3. Configure the agent with `mode: "proxy"` (below), the load balancer health-check safe-list entry,
   and run `nfsync-baseline.service` + `nfsync.service` as in filter mode, plus the proxy drop-in:

   ```sh
   install -D -m 0644 packaging/systemd/nfsync.service.d/proxy.conf \
       /etc/systemd/system/nfsync.service.d/proxy.conf
   systemctl daemon-reload
   systemctl stop haproxy     # if it is running with the stock config (see step 2)
   ```

   `nfsync.service` is sandboxed for filter mode (`ProtectSystem=strict`); the drop-in creates
   `/etc/haproxy/nfsync` and makes it writable. If you change `proxy.config_dir`, change the
   drop-in's two paths too. Nothing else is needed for the default reload command: `systemctl`
   from the sandboxed service (root, only `CAP_NET_ADMIN`) can reload HAProxy. Tested on Amazon
   Linux 2023, Ubuntu 22.04 and 24.04, Debian 12 and 13, and Rocky Linux 9. `haproxy -c` and a custom
   `reload_command` inherit the sandbox (read-only file system except `state_dir` and
   `config_dir`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute=yes`, no other
   capabilities): a command that needs more must go through systemd or get a drop-in that loosens
   exactly that, and files HAProxy's config refers to must be readable by root without
   `CAP_DAC_OVERRIDE`. If HAProxy's own unit is enabled before nfsync has written a config, its
   restart loop can hit systemd's start limit and nfsync's first reload fails until the next pass;
   add `ConditionPathExists=<config_dir>/current/haproxy.cfg` to `haproxy.service` (as the AMI does,
   `packaging/packer/files/haproxy-ami.conf`) to avoid it.
4. **SELinux** (enforcing by default on the RHEL family): the `haproxy_t` policy only lets HAProxy
   connect to a few known ports, so backends on other ports fail with "General socket error
   (Permission denied)" in HAProxy's health checks. Allow it with
   `setsebool -P haproxy_connect_any 1`.

### Local settings

| Setting | Env var / flag | Default | Description |
|---|---|---|---|
| `mode` | `NFSYNC_MODE` / `--mode` | `filter` | `proxy` enables the HAProxy applier. |
| `proxy.haproxy_bin` | `NFSYNC_PROXY_HAPROXY_BIN` / `--proxy-haproxy-bin` | `haproxy` | Used for `haproxy -c -f` before anything changes. |
| `proxy.config_dir` | `NFSYNC_PROXY_CONFIG_DIR` / `--proxy-config-dir` | `/etc/haproxy/nfsync` | Directory nfsync owns (see [Files](#files)). It and every parent must be owned by root and not writable by group or others, or nothing is applied (see [Security](#security)). |
| `proxy.reload_command` | `NFSYNC_PROXY_RELOAD_COMMAND` / `--proxy-reload-command` (JSON array or words) | `["systemctl", "reload-or-restart", "haproxy"]` | Run without a shell after a new config is in place. It gets `NFSYNC_PROXY_CONFIG=<config_dir>/current/haproxy.cfg` and the agent's environment without source credentials (`CONSUL_HTTP_TOKEN`, `CONSUL_HTTP_AUTH`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_SECURITY_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`). |
| `proxy.check_timeout` | `NFSYNC_PROXY_CHECK_TIMEOUT` / `--proxy-check-timeout` | `10s` | Limit for `haproxy -c`, for each reload command, and for the listener check after a reload. |

Reload command alternatives:

- **systemd** (default): `reload-or-restart` rather than `reload`, so the first apply also starts
  HAProxy when it could not start at boot (no config yet).
- **Master CLI** (HAProxy 2.7+, started with `-S /run/haproxy-master.sock`): `["/bin/sh", "-c",
  "echo reload | socat /run/haproxy-master.sock - | grep -q Success=1"]`. This one reports whether
  the new config actually loaded.
- **Signal**: `["/bin/sh", "-c", "kill -USR2 $(cat /run/haproxy.pid)"]` to the master process of
  `haproxy -W` (master-worker mode), which is what the systemd unit's `ExecReload` does.

```json
{
  "environment": "prod",
  "mode": "proxy",
  "source": { "url": "s3://acme-nfsync/prod-proxy/" },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "..." } ] },
  "listen": "0.0.0.0:9180",
  "safe_list": [
    { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] },
    { "name": "lb-health", "proto": "tcp", "ports": [9180], "sources": ["10.0.0.0/16"] }
  ],
  "proxy": {
    "config_dir": "/etc/haproxy/nfsync",
    "reload_command": ["systemctl", "reload-or-restart", "haproxy"],
    "check_timeout": "10s"
  }
}
```

The `proxy` settings are local only. A manifest can say what HAProxy serves, never where its files
go or which command runs.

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
        "allow": ["partners"], "deny": ["abuse"] }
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
    "timeouts": { "connect": "5s", "client": "10m", "server": "10m" }
  }
}
```

### Listeners

| Field | Default | Description |
|---|---|---|
| `name` | required | Unique, `[a-z][a-z0-9_-]{0,31}`; the HAProxy frontend name. |
| `port` | required | TCP port, 1-65535. Two listeners may share a port only on distinct addresses. |
| `address` | all IPv4 | Local IP to bind. `"::"` binds all IPv6 and IPv4 addresses. |
| `mode` | `tcp` | Only `tcp`: HAProxy forwards the byte stream (TLS passes through). `http` and `udp` are rejected with an explanation (see [UDP](#udp)). |
| `backend` | required | A backend name from `backends`. |
| `accept_proxy` | `false` | Require a PROXY protocol header (v1 or v2) on every connection. Connections without one are never forwarded. |
| `allow`, `deny` | none | List names from `filter.lists`, enforced by HAProxy on the client address. See below. |

### Backends

| Field | Default | Description |
|---|---|---|
| `name` | required | Unique; the HAProxy backend name. |
| `servers` | required | At least one `{ "name": ..., "address": "host:port" }`. `host` is an IP (IPv6 in brackets) or a DNS name, which HAProxy resolves when it loads the config: a name that doesn't resolve makes `haproxy -c` fail and the manifest is rejected. |
| `balance` | `roundrobin` | `roundrobin`, `leastconn` or `source`. |
| `health_check` | on | TCP connect checks: `enabled` (default `true`), `interval` (`2s`), `fall` (`3`), `rise` (`2`). |
| `send_proxy_v2` | `false` | Send a PROXY protocol v2 header to the servers (health checks too). |

`timeouts`: `connect` (`5s`) bounds connection attempts to a server; `client` and `server` (`10m`
each) are inactivity timeouts. Long-lived idle connections (databases) may need larger values.

## Source filtering

**By default nftables filters clients**, with the filter stanza's policies on the listener ports.
This is the normal and recommended setup: a listener port should be covered by a policy, and
`nfsync validate`/`build` warn when it isn't (with `default_inbound: drop`, the default, no client
could reach such a listener except safe-list sources). A port shared by a listener and a policy is
exactly what you want: the policy is what filters the listener's clients.

**With `accept_proxy: true`** the kernel sees the upstream load balancer's address, not the client's,
so nftables cannot filter clients on that port; its policy should only admit the load balancer (as
`from-cdn` does above). The listener's `allow` and `deny` lists are then enforced by HAProxy on the
address from the PROXY header:

1. a client in any `deny` list is rejected;
2. if the listener has `allow` lists, a client in none of them is rejected;
3. everything else is forwarded.

The lists are the same `filter.lists` entries the policies use, written as HAProxy pattern files
(`lists/<name>.acl`, one prefix per line, entries already expired left out) and matched with `src
-f`. The rules are `tcp-request session reject` rules: HAProxy evaluates `tcp-request connection`
rules before it has read the PROXY header, so they would see the load balancer's address. A rejected
client's connection is closed before HAProxy connects to a backend.

`allow`/`deny` also work without `accept_proxy`; HAProxy then filters on the TCP peer address, in
addition to nftables. That is rarely useful. `accept_proxy` without any list is valid but logs a
warning: nothing filters those clients.

Differences from nftables filtering: HAProxy filtering applies to new connections only (a list change
reloads HAProxy, and connections already established through the old workers continue), there is no
revocation, `max_staleness`/`on_failure` do not apply to listeners, and a listener with only empty
allow lists is rejected like an empty `allow_listed` policy.

## What the agent does

On every pass, after the nftables ruleset is rendered and validated:

1. **Render** `haproxy.cfg` and the ACL files from the proxy stanza. The output contains no version or
   timestamp, so a manifest that changes nothing for HAProxy renders byte-identically and is a no-op
   (no validation, no reload).
2. **Validate** a staged copy with `haproxy -c -f`. If it fails, the manifest is rejected before
   anything changes (nftables included); the error is in `last_error` and `proxy.last_error`.
3. **Apply nftables** (as in filter mode).
4. **Swap** the `current` symlink to the new config directory (atomic `rename(2)`), run the
   **reload command**, then **check every listener** accepts a TCP connection (on the bind address,
   or loopback for wildcard binds) within `check_timeout`.

### Files

```
/etc/haproxy/nfsync/
  current -> cfg-<hash>          the live config (HAProxy runs with -f current/haproxy.cfg)
  cfg-<hash>/haproxy.cfg
  cfg-<hash>/lists/<name>.acl
  cfg-<previous hash>/           kept for rollback; older ones are removed
```

The rendered config sets `default-path config`, so the relative ACL paths resolve next to the
`haproxy.cfg` that was loaded. Do not edit these files: the next apply replaces them (a changed
`current` link is put back on the next pass).

### Security

- **`config_dir` must be writable only by root.** nfsync runs `haproxy -c` on these files as root,
  and HAProxy loads them as root: whoever can write the directory, or swap it through a writable
  parent, can make root run a config of their choosing (`lua-load`, `external-check command`).
  Before writing anything, nfsync checks that `config_dir` and every parent (and every symlink on
  the way) are owned by root and not writable by group or others; a world-writable parent is
  accepted only with the sticky bit (like `/tmp`). Otherwise the proxy config is not applied and
  the error is in `proxy.last_error`. `install -d -m 0755 /etc/haproxy/nfsync` (as in the systemd
  drop-in) is what it expects.
- The files are world-readable (`0644`, directories `0755`), so HAProxy can read them after it drops
  privileges. The ACL files list the addresses a listener allows or denies; if local users must
  not see them, put `config_dir` under a parent that only root and the `haproxy` group can enter
  (e.g. `chgrp haproxy /etc/haproxy && chmod 0750 /etc/haproxy`).
- Manifest strings never reach `haproxy.cfg` unchecked: names must match `^[a-z][a-z0-9_-]{0,31}$`,
  addresses are parsed as IP addresses or DNS names, and the renderer re-checks all of them, so a
  manifest cannot add HAProxy directives. Commands (`haproxy_bin`, `reload_command`) come only from
  the local agent config.

## Failure behaviour

| Situation | What happens |
|---|---|
| `haproxy -c` fails (syntax, unresolvable server name) | Manifest rejected before any change; nftables and HAProxy keep the previous config. Retried on the next pass (e.g. once DNS works). |
| Reload command fails, or a listener does not accept connections after the reload | The previous HAProxy config is put back and reloaded, **and the nftables change of the same manifest is rolled back** with the rollback machinery: the previous ruleset is re-applied, the manifest is not persisted, `rollbacks`/`last_rollback` record it, and the manifest is not tried again until a different one is published (or the agent restarts). |
| The rollback timer reverts a structural nftables change | The previous HAProxy config is restored too. |
| First apply fails after the swap | The failed config is removed (`current` is deleted); there is nothing to restore. `/healthz` stays `503`. |
| Config source unreachable | Both keep running last-known-good; healthy but stale. |
| Agent restart | Last-known-good is loaded; it renders the same files as are in place, so HAProxy is not touched (no reload), and `/healthz` is `200` right away. |
| Reboot | `nfsync apply-baseline` (early boot) restores the **nftables** last-known-good only and **leaves HAProxy alone**: HAProxy starts from the files of the last apply, which are still in `config_dir`. `nfsync run` then re-applies the proxy config if it differs (e.g. `config_dir` on tmpfs). |
| Proxy config can't be applied from last-known-good at boot (e.g. backend DNS not ready) | The nftables ruleset is applied anyway (never the baseline because of a proxy problem); `/healthz` stays `503` and the proxy is retried on every pass. |
| Baseline (never configured) | nftables baseline; HAProxy is not touched (it may still run a config from an earlier life of the host, but the baseline drops its clients). |

Why both are rolled back together rather than keeping the new nftables rules with the old HAProxy
config: the two stanzas are reviewed and signed as one change (a new listener and the policy that
opens its port; lists shared by both), and enforcing half of it is a state nobody reviewed.

Reload caveat: with `systemctl reload` or a signal, the reload command returns before HAProxy has
loaded the new config, and a master process that fails to load it keeps the old workers. `haproxy -c`
beforehand catches config errors; the listener check catches listeners that are not up; the master
CLI reload (above) is the only variant that reports the load result itself.

## Status and metrics

`/status` has a `proxy` object: `enabled`, `applied`, `config_version` (the manifest version whose
proxy stanza HAProxy serves), `section_sha256`, `config_hash`, `config_path`, `applied_at`,
`listeners` (with `accept_proxy` and `haproxy_filtering`), `last_reload` / `last_reload_result`, and
`last_error` / `last_error_at` (kept until a different config is applied).

| Metric | Type | Meaning |
|---|---|---|
| `nfsync_proxy_applied` | gauge | 1 when HAProxy serves a config rendered by the agent. |
| `nfsync_proxy_config_version` | gauge | Manifest version of that config (absent until applied). |
| `nfsync_proxy_listeners` | gauge | Listeners in the applied config. |
| `nfsync_proxy_reload_total{result="success"\|"error"}` | counter | Reload command runs. |
| `nfsync_proxy_last_reload_timestamp_seconds` | gauge | Last reload command run. |
| `nfsync_proxy_last_error_timestamp_seconds` | gauge | When `proxy.last_error` was recorded. |

`nfsync render --proxy <config.json>` prints the `haproxy.cfg` and ACL files a manifest renders to,
and `nfsync diff` lists changed listeners, backends and timeouts.

## UDP

nfsync does not proxy UDP, and listeners with `mode: "udp"` are rejected. Instead, in order of
preference (spec 14):

1. **Load balancer UDP listener straight to the hosts.** An NLB UDP listener (client IP preserved)
   targets the backend hosts directly, bypassing the proxy hosts. Where the backends can run the
   agent, filter mode filters UDP like TCP (policy `ports.udp`); where they can't, UDP filtering has
   to come from their own firewall or security groups (or from option 2).
2. **nftables DNAT load balancing on the proxy hosts** (possible future option): `dnat to numgen
   inc mod N map { ... }` or `jhash` for affinity, with the reconciler removing dead backends. The
   filter policies then filter UDP clients before DNAT, as they already do for Docker-published
   ports. Not implemented.
3. **A userspace UDP proxy** (for example nginx `stream`) managed outside nfsync, when neither works.
   Envoy is not worth adding just for UDP.
