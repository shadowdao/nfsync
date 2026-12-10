# Agent configuration reference

The agent's local configuration is trusted and never changed by the remote config. It is read from
three layers, highest precedence first:

1. **Command-line flags** (`nfsync run --source-url ...`)
2. **Environment variables** (`NFSYNC_*`; an empty variable counts as unset)
3. **The config file**, default `/etc/nfsync/agent.json` (`--config` to change; strict JSON, unknown
   fields are errors)

A higher layer overrides single values. The **safe list is merged** across layers instead (entries
from every layer apply; the same name with different content is an error), and `public_keys` given in
a layer replaces the lower layers' keys.

Validate a config without starting the agent: `nfsync render --baseline --config agent.json` prints
the baseline ruleset or the configuration errors. The JSON Schema is `nfsync schema --agent`
(also in `schema/agent-v1.json`).

## Full example

```json
{
  "environment": "prod",
  "source": {
    "type": "s3",
    "url": "s3://acme-nfsync/prod/",
    "region": "eu-west-1",
    "timeout": "30s"
  },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": {
    "public_keys": [
      { "key_id": "prod-2026", "public_key": "q9Rk...base64...=" },
      { "key_id": "prod-2027", "public_key": "Zx1c...base64...=" }
    ]
  },
  "safe_list": [
    { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8", "2001:db8:100::/48"] },
    { "name": "lb-health", "proto": "tcp", "ports": [8080, "9100-9110"], "sources": ["10.0.0.0/16"] },
    { "name": "bastion", "sources": ["10.0.5.10"] }
  ],
  "default_inbound": "drop",
  "allow_fail_open": false,
  "state_dir": "/var/lib/nfsync",
  "table_name": "nfsync",
  "listen": "127.0.0.1:9180",
  "drift_check_interval": "30s",
  "allowlist_shrink_percent": 50,
  "rollback": {
    "window": "30s",
    "check_interval": "5s",
    "command": ["/usr/bin/curl", "-fsS", "--max-time", "3", "http://127.0.0.1:8080/health"]
  },
  "revocation": {
    "enabled": true,
    "methods": ["rules", "conntrack", "sockets"],
    "max_conntrack_percent": 20
  }
}
```

## Settings

| Setting | Env var / flag | Default | Description |
|---|---|---|---|
| `environment` | `NFSYNC_ENVIRONMENT` / `--environment` | **required** | Must equal the manifest's `environment`. |
| `source.*` | see the [source guides](sources/README.md) | **required** | Where to fetch the config. `source.type` is `file`, `http`, `s3` or `consul` (inferred from `source.url`). |
| `source.consul.token_file`, `.ca_file`, `.datacenter` | `NFSYNC_SOURCE_CONSUL_TOKEN_FILE`, `NFSYNC_SOURCE_CONSUL_CA_FILE`, `NFSYNC_SOURCE_CONSUL_DATACENTER` / `--source-consul-token-file`, `--source-consul-ca-file`, `--source-consul-datacenter` | see [consul.md](sources/consul.md#acl-token) | `consul` sources only. The ACL token is never in this file: it comes from `token_file`, else `CONSUL_HTTP_TOKEN_FILE`, else `CONSUL_HTTP_TOKEN`. See [consul.md](sources/consul.md#configuration). |
| `trigger.type` | `NFSYNC_TRIGGER_TYPE` | `pull` | `pull`: reconcile on a timer. `static`: once at start (keeps serving `/status` and repairing drift). `watch`: reconcile as soon as the manifest changes, using Consul blocking queries, plus every `interval`; only valid with a `consul` source (any other source type is a config error). See [consul.md](sources/consul.md#watch-trigger). |
| `trigger.interval` | `NFSYNC_TRIGGER_INTERVAL` | `60s` (`5m` for `watch`) | Time between passes. For `watch`: the longest time between two full reconciles, which also bounds the blocking query's wait (at most `10m`). |
| `trigger.jitter_percent` | `NFSYNC_TRIGGER_JITTER_PERCENT` | `20` | Randomize each interval by ± this percent, so a fleet doesn't hit the source in lockstep. Not used by `watch`. |
| `signing.public_keys` | `NFSYNC_PUBLIC_KEYS` (`id:base64,...`) / `--public-key id:base64` | **required** | Trusted ed25519 keys. List several to rotate keys without downtime. Weak (small-order) keys such as 32 zero bytes are refused: anyone could sign for them. |
| `safe_list` | `NFSYNC_SAFE_LIST` / `--safe-list` | none | Permanent guardrails, see below. |
| `default_inbound` | `NFSYNC_DEFAULT_INBOUND` / `--default-inbound` | `drop` | Traffic to the host that matches no safe-list entry, policy or established flow: `drop` or `accept`. |
| `allow_fail_open` | `NFSYNC_ALLOW_FAIL_OPEN` | `false` | If `false`, a manifest asking for `on_failure: "open"` is rejected. |
| `state_dir` | `NFSYNC_STATE_DIR` / `--state-dir` | `/var/lib/nfsync` | Last-known-good bundle and list cache (created `0700`). It, its parents and any symlinks on the way must be owned by root (or the agent's user) and not writable by group or others (parents may be sticky, like `/tmp`); otherwise the agent refuses to start (D23). |
| `table_name` | `NFSYNC_TABLE_NAME` / `--table-name` | `nfsync` | The one nftables table (`inet` family) the agent owns. |
| `listen` | `NFSYNC_LISTEN` / `--listen` | `127.0.0.1:9180` | Address for `/healthz`, `/status` and `/metrics`. These endpoints have no authentication: `/status` shows the enforced policies, list sizes and source errors. Bind to a non-loopback address only when the port is reachable from trusted networks alone (e.g. a load balancer's health checks; restrict it with the safe list and security groups). The agent logs a warning when it is not loopback. |
| `drift_check_interval` | `NFSYNC_DRIFT_CHECK_INTERVAL` | `30s` | How often to check the kernel table is still intact, and re-apply if not. Anything that runs `nft flush ruleset` (a restart of `nftables.service`) leaves the host unfiltered until then; see [operations.md](operations.md#drift-repair-and-nftablesservice). |
| `allowlist_shrink_percent` | `NFSYNC_ALLOWLIST_SHRINK_PERCENT` | `50` | Reject a config whose allow list shrinks by more than this percent vs. the last applied one **and** by at least 10 entries (small lists routinely change by large percentages). `0` disables. Emptying an allow list is always rejected. |
| `force_version` | `NFSYNC_FORCE_VERSION` | `false` | Allow applying a lower `version` than the last applied one (emergency rollback), or the same `version` with different content. |
| `rollback.window` | `NFSYNC_ROLLBACK_WINDOW` | `30s` | How long to self-check after a structural change before keeping it; `0s` disables the rollback timer. See [Rollback timer](#rollback-timer). |
| `rollback.check_interval` | `NFSYNC_ROLLBACK_CHECK_INTERVAL` | `5s` | Time between self-checks within the window. |
| `rollback.command` | `NFSYNC_ROLLBACK_COMMAND` (JSON array, or space-separated words) | none | Extra check: argv list run without a shell; exit status `0` means healthy. |
| `rollback.command_timeout` | `NFSYNC_ROLLBACK_COMMAND_TIMEOUT` | `10s` | Limit for each run of `rollback.command` (and of the `/healthz` self-request). |
| `rollback.on_list_changes` | `NFSYNC_ROLLBACK_ON_LIST_CHANGES` | `false` | Also self-check (and roll back) changes that only touch list contents. See [Rollback timer](#rollback-timer). |
| `revocation.enabled` | `NFSYNC_REVOCATION_ENABLED` | `true` | Kill established flows of newly blocked sources (conntrack entries, sockets). `false` leaves only the rules. See [Revocation](#revocation). |
| `revocation.methods` | `NFSYNC_REVOCATION_METHODS` (comma-separated) | `["rules","conntrack","sockets","proxy"]` | Local allow-list of revocation methods. A manifest can narrow it per policy, never widen it. `proxy`: the built-in proxy may close established connections of clients a listener's lists newly deny ([proxy mode](proxy-mode.md#source-filtering)). |
| `revocation.max_conntrack_percent` | `NFSYNC_REVOCATION_MAX_CONNTRACK_PERCENT` | `20` | Skip the kill for a policy whose flows to kill exceed this share of the conntrack table (never limits fewer than 100 flows); `0` disables this limit. |
| `mode` | `NFSYNC_MODE` / `--mode` | `filter` | `filter`: nftables only. `proxy`: nftables plus the built-in proxy (`nfsync-proxy.service`), driven by the manifest's `proxy` stanza; see [proxy mode](proxy-mode.md). |
| `proxy.check_timeout` | `NFSYNC_PROXY_CHECK_TIMEOUT` | `10s` | Proxy mode: how long the agent waits for the proxy to acknowledge a new `config.json`. A rejection or no acknowledgement from a running proxy rolls the manifest back. |
| `proxy.handoff_dir` | `NFSYNC_PROXY_HANDOFF_DIR` | `/run/nfsync/proxy` | Proxy mode: where the agent writes `config.json` and `freshness.json` for the proxy. Must exist, be owned by root and not be writable by group or others (normally `root:nfsync-proxy`, mode `2750`, created by the `proxy.conf` drop-in). |
| `proxy.status_dir` | `NFSYNC_PROXY_STATUS_DIR` | `/run/nfsync-proxy` | Proxy mode: where the proxy writes `status.json`. Must differ from `proxy.handoff_dir`. |
| `proxy.max_connections` | `NFSYNC_PROXY_MAX_CONNECTIONS` | `0` | Proxy mode: the proxy's global limit on concurrent connections. `0`: automatic, from the proxy's file descriptor limit: (`LimitNOFILE` − 512) ÷ 2, about 524,000 with the unit's `LimitNOFILE=1048576`. |
| `proxy.log_connections` | `NFSYNC_PROXY_LOG_CONNECTIONS` | `all` | Proxy mode: the proxy's `proxy_conn` events: `all`, `denied` (every verdict other than `allow`) or `none`. |
| `proxy.log_rate` | `NFSYNC_PROXY_LOG_RATE` | `1000` | Proxy mode: maximum connection events per second the proxy logs. |
| `log.format`, `log.drops.*` | `NFSYNC_LOG_FORMAT`, `NFSYNC_LOG_DROPS_*` | `text`, drop logging off | Log format and drop logging; see [Logs](#logs). |
| `backend` | `NFSYNC_BACKEND` | `nftables` | `iptables` is reserved for a later milestone. |

Durations use Go syntax: `90s`, `5m`, `24h`.

Every setting above also has a command-line flag (`nfsync run --help` lists them): the setting name in
kebab case, with `source.` settings prefixed `--source-` (`--source-url`, `--source-timeout`,
`--source-consul-token-file`, ...) and
`rollback.`, `revocation.` and `proxy.` settings prefixed `--rollback-` / `--revocation-` /
`--proxy-` (`--rollback-window`, `--revocation-methods rules,conntrack`,
`--proxy-check-timeout 20s`, ...). The
exceptions are `--trigger` (`trigger.type`), `--interval` (`trigger.interval`) and `--jitter-percent`
(`trigger.jitter_percent`). Boolean flags take an optional value (`--allow-fail-open`,
`--force-version=false`).

The HAProxy settings of earlier releases, `proxy.haproxy_bin`, `proxy.config_dir` and
`proxy.reload_command` (with `NFSYNC_PROXY_HAPROXY_BIN`, `NFSYNC_PROXY_CONFIG_DIR`,
`NFSYNC_PROXY_RELOAD_COMMAND` and `--proxy-haproxy-bin`, `--proxy-config-dir`,
`--proxy-reload-command`), are rejected since 0.3.0 with an error that says to delete them: proxy
mode runs the built-in proxy.

## Rollback timer

A **structural** change is anything other than set contents: policies added or removed, ports, modes,
the safe list, `default_inbound`. List updates (IPs added to or removed from a list) are not
structural and apply immediately, unless `rollback.on_list_changes` is `true`: then they get the same
self-check, so that, for example, a new allow list that drops the load balancer's health checks is
rolled back. The first config applied over the boot-time baseline is structural.
The timer applies to newly fetched manifests only; loading last-known-good at start and a policy
falling back to `on_failure` after `max_staleness` are not checked.

After a structural change (or any change, with `on_list_changes`) the agent checks itself every
`check_interval` until `window` has passed
(the last check runs at the end of the window):

1. the kernel table still matches what was just applied (nothing flushed or replaced it);
2. every safe-list rule (`safe:<name>`) is in place with its full set of sources;
3. the agent's own `/healthz` answers `200` (daemon only; `run --once` serves no endpoint);
4. `rollback.command`, if set, exits `0`. It runs without a shell (`argv[0]` is looked up in `PATH`
   unless it contains a `/`), with `NFSYNC_CONFIG_VERSION` set to the version being checked. Use it to
   check what the new rules could break, e.g. that your application's health endpoint is still
   reachable through them.

Checks 1–3 look at the host itself and always pass for a change that locks out remote clients:
`/healthz` is requested over loopback. Only `rollback.command` can notice that, so make it check the
service's readiness the way its clients reach it ([operations.md](operations.md#rollback-self-check)).

Reachability of the config source is deliberately **not** checked: a source outage must never revert
a good config.

If any check fails, the agent re-applies the ruleset that was in force before (last-known-good, or
the baseline if the host had never been configured), keeps the previous config, does **not** persist
the new one, and reports the failure in `/status` (`last_error`, `rollbacks`, `last_rollback` with
the time, rejected version, manifest sha256 and reason). The rejected manifest is not applied again;
publishing a new manifest (any change to its bytes, normally a new `version`) is tried normally. This
memory is not persisted: after an agent restart the same manifest is tried once more.

During the window the reconcile pass is blocked (drift checks and the next pull wait), and `run
--once` takes at least `window` to return for a structural change. If the agent is stopped during the
window, the unconfirmed change is reverted before exit and is retried on the next start. Killed
connections (revocation) are not restored by a rollback.

## Revocation

When an apply blocks a source that was allowed before (an IP added to a deny list, removed from an
allow list of an `allow_listed` policy, a new policy on a port, or a policy failing closed after
`max_staleness`), its established connections are cut in up to three layers:

1. **`rules`** (always on): policy rules are evaluated on every packet before the generic
   `ct state established accept`, so the next packet of the flow is dropped.
2. **`conntrack`**: the flow's conntrack entries are deleted, so NAT state and established-accept
   rules elsewhere (Docker's, other tables) stop carrying it.
3. **`sockets`**: the local TCP socket is destroyed (`SOCK_DESTROY`, kernel option
   `CONFIG_INET_DIAG_DESTROY`), so the application sees the connection fail at once (the peer gets a
   RST) instead of waiting for TCP timeouts.

At startup the agent probes both kill layers and logs the result (`revocation capabilities`); the
`sockets` probe destroys a throwaway loopback connection of its own. If a layer is unavailable (no
`CAP_NET_ADMIN`, kernel without `CONFIG_INET_DIAG_DESTROY`, `nf_conntrack_netlink` missing) the agent
warns and uses the others; `/status` shows the result under `revocation.conntrack` and
`revocation.sockets`.

**Which flows.** For every candidate the agent evaluates the remote address against the previous and
the new config exactly like the ruleset (safe list, then the policy owning the port: deny, allow,
default; failed closed drops, failed open accepts) and kills the flow only if the old config let it
through and the new one drops it. Prefix splits and merges in lists are therefore handled exactly.
Candidates are:

- conntrack entries (TCP, UDP) whose original destination is a local address and whose original
  source is not, on a policy port (the pre-DNAT port, as matched by the rules);
- TCP sockets in this network namespace that were accepted (a listening socket exists on the local
  port), with a non-local peer, on a policy port. UDP sockets are not destroyed (server UDP sockets are
  usually shared by all peers); containers' sockets live in their own namespaces and are not seen, and
  a socket behind a port-changing DNAT is not matched; their conntrack entries are still deleted.

**Safety rails.**

- Flows the safe list accepts are never killed.
- The agent's own connections are never killed: connections it initiates (such as to its config
  source) are outbound, so they are not candidates, and sockets held by the agent process are skipped
  as well.
- Blast-radius limits per policy: if a policy would kill more than its `max_kills` (manifest, default
  5000) flows or sockets, or more flows than `max_conntrack_percent` of the conntrack table, nothing is
  killed for that policy. The block itself is in force regardless; `/status` flags the policy
  (`skipped: "max_kills"` or `"max_conntrack_percent"`).
- A policy with `revocation.drop_established: false` in the manifest uses only the rules (for long
  uploads or streams that should drain; note their packets are still dropped by the rules). To keep
  established connections when a policy fails closed after `max_staleness`, use
  `on_failure: "closed_new"` instead.
- Methods are the intersection of the local `revocation.methods` and the policy's
  `revocation.methods`: the remote config can tighten, never loosen.
- In [proxy mode](proxy-mode.md#source-filtering), the built-in proxy revokes connections on its
  listeners itself (method `proxy`), with the listener's `drop_established` and `max_kills`. Leaving
  `proxy` out of the local `revocation.methods`, or `revocation.enabled: false`, stops it.

**When.** For list (element-only) updates, right after the apply. For a structural change, only
after the [rollback window](#rollback-timer) has passed: until then the change may still be rolled
back, and killed connections cannot be restored. During the window the new rules already drop the
revoked flows' packets; only the cleanup waits. A rolled-back change kills nothing. Loading
last-known-good at start, and the first config over the boot-time baseline, revoke nothing.

## Safe list

Safe-list entries are accepted before any remote policy is evaluated, in every ruleset the agent
loads, including the boot-time baseline. The remote config cannot change or remove them: a manifest
that even mentions `safe_list` is rejected.

| Field | Description |
|---|---|
| `name` | Lowercase identifier (`[a-z][a-z0-9_-]{0,31}`), shown in rule comments (`safe:<name>`). |
| `proto` | `tcp`, `udp`, or omitted for both. |
| `ports` | Ports (`22`) or ranges (`"9100-9110"`). Omitted: all ports. |
| `sources` | IPs or CIDRs, IPv4 and/or IPv6. A bare IP means a single host. Prefixes must have no host bits set (`10.0.0.0/8`, not `10.0.0.1/8`). |

An entry with neither `proto` nor `ports` accepts all traffic from its sources (the `bastion` example
above).

Put here anything that must never be blocked: management access (SSH, SSM is outbound so needs
nothing), load balancer health checks, monitoring scrapers, the address that reaches the agent's
`listen` port. Overlap between a deny list and the safe list produces a warning in `/status`; the safe
list wins.

Compact form for `NFSYNC_SAFE_LIST` / `--safe-list` (repeatable flag; `;` separates entries in the
env var):

```
name:proto:ports:sources
ssh:tcp:22:10.0.0.0/8,2001:db8::/32
health:tcp:80,443:192.0.2.0/24;bastion:::198.51.100.7
```

## Always-allowed traffic

Independent of configuration, every ruleset accepts: loopback; ICMPv6 neighbour discovery, router
advertisements and errors (IPv6 doesn't work without them); ICMPv4 errors (path MTU discovery);
DHCPv4 and DHCPv6 client replies; and established or related return traffic (after the policies).
Ping (echo-request) is **not** included. Add it with a safe-list entry or a policy if you want hosts
to answer pings.

## Files and permissions

| Path | Owner / mode | Contents |
|---|---|---|
| `/etc/nfsync/agent.json` | `root` `0600` | This config. May contain credentials in `source.url`. |
| `/var/lib/nfsync/` | `root` `0700` | `state.json`, last applied manifest and signature, `lists/<sha256>` cache. Can be pre-filled for an image with `nfsync seed-state` ([operations.md](operations.md#baking-last-known-good-into-an-image)). |
| `/run/nfsync/proxy/` | `root:nfsync-proxy` `2750`, files `0640` | Proxy mode: `config.json` and `freshness.json` for the built-in proxy, written by the agent. |
| `/run/nfsync-proxy/` | `nfsync-proxy` `0755`, file `0644` | Proxy mode: the proxy's `status.json`, read by the agent. |
| Consul token file | `root` `0600` | The agent has only `CAP_NET_ADMIN` (no `CAP_DAC_OVERRIDE`), so it can't read a `0600` file owned by another user. |

The agent needs `CAP_NET_ADMIN`; the shipped systemd units grant only that capability.

## Status endpoint

`GET /healthz` returns `200` once any config (fresh or last-known-good) is enforced and `503` only
while the agent has never been configured (in [proxy mode](proxy-mode.md), also while the proxy has
not acknowledged the config the agent handed over; such a `503` carries the header
`X-Nfsync-Unhealthy: not-applied`). A stale config is still healthy on purpose: during a
source outage you don't want a load balancer or autoscaling group to replace every node.

`source_last_success` is the last fetch (or Consul watch) that found a new manifest or the enforced
one, still unexpired. A source that keeps serving a manifest past its `expires` does not update it;
`last_error` then reads "source serves an expired manifest (version N expired at ...)" and policies
with `max_staleness` fall to `on_failure` as during an outage. With no contact since the agent
started, staleness counts from the enforced manifest's `expires` once that has passed.

`GET /status` (or `nfsync status`) returns JSON with `config_version`, `applied_at`,
`source_last_success`, `stale_seconds`, `enforcement`, `last_error`, per-policy states, per-list
counts and changes, warnings, drift events, rollbacks (`rollbacks`, `last_rollback`), and revocation:
`flows_killed_last_apply` / `sockets_killed_last_apply` (totals of the last revocation run) and
`revocation` (local settings, probed capabilities, and `last_run` with its trigger, duration,
conntrack table size, per-policy candidates, kills and skipped limits, and errors), and in proxy mode
`proxy` (acknowledged version and hash, listeners, last handoff, last error, the proxy process; see
[proxy-mode.md](proxy-mode.md#health-status-and-metrics)). If a load balancer must reach it, set `listen` to a
reachable address **and** add the load balancer's source range to the safe list.

## Logs

The agent logs to stderr: the journal under systemd (`journalctl -u nfsync`), the container log on
Kubernetes. `log.format` chooses `text` (default, `key=value`) or `json` (one object per line, best for
log pipelines). Every significant line carries an `event` field with a stable name, so pipelines can
filter and alert on events without parsing messages. Lines without `event` are diagnostics.

| `event` | Level | Fields | When |
|---|---|---|---|
| `start` | INFO | `version`, `environment`, `mode`, `trigger`, `once`, `drop_logging` | `run` starts. |
| `stop` | INFO | | `run` stops; kernel rules stay in place. |
| `baseline_applied` | INFO | | Drop all inbound except the safe list. |
| `lkg_applied` | INFO | `version` | Last-known-good restored. |
| `lkg_unusable` | ERROR/WARN | `err` | Last-known-good failed verification. |
| `kernel_kept` | WARN | | The enforced kernel ruleset is kept instead of the baseline. |
| `state_seeded` | INFO | `version`, `state_dir` | `seed-state` wrote last-known-good. |
| `config_applied` | INFO | `version`, `warnings` | A new manifest is enforced and persisted. |
| `reconcile_failed` | ERROR | `err` (URLs redacted) | A pass failed: source, verification, validation or apply. Enforcement unchanged. |
| `self_check` | INFO | `result` (`started`, `passed`), `version`, `window` | Rollback self-check. |
| `rollback` | ERROR/INFO | `result` (`rolled_back`, `restored`, `revert_failed`), `version`, `reason`, `previous_version` | The self-check failed and the previous ruleset was restored. |
| `policy_state` | INFO/WARN | `policy`, `from`, `to` (`enforcing`, `failed_closed`, `failed_closed_new`, `failed_open`) | A policy changed state (logged once per change). |
| `drift_repaired` | WARN | `table_present` | The kernel table was changed or removed and was re-applied. |
| `revocation` | INFO/ERROR | `trigger`, `flows_killed`, `sockets_killed`, `policies`, `duration_ms` (or `err`) | Established flows of newly blocked sources were killed. |
| `revocation_skipped` | WARN | `policy`, `limit`, `max`, `flows`, `sockets` | A blast-radius limit stopped the kills (the block is in force). |
| `capabilities` | INFO/ERROR | `conntrack`, `sockets`, ... (or `err`) | Revocation capabilities at start; drop logging unavailable. |
| `proxy_applied` | INFO | `version`, `hash`, `listeners`, `no_revoke` | Proxy mode: the proxy acknowledged the config handed over. |
| `proxy_failed` | ERROR/WARN | `err`, or `version`, `hash`, `reason` | Proxy mode: the proxy config could not be handed over or restored (`err`), or it was handed over while the proxy is not running (WARN, `reason`). |
| `drop` | INFO | `rule`, `policy`, `reason`, `iif`, `src`, `dst`, `proto`, `sport`, `dport` | A packet was dropped ([drop logging](#drop-logging)). |
| `drops_suppressed` | WARN | `count`, `max_per_second` | Drop events over `max_events_per_second` were counted, not logged. |

Event names and their fields are a stable interface: new ones may be added; renaming or removing one
is a breaking change listed in the changelog.

### Proxy events

In [proxy mode](proxy-mode.md#events), the built-in proxy (`journalctl -u nfsync-proxy`, JSON by
default) logs these events with the same conventions:

| `event` | Level | Fields | When |
|---|---|---|---|
| `proxy_conn` | INFO | `listener`, `client`, `peer`, `proxy_header` (`v1`, `v2`, `local`, `none`), `verdict` (`allow`, `deny`, `bad_header`, `no_server`, `no_route`, `limited`, `connect_failed`, `fail_closed`), `reason`, `aws_vpce`, `backend`, `server`, `server_addr`, `connect_ms`, `bytes_in`, `bytes_out`, `duration_ms`, `close`, `manifest_version` | One per connection: at close when allowed, at refusal otherwise. Backend fields only once a server was chosen; bytes, duration and `close` (`client_fin`, `server_fin`, `client_rst`, `server_rst`, `idle_timeout`, `revoked`, `drain`, `error`) only when allowed. Selected by `proxy.log_connections`, rate-limited by `proxy.log_rate`. |
| `proxy_config` | INFO/ERROR | `result` (`applied`, `rejected`), `hash` (first 12 hex digits), `version`, `listeners` / `err` | The proxy applied a new `config.json`, or rejected one and kept the previous config. |
| `proxy_stale` | INFO/WARN | `listener`, `from`, `to` (`enforcing`, `failed_closed`, `failed_closed_new`, `failed_open`) | A listener's staleness state changed. |
| `proxy_revoke` | INFO/WARN | `listener`, `trigger`, `closed`, or `candidates`, `max_kills` | Established connections were closed because their clients became denied, or (WARN) none were because there were more than `max_kills`. |
| `proxy_limit` | WARN | `listener`, `scope` (`listener`, `global`) | A connection limit was reached; the listener stops accepting until a connection ends. Rate-limited. |
| `proxy_server_state` | INFO/WARN | `backend`, `server`, `addr`, `state` (`up`, `down`), `reason`, `err` | A backend server went up or down. |
| `proxy_suppressed` | WARN | `listener_denials`, `global` (counts) | Connection events dropped by the rate limits, summarised every 10 s. |
| `proxy_drain` | INFO | `active`, `drain_timeout` | The proxy is stopping and drains its connections. |
| `proxy_upgrade` | INFO/ERROR | `pid`, `version` (new process); `result` (`handed_over`), `new_pid`, `drain_timeout` (old process); `result` (`failed`), `err` | Zero-downtime upgrade (`systemctl reload nfsync-proxy`): the new process serves; the old one hands over and drains; or the upgrade failed and the old process keeps serving. |

### Drop logging

Off by default. With `log.drops.enabled`, every drop rule in the agent's table gets a twin just before
it with the same match and a rate-limited `log group` statement, and the agent turns the packets it
receives into `drop` events:

```json
{"time":"2026-12-09T19:02:11Z","level":"INFO","msg":"packet dropped","event":"drop","rule":"policy:web deny abuse","policy":"web","reason":"deny abuse","iif":"eth0","src":"203.0.113.9","dst":"10.0.1.5","proto":"tcp","sport":51234,"dport":443}
```

| Setting | Env var | Default | Description |
|---|---|---|---|
| `log.format` | `NFSYNC_LOG_FORMAT` | `text` | `text` or `json`. |
| `log.drops.enabled` | `NFSYNC_LOG_DROPS_ENABLED` | `false` | Log dropped packets. |
| `log.drops.nflog_group` | `NFSYNC_LOG_DROPS_NFLOG_GROUP` | `2710` | Netfilter log group. Only one process can listen on a group: pick one that ulogd or other tools don't use. |
| `log.drops.rate_per_second`, `.burst` | `NFSYNC_LOG_DROPS_RATE_PER_SECOND`, `NFSYNC_LOG_DROPS_BURST` | `5`, `10` | Logged packets per drop rule, limited in the kernel. Packets over the limit are still dropped, just not logged. |
| `log.drops.default_inbound` | `NFSYNC_LOG_DROPS_DEFAULT_INBOUND` | `false` | Also log the final `default_inbound` drop: traffic to ports no policy or safe-list entry covers, mostly internet scans. |
| `log.drops.max_events_per_second` | `NFSYNC_LOG_DROPS_MAX_EVENTS_PER_SECOND` | `50` | Cap across all rules in the agent; the excess is counted in a `drops_suppressed` event and `nfsync_drop_events_suppressed_total`. |

What gets logged: drops by a policy's deny list, an `allow_listed` policy's default drop, a policy
that failed closed, and (optionally) the final default drop. Accepted traffic and the safe list are
never logged. Each logged packet is one sample, not a connection record: a blocked client retrying
shows up several times, and a flood shows up at the rate limit, not at its real rate. The rule
counters (`nft list table inet nfsync`) count every packet.

Notes:

- Like every agent setting, drop logging takes effect when the agent restarts; the rules are added
  or removed then.
- The agent needs `CAP_NET_ADMIN` to bind the group (the shipped units grant it). If the group is
  taken, the agent logs `capabilities` with the error, shows it under `drop_logging` in `/status`,
  and keeps enforcing; nothing is logged.
- `/status` shows `drop_logging` (`nflog_group`, `listening`, `error`). Metrics:
  `nfsync_drop_events_total{policy}`, `nfsync_drop_events_suppressed_total`,
  `nfsync_drop_log_overruns_total` (packets the kernel could not deliver because the agent fell
  behind).
- In proxy mode, connections the proxy refuses (source not allowed by a proxy listener) are not
  logged by this feature; they never reach an nftables drop rule. The proxy logs them as `proxy_conn`
  events ([Proxy events](#proxy-events)).

### Shipping logs to CloudWatch, Graylog or Datadog

nfsync does not ship logs itself: a firewall agent running as root should not hold cloud credentials
or API keys, or stall when a log endpoint is slow. Use a log shipper that reads the journal (or the
container log). Set `log.format: "json"` so the fields arrive as structured data. With
[Fluent Bit](https://docs.fluentbit.io/):

```ini
[INPUT]
    Name            systemd
    Tag             nfsync
    Systemd_Filter  _SYSTEMD_UNIT=nfsync.service
    Read_From_Tail  On

[FILTER]
    Name            parser
    Match           nfsync
    Key_Name        MESSAGE
    Parser          json
    Reserve_Data    On

# CloudWatch Logs (credentials from the instance role)
[OUTPUT]
    Name               cloudwatch_logs
    Match              nfsync
    region             us-east-1
    log_group_name     /nfsync/agent
    log_stream_prefix  host-
    auto_create_group  On

# Graylog (GELF)
[OUTPUT]
    Name                    gelf
    Match                   nfsync
    Host                    graylog.example.internal
    Port                    12201
    Mode                    tcp
    Gelf_Short_Message_Key  msg

# Datadog
[OUTPUT]
    Name        datadog
    Match       nfsync
    Host        http-intake.logs.datadoghq.com
    TLS         On
    apikey      ${DD_API_KEY}
    dd_service  nfsync
    dd_source   nfsync
```

Use the `[OUTPUT]` you need. Vector and the Datadog Agent's own journald input (`type: journald`,
`include_units: [nfsync.service]`) work too. On Kubernetes, the cluster's log collector already reads the pod's stdout/stderr.

For metrics, the existing `/metrics` endpoint can be scraped by the Datadog Agent (OpenMetrics check)
and the CloudWatch agent (Prometheus scraping); see [Metrics](#metrics).

## Metrics

`GET /metrics` on the same listener serves Prometheus metrics (text exposition format 0.0.4). It is
always on and exposes nothing that `/status` does not already show. All values come from the same
in-memory state as `/status`; counters (`_total`) count since the agent process started.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `nfsync_build_info` | gauge | `version`, `goversion` | Always 1. |
| `nfsync_start_time_seconds` | gauge | | Agent start (Unix time). |
| `nfsync_configured` | gauge | | 1 when a config (fresh or last-known-good) is enforced, 0 in baseline. |
| `nfsync_config_version` | gauge | | Enforced manifest `version` (absent in baseline). |
| `nfsync_config_applied_timestamp_seconds` | gauge | | When the enforced version was first applied. |
| `nfsync_source_last_success_timestamp_seconds` | gauge | | Last successful source contact (absent until the first one since start). |
| `nfsync_stale_seconds` | gauge | | Seconds since that contact (absent until the first one). |
| `nfsync_enforcement` | gauge | `mode` = `closed`\|`open`\|`baseline` | One-hot. `open`: a policy failed open. |
| `nfsync_policy_state` | gauge | `policy`, `state` = `enforcing`\|`failed_closed`\|`failed_open` | One-hot per policy. |
| `nfsync_list_prefixes` | gauge | `list`, `family` = `ipv4`\|`ipv6` | Prefixes in each applied list. |
| `nfsync_warnings` | gauge | | Warnings for the applied config. |
| `nfsync_last_error_timestamp_seconds` | gauge | | When the current `last_error` was recorded (absent when cleared). |
| `nfsync_reconcile_total` | counter | `result` = `success`\|`unchanged`\|`error` | Reconcile passes. `success`: a new manifest was applied. |
| `nfsync_last_reconcile_duration_seconds` | gauge | | Duration of the last pass. |
| `nfsync_apply_total` | counter | `mode` = `full`\|`elements`\|`noop` | Successful kernel applies (including baseline, drift repair and rollback reverts). |
| `nfsync_apply_duration_seconds` | gauge | | Duration of the last successful apply. |
| `nfsync_apply_seconds_total` | counter | | Total time in successful applies (`rate()` / `rate(nfsync_apply_total)` = mean). |
| `nfsync_rollbacks_total` | counter | | Structural changes reverted by the rollback timer (and, in proxy mode, manifests reverted because the proxy rejected or did not acknowledge their config). |
| `nfsync_drift_events_total` | counter | | Kernel table found changed or missing and re-applied. |
| `nfsync_revocation_runs_total` | counter | | Revocation runs. |
| `nfsync_revoked_flows_total` | counter | | Conntrack entries removed by revocation. |
| `nfsync_revoked_sockets_total` | counter | | TCP sockets destroyed by revocation. |
| `nfsync_revocation_skipped_total` | counter | `policy` | Runs in which a policy's kills were skipped by `max_kills` / `max_conntrack_percent`. |
| `nfsync_revocation_capability` | gauge | `method` = `conntrack`\|`sockets` | 1 when the layer is enabled locally and supported (probed at startup). |
| `nfsync_proxy_applied`, `nfsync_proxy_config_version`, `nfsync_proxy_listeners`, `nfsync_proxy_handoff_total{result}`, `nfsync_proxy_last_handoff_timestamp_seconds`, `nfsync_proxy_last_error_timestamp_seconds` | | | Proxy mode only; see [proxy-mode.md](proxy-mode.md#health-status-and-metrics). The proxy's own metrics are served by the proxy, not the agent. |

Per-rule packet/byte counters from the kernel are not exported: reading them back means a netlink
dump of the table on every scrape (the applier's read-back also decodes every set element, tens of
thousands per list). Use `nft list chain inet nfsync <chain>` on the host when you need them.

### Scraping from a Prometheus server

The listener binds `127.0.0.1:9180` by default, so a remote Prometheus cannot reach it. Bind a
reachable address **and** add the Prometheus servers to the safe list, otherwise the agent's own
firewall drops the scrape (for example when it is in baseline):

```json
{
  "listen": "0.0.0.0:9180",
  "safe_list": [
    { "name": "prometheus", "proto": "tcp", "ports": [9180], "sources": ["10.0.9.0/28"] }
  ]
}
```

```yaml
scrape_configs:
  - job_name: nfsync
    scrape_interval: 30s
    static_configs:
      - targets: ["web-1.internal:9180", "web-2.internal:9180"]
```

### Example alerts

```yaml
groups:
  - name: nfsync
    rules:
      - alert: NfsyncNotConfigured # baseline only: drop all except the safe list
        expr: nfsync_configured == 0
        for: 10m
      - alert: NfsyncStale # config source not reached for over an hour
        expr: nfsync_stale_seconds > 3600
        for: 5m
      - alert: NfsyncNoSourceContactSinceStart # restarted during a source outage
        expr: nfsync_configured == 1 unless on(instance, job) nfsync_source_last_success_timestamp_seconds
        for: 1h
      - alert: NfsyncRollback # a published structural change failed its self-check
        expr: increase(nfsync_rollbacks_total[1h]) > 0
      - alert: NfsyncFailedOpen
        expr: nfsync_enforcement{mode="open"} == 1
      - alert: NfsyncReconcileErrors
        expr: increase(nfsync_reconcile_total{result="error"}[30m]) > 0 and on(instance, job) increase(nfsync_reconcile_total{result=~"success|unchanged"}[30m]) == 0
        for: 30m
```
