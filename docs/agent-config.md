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
  }
}
```

## Settings

| Setting | Env var / flag | Default | Description |
|---|---|---|---|
| `environment` | `NFSYNC_ENVIRONMENT` / `--environment` | **required** | Must equal the manifest's `environment`. |
| `source.*` | see the [source guides](sources/README.md) | **required** | Where to fetch the config. |
| `trigger.type` | `NFSYNC_TRIGGER_TYPE` | `pull` | `pull`: reconcile on a timer. `static`: once at start (keeps serving `/status` and repairing drift). |
| `trigger.interval` | `NFSYNC_TRIGGER_INTERVAL` | `60s` | Time between passes. |
| `trigger.jitter_percent` | `NFSYNC_TRIGGER_JITTER_PERCENT` | `20` | Randomize each interval by ± this percent, so a fleet doesn't hit the source in lockstep. |
| `signing.public_keys` | `NFSYNC_PUBLIC_KEYS` (`id:base64,...`) / `--public-key id:base64` | **required** | Trusted ed25519 keys. List several to rotate keys without downtime. |
| `safe_list` | `NFSYNC_SAFE_LIST` / `--safe-list` | none | Permanent guardrails, see below. |
| `default_inbound` | `NFSYNC_DEFAULT_INBOUND` / `--default-inbound` | `drop` | Traffic to the host that matches no safe-list entry, policy or established flow: `drop` or `accept`. |
| `allow_fail_open` | `NFSYNC_ALLOW_FAIL_OPEN` | `false` | If `false`, a manifest asking for `on_failure: "open"` is rejected. |
| `state_dir` | `NFSYNC_STATE_DIR` / `--state-dir` | `/var/lib/nfsync` | Last-known-good bundle and list cache (created `0700`). |
| `table_name` | `NFSYNC_TABLE_NAME` / `--table-name` | `nfsync` | The one nftables table (`inet` family) the agent owns. |
| `listen` | `NFSYNC_LISTEN` / `--listen` | `127.0.0.1:9180` | Address for `/healthz` and `/status`. |
| `drift_check_interval` | `NFSYNC_DRIFT_CHECK_INTERVAL` | `30s` | How often to check the kernel table is still intact, and re-apply if not. |
| `allowlist_shrink_percent` | `NFSYNC_ALLOWLIST_SHRINK_PERCENT` | `50` | Reject a config whose allow list shrinks by more than this percent vs. the last applied one **and** by at least 10 entries (small lists routinely change by large percentages). `0` disables. Emptying an allow list is always rejected. |
| `force_version` | `NFSYNC_FORCE_VERSION` | `false` | Allow applying a lower `version` than the last applied one (emergency rollback). |
| `rollback.window` | `NFSYNC_ROLLBACK_WINDOW` | `30s` | How long to self-check after a structural change before keeping it; `0s` disables the rollback timer. See [Rollback timer](#rollback-timer). |
| `rollback.check_interval` | `NFSYNC_ROLLBACK_CHECK_INTERVAL` | `5s` | Time between self-checks within the window. |
| `rollback.command` | `NFSYNC_ROLLBACK_COMMAND` (JSON array, or space-separated words) | none | Extra check: argv list run without a shell; exit status `0` means healthy. |
| `rollback.command_timeout` | `NFSYNC_ROLLBACK_COMMAND_TIMEOUT` | `10s` | Limit for each run of `rollback.command` (and of the `/healthz` self-request). |
| `mode` | `NFSYNC_MODE` | `filter` | `proxy` is reserved for a later milestone. |
| `backend` | `NFSYNC_BACKEND` | `nftables` | `iptables` is reserved for a later milestone. |

Durations use Go syntax: `90s`, `5m`, `24h`.

Every setting above also has a command-line flag (`nfsync run --help` lists them): the setting name in
kebab case, with `source.` settings prefixed `--source-` (`--source-url`, `--source-timeout`, ...) and
`rollback.` settings prefixed `--rollback-` (`--rollback-window`, `--rollback-command`, ...). The
exceptions are `--trigger` (`trigger.type`), `--interval` (`trigger.interval`) and `--jitter-percent`
(`trigger.jitter_percent`). Boolean flags take an optional value (`--allow-fail-open`,
`--force-version=false`).

## Rollback timer

A **structural** change is anything other than set contents: policies added or removed, ports, modes,
the safe list, `default_inbound`. List updates (IPs added to or removed from a list) are not
structural and apply immediately. The first config applied over the boot-time baseline is structural.
The timer applies to newly fetched manifests only; loading last-known-good at start and a policy
falling back to `on_failure` after `max_staleness` are not checked.

After a structural change the agent checks itself every `check_interval` until `window` has passed
(the last check runs at the end of the window):

1. the kernel table still matches what was just applied (nothing flushed or replaced it);
2. every safe-list rule (`safe:<name>`) is in place with its full set of sources;
3. the agent's own `/healthz` answers `200` (daemon only; `run --once` serves no endpoint);
4. `rollback.command`, if set, exits `0`. It runs without a shell (`argv[0]` is looked up in `PATH`
   unless it contains a `/`), with `NFSYNC_CONFIG_VERSION` set to the version being checked. Use it to
   check what the new rules could break, e.g. that your application's health endpoint is still
   reachable through them.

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
| `/var/lib/nfsync/` | `root` `0700` | `state.json`, last applied manifest and signature, `lists/<sha256>` cache. |

The agent needs `CAP_NET_ADMIN`; the shipped systemd units grant only that capability.

## Status endpoint

`GET /healthz` returns `200` once any config (fresh or last-known-good) is enforced and `503` only
while the agent has never been configured. A stale config is still healthy on purpose: during a
source outage you don't want a load balancer or autoscaling group to replace every node.

`GET /status` (or `nfsync status`) returns JSON with `config_version`, `applied_at`,
`source_last_success`, `stale_seconds`, `enforcement`, `last_error`, per-policy states, per-list
counts and changes, warnings, drift events, and rollbacks (`rollbacks`, `last_rollback`). If a load balancer must reach it, set `listen` to a
reachable address **and** add the load balancer's source range to the safe list.
