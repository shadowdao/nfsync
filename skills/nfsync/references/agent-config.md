# Agent configuration (agent.json)

## Contents

- [Basics](#basics)
- [Settings](#settings)
- [Source stanzas](#source-stanzas)
- [Safe list](#safe-list)
- [Rollback timer](#rollback-timer)
- [Revocation](#revocation)
- [Status, health, logs](#status-health-logs)
- [Metrics and alerts](#metrics-and-alerts)
- [Recommended production config](#recommended-production-config)

## Basics

- Path `/etc/nfsync/agent.json`, `root` `0600` (may hold credentials in `source.url`). Strict JSON:
  unknown fields are errors. Schema: `nfsync schema --agent`.
- Layers, highest first: flags (`nfsync run --source-url ...`), `NFSYNC_*` env vars, the file. Safe
  list entries are **merged** across layers; `public_keys` in a layer replaces lower layers'.
- Local and trusted: nothing in a manifest can change it. Changes take effect on **restart** and are
  not covered by the rollback self-check: roll them out to a canary first.
- Validate without starting: `nfsync render --baseline --config agent.json` (prints the baseline
  ruleset or the configuration errors).

## Settings

| Setting | Default | Notes |
|---|---|---|
| `environment` | required | Must equal the manifest's. |
| `mode` | `filter` | `proxy` for proxy hosts ([proxy-mode.md](proxy-mode.md)). |
| `source.url`, `source.type` | required / inferred | See [Source stanzas](#source-stanzas). `source.manifest` (`config.json`), `source.timeout` (`30s`). |
| `trigger.type` | `pull` | `pull`, `static` (once at start), `watch` (consul only). |
| `trigger.interval` | `60s` (`5m` for watch) | |
| `trigger.jitter_percent` | `20` | |
| `signing.public_keys` | required | `[{ "key_id": ..., "public_key": ... }]`; several for rotation. |
| `safe_list` | none | See [Safe list](#safe-list). |
| `default_inbound` | `drop` | `accept` on Kubernetes nodes, or to filter only the policy ports. |
| `allow_fail_open` | `false` | Required for any `on_failure: "open"`. |
| `state_dir` | `/var/lib/nfsync` | Root-owned, not group/other-writable (else the agent refuses to start). |
| `table_name` | `nfsync` | The one `inet` table nfsync owns. |
| `listen` | `127.0.0.1:9180` | `/healthz`, `/status`, `/metrics`, no auth. Non-loopback only with a safe-list entry for the scrapers. |
| `drift_check_interval` | `30s` | Re-applies the table if something flushed it. |
| `allowlist_shrink_percent` | `50` | Reject a manifest whose allow list shrinks by more than this (and ≥10 entries); emptying is always rejected. |
| `force_version` | `false` | Emergency rollback on one host only. |
| `rollback.window` / `.check_interval` / `.command` / `.command_timeout` / `.on_list_changes` | `30s` / `5s` / none / `10s` / `false` | See [Rollback timer](#rollback-timer). |
| `revocation.enabled` / `.methods` / `.max_conntrack_percent` | `true` / rules, conntrack, sockets, proxy / `20` | See [Revocation](#revocation). |
| `proxy.*` | | Proxy mode only ([proxy-mode.md](proxy-mode.md#agent-settings)). |
| `log.format` | `text` | `json` for log pipelines. |
| `log.drops.enabled` (+ `nflog_group` 2710, `rate_per_second` 5, `burst` 10, `default_inbound` false, `max_events_per_second` 50) | off | Logs dropped packets as `drop` events. |

Flags: setting name in kebab case (`--default-inbound`), `--source-*`, `--rollback-*`,
`--revocation-*`, `--proxy-*`; exceptions `--trigger`, `--interval`, `--jitter-percent`. Run
`nfsync run --help` for the full list.

## Source stanzas

```json
"source": { "type": "file", "url": "/srv/nfsync/prod" }
"source": { "url": "https://config.example.com/nfsync/prod/", "timeout": "30s" }
"source": { "url": "https://user:password@config.example.com/nfsync/prod/" }
"source": { "url": "s3://acme-nfsync/prod/", "region": "eu-west-1" }
"source": { "url": "s3://acme-nfsync/prod/", "endpoint": "https://<ACCOUNT_ID>.r2.cloudflarestorage.com", "region": "auto" }
"source": { "url": "s3://nfsync/prod/", "endpoint": "https://minio.internal:9000", "path_style": true }
"source": { "url": "consul://127.0.0.1:8500/nfsync/prod/", "consul": { "token_file": "/etc/nfsync/consul-token" } }
```

- S3 credentials: AWS SDK chain (instance role best; env via a systemd drop-in
  `/etc/systemd/system/nfsync.service.d/aws.conf`). Region: `source.region`, else SDK config, else
  IMDS on EC2.
- Consul: token never in `agent.json`; token file `root` `0600` (the agent has no
  `CAP_DAC_OVERRIDE`). `consul+https://` with `consul.ca_file` for remote servers. With
  `trigger.type: "watch"`.
- HTTP: ETags strongly recommended; `HTTPS_PROXY` honoured; no bearer tokens or mTLS.

Complete starting points are in `templates/agent/` (one per source type, plus proxy mode). Example
(file source):

<!-- nfsync-check: agent -->
```json
{
  "environment": "prod",
  "source": { "type": "file", "url": "/srv/nfsync/prod" },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by nfsync keygen>" } ] },
  "safe_list": [ { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] } ]
}
```

## Safe list

Accepted before any policy, in every ruleset including the boot baseline; a manifest cannot touch it.

| Field | Meaning |
|---|---|
| `name` | `[a-z][a-z0-9_-]{0,31}`; rules are commented `safe:<name>`. |
| `proto` | `tcp`, `udp`, or omitted (both). |
| `ports` | Ports or `"a-b"` ranges; omitted = all ports. |
| `sources` | IPs/CIDRs, v4/v6, no host bits. |

Entry with neither `proto` nor `ports` accepts everything from its sources (e.g. a bastion).
Compact env/flag form: `NFSYNC_SAFE_LIST='ssh:tcp:22:10.0.0.0/8;bastion:::198.51.100.7'`.
Ping (ICMP echo) is not allowed by default; add it via a policy or safe-list entry if needed.
Checklists per role: [planning-and-recommendations.md](planning-and-recommendations.md#safe-list).

## Rollback timer

Structural changes (policies, ports, modes, safe list, `default_inbound`, first config over the
baseline) are self-checked every `check_interval` for `window`: kernel table intact, safe-list
rules present, own `/healthz` 200, `rollback.command` exits 0. On failure the previous ruleset is
restored and the manifest is not retried until a different one is published (or restart).

- Checks 1–3 are local and can't see a lockout of remote clients: set `rollback.command` to a check
  that goes through the filtered path (the service on its non-loopback address, cluster membership).
  It runs without a shell, with `NFSYNC_CONFIG_VERSION` set.
- `rollback.on_list_changes: true` also checks list-only changes (e.g. an allow list that drops LB
  health checks). Each list update then blocks the loop for `window`.
- Before a pilot: publish a deliberately bad list-only change on staging and watch it roll back.

```json
"rollback": { "window": "30s", "on_list_changes": true,
              "command": ["/usr/bin/curl", "-fsS", "--max-time", "3", "http://10.0.1.5:8080/health"] }
```

## Revocation

When an apply blocks a previously allowed source: `rules` (always; next packet dropped),
`conntrack` (entries deleted), `sockets` (`SOCK_DESTROY`, client gets RST); in proxy mode `proxy`
(the proxy closes its connections). Safe-listed flows and the agent's own connections are never
killed. Limits: policy `max_kills` (5000), `revocation.max_conntrack_percent` (20). Structural
changes revoke only after the rollback window; first config over the baseline and last-known-good
loads revoke nothing. Pilot with `"revocation": { "methods": ["rules"] }`.

## Status, health, logs

```sh
nfsync status | jq '.config_version, .stale_seconds, .last_error, .enforcement'
nfsync healthcheck && echo healthy          # exit 0 iff /healthz is 200
nfsync healthcheck --live                   # the agent answers at all
journalctl -u nfsync -n 100
```

- `/healthz`: 200 once any config (fresh or last-known-good) is enforced; 503 only if never
  configured (proxy mode: also until the proxy acknowledged, header `X-Nfsync-Unhealthy: not-applied`).
  Stale is still healthy on purpose.
- `/status`: `config_version`, `applied_at`, `source_last_success`, `stale_seconds`, `enforcement`,
  `last_error`, per-policy states, list counts, warnings, drift events, `rollbacks`/`last_rollback`,
  revocation, `proxy`.
- Log events (stable names in field `event`): `config_applied`, `reconcile_failed`, `self_check`,
  `rollback`, `policy_state`, `drift_repaired`, `revocation`, `revocation_skipped`, `capabilities`,
  `baseline_applied`, `lkg_applied`, `proxy_applied`, `proxy_failed`, `drop`.
- Ship logs with Fluent Bit/Vector/Datadog from the journal (`_SYSTEMD_UNIT=nfsync.service`);
  nfsync holds no log credentials itself.

## Metrics and alerts

Key metrics: `nfsync_configured`, `nfsync_config_version`, `nfsync_stale_seconds`,
`nfsync_enforcement{mode}`, `nfsync_policy_state{policy,state}`, `nfsync_list_prefixes{list,family}`,
`nfsync_reconcile_total{result}`, `nfsync_rollbacks_total`, `nfsync_drift_events_total`,
`nfsync_revoked_flows_total`, `nfsync_revocation_capability{method}`.

```yaml
groups:
  - name: nfsync
    rules:
      - alert: NfsyncNotConfigured
        expr: nfsync_configured == 0
        for: 10m
      - alert: NfsyncStale
        expr: nfsync_stale_seconds > 3600
        for: 5m
      - alert: NfsyncNoSourceContactSinceStart
        expr: nfsync_configured == 1 unless on(instance, job) nfsync_source_last_success_timestamp_seconds
        for: 1h
      - alert: NfsyncRollback
        expr: increase(nfsync_rollbacks_total[1h]) > 0
      - alert: NfsyncFailedOpen
        expr: nfsync_enforcement{mode="open"} == 1
      - alert: NfsyncReconcileErrors
        expr: increase(nfsync_reconcile_total{result="error"}[30m]) > 0 and on(instance, job) increase(nfsync_reconcile_total{result=~"success|unchanged"}[30m]) == 0
        for: 30m
```

Proxy mode adds: agent `nfsync_proxy_applied == 0`,
`increase(nfsync_proxy_handoff_total{result="rejected"}[1h]) > 0`; proxy
`nfsync_proxy_listener_state{state!="enforcing"} == 1`, `nfsync_proxy_server_up == 0`,
`increase(nfsync_proxy_limit_reached_total[15m]) > 0`.

Remote scraping needs `listen` on a reachable address **and** a safe-list entry for the scrapers:

```json
"listen": "0.0.0.0:9180",
"safe_list": [ { "name": "prometheus", "proto": "tcp", "ports": [9180], "sources": ["10.0.9.0/28"] } ]
```

## Recommended production config

From docs/operations.md: infrastructure ports in the safe list, policies only for public ingress;
`agent.json` in the image or delivered by user data followed by `systemctl start
nfsync-baseline.service nfsync.service`; no `max_staleness` (or `closed_new`) on long-lived
connection ports; `rollback.on_list_changes: true` + a readiness `rollback.command`; mask
`nftables.service`; size conntrack (`nf_conntrack_max` vs `nf_conntrack_count` at peak).

<!-- nfsync-check: agent -->
```json
{
  "environment": "prod",
  "source": { "url": "s3://acme-nfsync/prod/", "region": "eu-west-1" },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": {
    "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by nfsync keygen>" } ]
  },
  "safe_list": [
    { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] },
    { "name": "lb-health", "proto": "tcp", "ports": [8080], "sources": ["10.0.0.0/16"] },
    { "name": "prometheus", "proto": "tcp", "ports": [9180], "sources": ["10.0.9.0/28"] }
  ],
  "default_inbound": "drop",
  "allow_fail_open": false,
  "listen": "0.0.0.0:9180",
  "rollback": {
    "window": "30s",
    "on_list_changes": true,
    "command": ["/usr/bin/curl", "-fsS", "--max-time", "3", "http://10.0.1.5:8080/health"]
  },
  "revocation": { "enabled": true, "methods": ["rules", "conntrack", "sockets"], "max_conntrack_percent": 20 },
  "log": { "format": "json" }
}
```
