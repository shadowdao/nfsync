# Troubleshooting

Start with: `nfsync status | jq '.last_error, .stale_seconds, .source_last_success, .config_version'`,
`journalctl -u nfsync -n 100`, and in proxy mode `journalctl -u nfsync-proxy` and
`curl -s 127.0.0.1:9181/status`. A failed fetch, verification or validation never changes the
running rules; the host keeps last-known-good.

## Contents

- [Authoring and CI](#authoring-and-ci)
- [Agent: source and verification](#agent-source-and-verification)
- [Agent: enforcement](#agent-enforcement)
- [Proxy mode](#proxy-mode)

## Authoring and CI

| Message / symptom | Cause and fix |
|---|---|
| `nfsync.project.json: policies[0].modee: unknown field (did you mean "mode"?)` | Strict parsing; fix the key (same for manifests and agent.json). |
| `lists/x.txt:6: host bits set (did you mean 10.0.0.0/8?)` | Fix the entry, or `--strict=false` to mask with a warning. |
| `version N is not greater than the previous release's version M` | `--version` too low, clock skew, or two builds within the same second (the default version is Unix seconds); drop `--version`, or rebuild a second later. |
| `nfsync publish: release verification failed: release/config.json.sig missing: sign the release first` | Unsigned build; the user (or CI) rebuilds with `--sign-key` or runs `nfsync sign`. |
| `warning: ... deny list "x" contains 0.0.0.0/0 or ::/0 and blocks every client` | A feed or typo blocks everyone on those ports. Fix before publishing. |
| `warning: deny list "x" entry ... overlaps safe-list entry "ssh"` | The safe list wins for the overlap; remove the entry or accept it knowingly. |
| `warning: ... port N is not covered by a filter policy` | Proxy listener port without a policy: with `default_inbound: drop` only safe-list sources reach it. Add a policy (option A: client lists; option B: NLB subnets). |
| `warning: ... list is not referenced by any policy or proxy listener` | Unused list; remove it or reference it. |
| Size-change warning vs `--previous` | Truncated or runaway feed; inspect the feed before publishing. |
| `nfsync sign: key.pem: permissions 0644 are too open ... (chmod 600)` | The user should `chmod 600` the key file (Claude doesn't open it). |
| `nfsync publish: release verification failed: config.json.sig: signature key_id is not trusted: "x"` | Signed with a key not in `--agent-config`'s `signing.public_keys` (wrong key, or rotation not rolled out). |
| `nfsync publish: release verification failed: config.json: expires: manifest expired at ...` | Rebuild (fresh `--now`) and sign again. |
| `nfsync validate: environment: manifest is for environment "staging", this agent is "prod"` | Project `environment` ≠ agent's; build one project per environment. |
| Consul `value too large (HTTP 413 ...)` | List > 512 KiB: per-list `source` on S3/HTTPS. |
| Consul `the manifest changed since this publish read it (another publisher?)` | Concurrent publish; re-run `publish`. |
| `...agent.json: key "staging-2026": public key: invalid base64` | The template placeholder `<printed by nfsync keygen>` is still in the agent config; paste the public key keygen printed (or omit `--agent-config` for an unsigned trial build). |
| `nfsync render: ... signing.public_keys: at least one trusted ed25519 public key is required` | `render` reads an agent config (`--config`, default `/etc/nfsync/agent.json`); pass `--config project/agent.json`. |

## Agent: source and verification

| `last_error` / symptom | Cause and fix |
|---|---|
| `signature: ...` | Manifest and signature from different publishes (half-finished copy, CDN mixing versions, manual upload in wrong order), or the signing key isn't in `signing.public_keys`. Republish with `nfsync publish`; check keys. |
| `manifest is for environment "x", this agent is "y"` | Environment mismatch: wrong source prefix or project. |
| `source serves an expired manifest (version N expired at ...)` | CI stopped publishing; `expires` passed. Rebuild + publish; policies with `max_staleness` are falling to `on_failure`. |
| `version N already applied with different content; publish with a higher version` | Rebuilt with a pinned `--version`; rebuild without it. |
| Lower version refused | Anti-rollback; roll back by republishing old content with a higher version. |
| `fetch config.json: source: not found` | Wrong `source.url`/prefix, or nothing published yet (host stays in baseline). |
| `fetch list "x": source: not found` / `downloaded sha256 ... does not match` | Lists missing or edited after signing; republish with `nfsync publish` (lists are immutable). |
| HTTP `403 Forbidden` / S3 `AccessDenied` | Credentials/policy; S3 missing `s3:GetObject` (or `kms:Decrypt`), or object missing without `s3:ListBucket`. |
| S3 `no region configured`, `PermanentRedirect`, `AuthorizationHeaderMalformed` | Set `source.region` correctly. |
| S3 `no EC2 IMDS role found` | No credentials in the chain; attach an instance role. |
| `x509: certificate signed by unknown authority` | Install the CA in the system store; Consul: `source.consul.ca_file` (needs `consul+https://`). |
| Consul `permission denied (HTTP 403 ...)`, `consul token file ...` | Token missing/unreadable (must be root-owned `0600`) or policy lacks `read`. |
| `trigger.type "watch"` config error | `watch` only works with a `consul` source. |
| `stale_seconds` grows | Source unreachable, or (Consul watch) the manifest there is rejected. Hosts stay healthy on last-known-good. |
| Proxy settings `proxy.haproxy_bin`/`config_dir`/`reload_command` rejected | Removed in 0.3.0 (built-in proxy); delete them. |
| Manifest with 0.3.0 proxy fields rejected by some agents | Those agents run < 0.3.0; upgrade every agent reading the manifest first. |
| `state_dir` refused at start | `/var/lib/nfsync` or a parent not root-owned or group/other-writable. |

## Agent: enforcement

| Symptom | Cause and fix |
|---|---|
| Locked out / health checks fail on a new host | Host is in baseline (no valid manifest yet) and the safe list lacks the source. Fix the safe list (console/SSM), check with `render --baseline`. |
| `rollback` event, `last_rollback` in `/status` | A structural change (or any, with `on_list_changes`) failed the self-check; read `reason`. The same manifest isn't retried until a new one is published. |
| `allowlist_shrink_percent` rejection | Allow list shrank > 50% and ≥ 10 entries; confirm intent, publish in steps or raise the limit locally. |
| Manifest rejected for `on_failure: "open"` | Agent has `allow_fail_open: false`; use `closed_new` or grant locally. |
| Policy in `failed_closed` / `failed_closed_new` | `max_staleness` exceeded; restore the source. Established connections drop with `closed`. |
| Host briefly unfiltered after `nftables.service` restart | `flush ruleset` deleted the table; mask `nftables.service`, lower `drift_check_interval`. `drift_repaired` events. |
| `revocation_skipped` | `max_kills` or `max_conntrack_percent` reached; the block still applies. |
| `capabilities` shows `sockets=false` | Kernel without `CONFIG_INET_DIAG_DESTROY`; conntrack-only revocation. |
| `nf_conntrack: table full` in the kernel log | Raise `nf_conntrack_max` (and buckets). |
| Pings no longer answered | Echo-request isn't allowed by default; add a policy or safe-list entry. |

## Proxy mode

| Symptom | Check |
|---|---|
| Proxy `/healthz`: `no config from the agent yet` | `nfsync status`; agent in `mode: "proxy"`; manifest has a `proxy` stanza; `/run/nfsync/proxy/config.json` exists. |
| Agent `/healthz` 503, `proxy.process.running: false` | `systemctl status nfsync-proxy`; `proxy.status_dir` matches the proxy's `--status-dir`. |
| Manifests rolled back with a proxy error | `proxy.last_error` (agent `/status`), `last_handoff.error` (proxy `/status`), `proxy_config` events. A listener that can't bind: port in use, or < 1024 without `CAP_NET_BIND_SERVICE`. |
| `handoff dir` errors | `/run/nfsync/proxy` must be `root:nfsync-proxy` `2750` (the `proxy.conf` drop-in creates it). |
| Clients refused | `proxy_conn` events `verdict`/`reason`; `bad_header` on `accept_proxy`: upstream sends no/late PROXY header (`nfsync_proxy_header_errors_total{reason}`). |
| `no_server` | All servers down/unresolved: `backends[].servers[]` (`up`, `resolved`, `last_error`, `dns_error`). |
| Listener `state` not `enforcing` | Lists older than `max_staleness` (source down or agent stopped). |
| Connections hang at connect | Connection limit: `nfsync_proxy_limit_reached_total`, `proxy_limit` events; or backend queue (`reason: queue_timeout`). |
| Idle DB connections cut after ~350 s | NLB idle timeout; raise it, or keepalives. |
| `systemctl reload nfsync-proxy` fails | `proxy_upgrade` events; old process keeps serving; fix or `systemctl restart`. |
| High CPU at high connection counts to one server | Source-port exhaustion above ~10k concurrent per server address: widen `ip_local_port_range`, add server addresses, set server `max_connections`. |
