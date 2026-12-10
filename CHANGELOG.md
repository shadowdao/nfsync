# Changelog

All notable changes to nfsync are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.x.0) may change the
manifest format, agent settings or command-line interface; such changes are listed under
**Changed** with migration notes.

## [0.3.1] - 2026-12-10

### Added

- Terraform module `nfsync-proxy`: a `protocol` per entry in `listeners` (`TCP`, the default,
  `UDP`, or `TCP_UDP` for both on one port), with target groups and security-group rules to
  match, so UDP listeners of the proxy can sit behind the module's NLB. UDP target groups always
  preserve the client address. Existing TCP listeners keep their target groups and rules. The
  module has mocked plan tests (`terraform test`, part of `make tf-validate`).

### Documentation

- `docs/aws-nlb-proxy.md`: a section on UDP listeners behind an NLB (client address, health checks,
  flow timeouts, security groups).

## [0.3.0] - 2026-12-10

The built-in proxy ([docs/design/builtin-proxy.md](docs/design/builtin-proxy.md)): proxy mode no
longer drives HAProxy. `nfsync proxy` is a TCP and UDP proxy in the same binary, run as its own
unprivileged service, and the agent hands it the manifest's proxy stanza and lists.

### Changed

- **Proxy mode uses the built-in proxy; HAProxy is no longer supported.** The agent compiles the
  proxy stanza and the lists its listeners use into `/run/nfsync/proxy/config.json` and waits for
  `nfsync-proxy.service` to acknowledge it (`proxy.check_timeout`); a config the proxy rejects
  (for example a listener port it cannot bind) is reported and rolled back like a failed apply.
  Migration: install `nfsync-proxy.service` and its sysusers file from `packaging/`, enable it,
  stop and disable HAProxy, and remove `proxy.haproxy_bin`, `proxy.config_dir` and
  `proxy.reload_command` from the agent config: they are now rejected. Manifests need no change.
- Backend server DNS names are resolved by the proxy at load and every `resolve_interval`
  (default 30s). An unresolvable name marks the server down instead of rejecting the manifest.
- Terraform module: the target groups health-check the proxy's `/healthz` on port 9181, which
  accepts the NLB's PROXY v2 header, so the same HTTP check works with
  `client_ip_mode = "proxy_protocol_v2"`. `health_check.on_traffic_port` is removed. The agent's
  status endpoint listens on `127.0.0.1:9180` only.
- AMI: no HAProxy package; `nfsync-proxy.service` is installed and enabled, and
  `nfsync-configure` sets its `GOMEMLIMIT` to 75% of the instance's memory. The Packer variables
  `haproxy_version` and `haproxy_nofile` and the `haproxy` tag are removed.

### Added

- `nfsync proxy`: listeners with optional PROXY v1/v2 headers, allow and deny lists evaluated per
  connection, round-robin/least-connections/source balancing, active TCP health checks,
  connect/idle/header timeouts, and per-listener (`max_connections`) and global
  (`proxy.max_connections`) connection limits.
- Revocation in the proxy: a list change closes established connections of clients that become
  denied, bounded by the listener's `revocation` settings and the agent's `revocation.methods`
  (new method `proxy`).
- Staleness and failure modes on proxy listeners (`max_staleness`, `on_failure`), as on filter
  policies. Staleness keeps counting while the agent is stopped: the agent writes
  `freshness.json` and the proxy reads it.
- Zero-downtime upgrades: `systemctl reload nfsync-proxy` (`nfsync proxy reload`) starts the new
  binary with the listening sockets inherited, and the old process drains its connections for up
  to `--upgrade-drain-timeout` (default 1h). `systemctl restart` drains for `--drain-timeout` after
  `--stop-grace`.
- The proxy's own HTTP endpoint (default `127.0.0.1:9181`, PROXY header optional): `/healthz`,
  `/status` and `/metrics` (`nfsync_proxy_*` connection, byte, verdict, backend and revocation
  metrics).
- Connection events (`proxy.log_connections`: `all` by default, `denied` or `none`, rate-limited
  by `proxy.log_rate`): `proxy_conn`, `proxy_revoke`, `proxy_limit`, `proxy_stale`,
  `proxy_server_state`, `proxy_config`, `proxy_drain`, `proxy_upgrade`, `proxy_suppressed`.
- `nfsync-proxy.service` keeps `CAP_NET_BIND_SERVICE` so listeners can use ports below 1024.
- TCP keepalive on client connections (idle 60s, then 4 probes 15s apart); none towards
  servers, as with the HAProxy config 0.2.0 rendered. Listening sockets use the largest accept
  backlog the kernel allows (`net.core.somaxconn`).
- Proxy balancing beyond the HAProxy config 0.2.0 rendered: server `weight`, `backup` and
  `max_connections` (connections over it wait in a FIFO queue for `timeouts.queue`), backend
  `slow_start`, health check types `tcp` with `send`/`expect`, `http` and `udp`, a check `port` and
  `tls`, and `nfsync proxy server drain|ready` to take a server out of rotation at run time.
- A Claude skill (`skills/nfsync`, released as `nfsync-skill_<version>.zip` and listed in
  `SHA256SUMS`): Claude asks about the planned usage, recommends a setup with reasons, and helps
  build, sign and publish the lists and configure the agents and proxy
  ([skills/README.md](skills/README.md)).
- Listener `routes`: the backend is chosen by the TLS server name (SNI) without terminating TLS.
- Listener `per_client` limits: concurrent and new connections per client address.
- UDP listeners (`mode: "udp"`): per-client flows with an idle timeout (`timeouts.udp`), filtered,
  limited and balanced like TCP connections ([docs/proxy-mode.md](docs/proxy-mode.md#udp)).
- The proxy runs on one `epoll` event loop per CPU (design note section 4.6) instead of two
  goroutines per connection: on `c7g.large` it accepts about 32,000 new connections per second,
  as HAProxy 3.2 does, with the same CPU per connection and the same p99 latency (the goroutine
  model reached 20,000).
- Load test against HAProxy 3.2 (`test/load/`, design note section 8.4; sizing in
  [docs/aws-nlb-proxy.md](docs/aws-nlb-proxy.md#sizing)).

### Removed

- The HAProxy applier, its systemd drop-in (`haproxy.service.d/nfsync.conf`) and the AMI's
  HAProxy drop-in.

## [0.2.0] - 2026-12-09

Fixes and options from the pre-pilot code review in
[issue #1](https://github.com/shadowdao/nfsync/issues/1) (Consul servers and Envoy gateways in AWS
auto-scaling groups), structured log events and drop logging. New guide:
[docs/operations.md](docs/operations.md).

### Fixed

- systemd: a config written after the boot firewall unit ran (by user data or cloud-init) left the
  host unfiltered and the agent never started: `nfsync-baseline.service` failed, and
  `nfsync.service` was skipped because it `Requires=` it. The baseline unit now has
  `ConditionPathExists=/etc/nfsync/agent.json`, and `nfsync.service` only `Wants=` it; the agent
  applies last-known-good or the baseline itself and retries every 5s until the config exists.
  ([#1](https://github.com/shadowdao/nfsync/issues/1), item 1)
- A restart of `nfsync run` that found last-known-good unusable replaced the enforced rules with the
  baseline. It now keeps the ruleset in the kernel if it carries exactly the current safe list, and
  reports the problem in `/status`. (#1, item 8)
- Consul source: reads failed while the cluster had no leader. A read that fails with a server
  error is now retried once with `?stale`. (#1, item 8)
- A publish between the manifest and signature reads (a torn read) reported a signature error until
  the next pass. Both are now read once more first. (#1, item 8)

### Added

- Structured log events: `log.format: "json"` (`NFSYNC_LOG_FORMAT`, `--log-format`) writes one JSON
  object per line, and every significant line carries a stable `event` field (`config_applied`,
  `reconcile_failed`, `rollback`, `policy_state`, `drift_repaired`, `revocation`, `drop`, ...).
  Catalogue and log-shipping recipes (CloudWatch, Graylog, Datadog) in
  [docs/agent-config.md](docs/agent-config.md#logs).
- Drop logging (`log.drops`, off by default): each drop rule gets a rate-limited nftables
  `log group` twin, and the agent turns the packets into `drop` events with the rule, policy,
  addresses and ports, capped by `max_events_per_second`. `/status` `drop_logging`; metrics
  `nfsync_drop_events_total`, `nfsync_drop_events_suppressed_total`,
  `nfsync_drop_log_overruns_total`.
- `on_failure: "closed_new"` for policies: after `max_staleness`, drop new connections to the
  policy's ports but keep established ones, instead of cutting every connection as `closed` does.
  New `/status` and metrics state `failed_closed_new`. (#1, item 3)
- `rollback.on_list_changes` (agent config, default `false`; `NFSYNC_ROLLBACK_ON_LIST_CHANGES`,
  `--rollback-on-list-changes`): run the rollback self-check after list-only changes too, so for
  example an allow list that drops the load balancer's health checks is rolled back. (#1, item 4)
- `nfsync seed-state`: fetch and verify the current manifest into `state_dir` without touching the
  firewall, to bake last-known-good into machine images. New instances then have a policy, and an
  anti-rollback floor, even when the source is down at launch. (#1, item 2)
- [docs/operations.md](docs/operations.md): boot and config delivery, new instances during source
  outages, staleness and long-lived connections, revocation and a safe-list checklist for clustered
  services, rollback self-check limits, drift repair and `nftables.service`, conntrack sizing,
  Consul token file ownership, and a pre-pilot checklist. (#1, items 2, 6, 7, 8)

### Changed

- Security model and spec: the manifest signing key can open any port outside the safe list (a
  `deny_listed` policy accepts every source it doesn't deny); the spec's "remote can never loosen"
  now says what it covers. No local per-port ceiling yet. (#1, item 5)
- Spec sections 6, 7, 9 and 13 updated to match the code (decision D25).
- Log line "structural change applied; running self-check" is now "change applied; running
  self-check".
- "POLICY FAILED OPEN" is logged once when a policy fails open (a `policy_state` event), not on
  every pass; failing closed is now logged too.

### Deprecated

- Proxy mode's HAProxy integration. It will be replaced by a proxy built into nfsync
  (`nfsync proxy`, a separate unprivileged service), planned for 0.3.0; HAProxy will then no longer
  be needed or managed. Design: [docs/design/builtin-proxy.md](docs/design/builtin-proxy.md).

## [0.1.1] - 2026-12-09

### Fixed

- Packer: intermittent AMI build failure (exit 141: SIGPIPE from `haproxy -vv | head`).
- Terraform module: new output `ssm_endpoint_security_group_id`. With `create_ssm_endpoint`, the
  endpoint's private DNS applies to the whole VPC but its security group admits only the proxy
  hosts; other instances that use SSM need a 443 rule on it.
- Proxy mode docs: stop a distribution-started HAProxy (Debian/Ubuntu) before nfsync takes over.
- Container image: the index carries `org.opencontainers.image.source`, so GHCR links the package
  to the repository.
- Integration test `TestElementTimeoutExpiresInKernel` no longer flakes when the kernel expires an
  element one tick before its wall-clock time (seen on arm64).

### Changed

- Release notes include this changelog's section for the version.

## [0.1.0] - 2026-12-09

First public release.

### Filter mode (nftables)

- Signed manifests (Ed25519 detached signatures, multiple trusted keys) with content-addressed list
  files; an agent pulls, verifies, validates and applies them to `table inet nfsync`.
- Sources: file, HTTPS, S3 (and S3-compatible), Consul KV; per-list source overrides; pull trigger
  with jitter and Consul blocking-query watch trigger.
- Policies by port and protocol: `deny_listed`, `allow_listed` and combinations; local safe list that
  always wins; drop-all baseline at boot until a verified config is enforced; last-known-good restored
  early in boot.
- Leak-free updates on every supported kernel (4.18 to 7.x): element deltas where they are proven
  safe, staged set rebuilds otherwise; the datapath test sends traffic from an always-denied address
  throughout updates and requires zero packets through (decisions D16-D22).
- Per-entry expiry (`# expires=<RFC3339>`) enforced with kernel element timeouts.
- Revocation of established flows when an address becomes denied: conntrack entries and local
  sockets (`SOCK_DESTROY`).
- Rollback timer with a self-check after structural changes; drift detection and repair.
- `/healthz`, `/status` (JSON) and Prometheus `/metrics` on a local listener.
- Authoring commands: `keygen`, `sign`, `hash`, `validate`, `render`, `build`, `diff`, `publish`,
  `schema`; JSON Schemas for the manifest and the agent config.

### Proxy mode (HAProxy)

- `mode: "proxy"` renders an HAProxy configuration from the manifest's `proxy` stanza (TCP
  listeners, backends with health checks, optional PROXY protocol v2 in and out, per-listener
  allow/deny lists enforced by HAProxy on the PROXY source address), validates it with `haproxy -c`
  before touching nftables, swaps it in atomically and reloads; a failed reload rolls back both.
- systemd drop-ins for the sandboxed unit and the distribution's HAProxy unit.

### Packaging and deployment

- Static binaries for Linux amd64 and arm64 in reproducible zips with a GPG-signed `SHA256SUMS`.
- Multi-arch container image (`ghcr.io/shadowdao/nfsync`) holding the exact released binary, and
  Kubernetes manifests (DaemonSet with host networking, `NET_ADMIN` only, cleanup DaemonSet);
  `nfsync healthcheck` and `nfsync delete-table` for containers.
- AWS: Packer template for an AL2023 proxy AMI, Terraform module for NLB -> proxy hosts -> service,
  and a deployment guide (client IP preservation vs PROXY protocol, sizing, costs, WAF).

### Security hardening (pre-release audit)

A security review before publication tightened several defaults. Configs that loaded in
pre-release builds may now be refused at startup:

- Weak (small-order) Ed25519 public keys, such as an all-zero placeholder, are refused as trusted
  keys.
- `state_dir` and the proxy `config_dir` must be owned by root (or the agent's user) and not
  group/world-writable, including their parents (sticky directories like `/tmp` are allowed).
- `nfsync delete-table` refuses a table without nfsync's marker chain unless `--force` is given.
- HTTPS sources and `publish` no longer follow redirects to plain HTTP; the Consul client follows no
  redirects (the token is never forwarded).
- `/status` and logs redact credentials and query strings in URLs; the status listener has full
  timeouts and logs a warning when bound to a non-loopback address.
- Commands the agent runs (`haproxy -c`, reload, rollback self-check) no longer inherit Consul or
  AWS credential variables.
- systemd units: stricter sandbox; `/etc/nfsync` is mode 0700.
- A source that keeps serving a manifest past its `expires` (unchanged or `304`) no longer counts as
  reachable: `max_staleness` applies and `last_error` says so.
- The manifest is limited to 16 MiB and its signature to 4 KiB while downloading, before
  verification; `nfsync build` refuses larger manifests.
- Reusing the last applied `version` with different content is refused (publish with a higher
  version; `force_version` overrides).
- `golang.org/x/net` updated to v0.64.0.

The threat model is in [docs/security-model.md](docs/security-model.md).

### Supported platforms

Tested on Ubuntu 22.04/24.04, Debian 12/13, Amazon Linux 2023, AlmaLinux and Rocky Linux 8 and 9,
on amd64 and arm64 (kernels 4.18, 5.14, 6.1, 6.8, 6.12, 6.18, 7.0). See the README for per-kernel
differences.

[0.3.1]: https://github.com/shadowdao/nfsync/releases/tag/v0.3.1
[0.3.0]: https://github.com/shadowdao/nfsync/releases/tag/v0.3.0
[0.2.0]: https://github.com/shadowdao/nfsync/releases/tag/v0.2.0
[0.1.1]: https://github.com/shadowdao/nfsync/releases/tag/v0.1.1
[0.1.0]: https://github.com/shadowdao/nfsync/releases/tag/v0.1.0
