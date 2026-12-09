# Changelog

All notable changes to nfsync are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.x.0) may change the
manifest format, agent settings or command-line interface; such changes are listed under
**Changed** with migration notes.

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

### Supported platforms

Tested on Ubuntu 22.04/24.04, Debian 12/13, Amazon Linux 2023, AlmaLinux and Rocky Linux 8 and 9,
on amd64 and arm64 (kernels 4.18, 5.14, 6.1, 6.8, 6.12, 6.18, 7.0). See the README for per-kernel
differences.

[0.1.0]: https://github.com/shadowdao/nfsync/releases/tag/v0.1.0
