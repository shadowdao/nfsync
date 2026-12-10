# nfsync

nfsync keeps nftables IP filtering (allow lists and block lists) in sync across many Linux hosts.
You author policies and IP lists in git, sign them, and publish them to a file share, a web server,
an S3 bucket or Consul KV. An agent on each host pulls the published config, checks it, and applies it to the
kernel atomically. Nothing is redeployed and no cloud firewall API is involved.

> **Status: 0.x, early release.** nfsync is tested on real hosts across 4.18–7.x kernels (see
> [Supported platforms](#install)), but it is young: until 1.0, a minor release (0.x.0) may change the
> manifest format, agent settings or command line, with migration notes in the
> [changelog](CHANGELOG.md). Patch releases (0.x.y) don't. Read [Known limitations](#known-limitations)
> before relying on it, and roll out to a canary group first. The design is in
> [`nfsync-spec.md`](nfsync-spec.md); section 18 records the decisions.

## Why

- Cloud security groups have rule limits, are tied to one provider, and need API access or a deploy to
  change.
- nfsync works the same on AWS, other clouds and bare metal: anything running Linux with nf_tables.
- Lists are reviewed in pull requests, validated in CI, signed, and versioned. Hosts only ever enforce
  a config that a trusted key signed.

## How it works

```
 author (git + CI)                   publish                       every host
 ─────────────────                   ───────                       ──────────
 policies + IP lists  ── sign ──►  config.json        ◄── pull ──  nfsync agent
                                    config.json.sig                 verify → validate → apply
                                    lists/<name>.<sha256>.txt       (one atomic nftables transaction)
```

On every pass the agent:

1. Fetches `config.json` (skipped cheaply if unchanged) and its detached signature `config.json.sig`.
2. Verifies the ed25519 signature **before** parsing anything, then checks the environment name, the
   expiry date and that the version is not older than the last applied one (nor the same version with different content).
3. Downloads only the lists whose sha256 it doesn't already have, and checks each hash.
4. Validates everything (unknown fields, missing lists, empty allow lists, overlapping ports, ...).
5. Renders the ruleset and applies it to the kernel in one atomic transaction.
6. Saves the bundle as *last-known-good*, so a reboot or a source outage keeps enforcing it.

If any step fails, the running rules stay exactly as they were and the error shows up in `/status`.

### What gets enforced

nfsync owns one table, `table inet nfsync`, and never touches other tables, so it coexists with
Docker, Kubernetes, fail2ban and firewalld. For traffic addressed to the host, evaluation order is:

1. Loopback and essential ICMP/ICMPv6/DHCP: accepted.
2. **Safe list** (local only, never from the remote config): accepted. This keeps SSH, health checks
   and the like reachable no matter what the remote config says.
3. Per policy, on the policy's ports: **deny** lists drop, then **allow** lists accept, then the
   policy's default (`allow_listed` drops, `deny_listed` accepts).
4. Established and related traffic: accepted.
5. Everything else: dropped (or accepted with `default_inbound: accept`).

Policies are checked on every packet, before established traffic is accepted. So blocking an IP also
cuts its connections that are already open, on the very next packet.

Filtering happens before Docker or kube-proxy redirect traffic to containers. Ports published by
containers and Kubernetes NodePorts are therefore filtered on the port the client actually used.

### Proxy mode

For services that can't run the agent (managed databases, appliances), `mode: "proxy"` runs nfsync on
a fleet of proxy hosts behind a load balancer: the same nftables filtering, plus the built-in TCP
proxy (`nfsync proxy`, same binary, its own unprivileged service) serving the manifest's `proxy`
stanza. The agent hands the proxy its config after nftables is applied; the proxy applies it in place
and enforces the listeners' allow and deny lists on the client address, also from a PROXY protocol
header, with revocation and staleness handling like nftables. The proxy's `/healthz` turns `200` only
once it serves a config the agent handed over in this boot, so a load balancer sends traffic to a
host only when it filters and proxies. Agent restarts don't touch proxied connections, and
`systemctl reload nfsync-proxy` upgrades the proxy without closing its ports. See
[docs/proxy-mode.md](docs/proxy-mode.md).

### Failure behaviour

| Situation | What happens |
|---|---|
| First boot, nothing applied yet | Baseline: drop all inbound except the safe list. `/healthz` returns 503 until a valid manifest arrives, so instances launched during a source outage stay out of service; see [operations.md](docs/operations.md#new-instances-and-source-outages). |
| Config source unreachable | Keep enforcing last-known-good. Healthy, but `/status` reports `stale_seconds`. |
| New config is invalid, badly signed or tampered | Rejected; running rules unchanged; error in `/status`. |
| Agent crashes or restarts | Kernel rules stay in place. A restart that finds last-known-good unusable keeps the rules in the kernel (if they carry the current safe list) rather than falling back to the baseline. |
| Host reboots | `nfsync-baseline.service` restores last-known-good early in boot (re-verified), otherwise the baseline. |
| A policy's `max_staleness` is exceeded | That policy fails closed, dropping established connections too; `closed_new` drops only new ones; `open` only if the local config allows it. |

## Install

nfsync ships like Terraform: a single statically linked binary with no runtime dependencies. It talks
to the kernel over netlink, so even the `nft` tool is optional. Supported: Ubuntu 20.04+, Debian 11+,
Amazon Linux 2023+, AlmaLinux 8+, Rocky Linux 8+, on `amd64` and `arm64`. It needs `CAP_NET_ADMIN`.

Minimum kernel: 4.18 (EL8). Every feature works there; the integration suite runs on EL8 (4.18),
EL9 (5.14), Debian 12 (6.1), Ubuntu 22.04/24.04 and Debian 13. Differences on older kernels:

| Feature | 4.18 (EL8) | 5.x and later |
| --- | --- | --- |
| Consistent read-back of the table (drift check, self-check, element-update planning) | yes | yes |
| List updates | the changed set is rebuilt (~135–160 ms for 50k IPv4 + 10k IPv6 entries, measured on 7.3 with the 4.18 path forced; rule counters reset); unchanged lists are not touched | written as deltas (only the changed entries; ~20 ms for one entry in 50k); a set whose update would re-add addresses it already covers (an entry's expiry extended, or a range merged, split, widened or narrowed) is rebuilt instead (~125–165 ms, rule counters reset) |
| Per-element timeouts for expiring list entries | yes; removed by the set's garbage collector, up to ~1 s late | yes; millisecond precision |
| Revocation: conntrack flows and local sockets (`SOCK_DESTROY`) | yes | yes |
| Kernel error detail when a ruleset is rejected | errno only | errno plus the kernel's message |

Download from the [GitHub releases](https://github.com/shadowdao/nfsync/releases) and verify the
checksums' signature with the release signing key
([`docs/release-signing-key.asc`](docs/release-signing-key.asc), fingerprint
`997F 4330 460F BB04 B967  FF0E 5F40 5008 8E14 57E9`):

```sh
v=0.3.1 arch=amd64                                       # or arm64
base=https://github.com/shadowdao/nfsync/releases/download/v$v
curl -fLO "$base/nfsync_${v}_linux_${arch}.zip"
curl -fLO "$base/nfsync_${v}_SHA256SUMS"
curl -fLO "$base/nfsync_${v}_SHA256SUMS.sig"
gpg --import docs/release-signing-key.asc                # once
gpg --verify "nfsync_${v}_SHA256SUMS.sig" "nfsync_${v}_SHA256SUMS"
sha256sum --ignore-missing -c "nfsync_${v}_SHA256SUMS"
unzip "nfsync_${v}_linux_${arch}.zip" nfsync && install -m 0755 nfsync /usr/bin/nfsync
```

Then add a config and the systemd units (both optional: the binary runs on its own too):

```sh
install -d -m 0700 /etc/nfsync
install -m 0600 packaging/examples/agent.json /etc/nfsync/agent.json   # then edit it
install -m 0644 packaging/systemd/*.service /etc/systemd/system/
systemctl enable --now nfsync-baseline.service nfsync.service
```

Proxy mode also needs `nfsync-proxy.service`, its system user (`packaging/sysusers.d/`) and the
agent's drop-in in `packaging/systemd/nfsync.service.d/`; see
[docs/proxy-mode.md](docs/proxy-mode.md#install).

### Container image (Kubernetes nodes)

Each release is also a multi-arch (`amd64`, `arm64`) image holding exactly the released binary on
distroless, for filter mode on Kubernetes nodes (a DaemonSet with host networking) or any container
host (`--network host --cap-add NET_ADMIN`):

```sh
docker pull ghcr.io/shadowdao/nfsync:0.3.1
kubectl apply -k deploy/kubernetes/       # after editing deploy/kubernetes/agent.json, see below
```

Read [docs/kubernetes.md](docs/kubernetes.md) before deploying: what a node firewall can break, the
safe list a node needs, rollout and removal, and how to check the image's binary against the signed
`SHA256SUMS`. Manifests: [`deploy/kubernetes/`](deploy/kubernetes/README.md).

Build from source with Go 1.27+: `make build` (host) or `make dist` (release zips for both
architectures plus `SHA256SUMS`, reproducible).

## Quick start

On your workstation or in CI:

```sh
nfsync keygen --key-id prod-2026 --out prod-2026.pem    # keep the .pem secret; prints the public key
nfsync hash lists/blocklist.txt                         # sha256 to put in config.json
nfsync validate config.json                             # offline checks, with JSON paths in errors
nfsync sign --key prod-2026.pem config.json             # writes config.json.sig
```

Then publish the files to your source (see the source guides below) and point the agents at it in
`/etc/nfsync/agent.json`:

```json
{
  "environment": "prod",
  "source": { "url": "https://config.example.com/nfsync/prod/" },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by keygen>" } ] },
  "safe_list": [ { "name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"] } ]
}
```

On a host:

```sh
nfsync render --config /etc/nfsync/agent.json config.json   # dry run: print the ruleset
nfsync run --once                                           # one reconcile, then exit
nfsync status                                               # what the running agent enforces
```

## Documentation

- [Config sources](docs/sources/README.md): how the agent finds the config, and what to publish.
  - [Local directory (`file`)](docs/sources/file.md)
  - [HTTP / HTTPS (`http`)](docs/sources/http.md)
  - [S3, Cloudflare R2, MinIO (`s3`)](docs/sources/s3.md)
  - [Consul KV (`consul`)](docs/sources/consul.md), with the `watch` trigger for near-instant updates
- [Agent configuration reference](docs/agent-config.md): every setting, its env var and default.
- [Logs and drop logging](docs/agent-config.md#logs): JSON events, logging blocked traffic, and
  shipping logs to CloudWatch, Graylog or Datadog.
- [Running in production](docs/operations.md): boot and config delivery, new instances during
  source outages, long-lived connections, safe lists for clustered services, conntrack, drift.
- [Writing and publishing a config](docs/publishing.md): manifest, lists, signing, publish order.
- [Proxy mode](docs/proxy-mode.md): nfsync and its built-in proxy in front of services that can't
  run the agent (topology, install, PROXY protocol, the `proxy` stanza, failure behaviour, metrics,
  upgrades, UDP).
  - [On AWS: NLB → proxy hosts → service](docs/aws-nlb-proxy.md): client IP, health checks, Terraform, sizing, costs, WAF
    - [Proxy AMI (Packer)](packaging/packer/README.md) and [Terraform module](deploy/terraform/modules/nfsync-proxy/README.md) ([example](deploy/terraform/examples/basic/README.md))
- [Kubernetes nodes](docs/kubernetes.md): the container image, DaemonSet, what is and isn't
  filtered on a node, safe list per CNI, rollout, removal.
- [Design specification](nfsync-spec.md); [built-in proxy design note](docs/design/builtin-proxy.md)
- [Claude skill](skills/README.md): lets Claude plan a deployment with you (filter or proxy mode,
  source, signing, failure behaviour, sizing), scaffold and build the project, sign, publish and
  configure the agents.

## Commands

| Command | Purpose |
|---|---|
| `nfsync run [--once]` | The agent: reconcile on a timer (or once), serve `/healthz` and `/status`, repair drift. |
| `nfsync proxy` | Proxy mode: the built-in TCP proxy (`nfsync-proxy.service`). `nfsync proxy reload --pid PID` upgrades a running proxy to the binary on disk without closing its ports (`systemctl reload nfsync-proxy`). |
| `nfsync apply-baseline` | Early-boot oneshot: last-known-good if valid, otherwise drop-all plus the safe list. |
| `nfsync seed-state` | Fetch and verify the current manifest into `state_dir` without touching the firewall, to bake last-known-good into a machine image. |
| `nfsync status` | Print the local agent's `/status` (from `$NFSYNC_LISTEN`, default `127.0.0.1:9180`). |
| `nfsync healthcheck [--live]` | Container probes: exit 0 iff `/healthz` is 200 (`--live`: the agent answers at all). |
| `nfsync delete-table` | Uninstall: delete the agent's table (`--table-name`, default `nfsync`) and nothing else. Stop the agent first. Refuses a table without nfsync's marker chain unless `--force` is given. |
| `nfsync validate <config.json>` | Offline validation; checks local list files and hashes too. |
| `nfsync render <config.json>` | Print the nftables ruleset for a config (or `--baseline`; `--proxy` prints the `config.json` the agent would hand over to the proxy). |
| `nfsync keygen` / `sign` / `hash` | Signing keys, detached signatures, list hashes. |
| `nfsync build <project-dir> --out DIR` | CI: normalize lists, write a content-addressed release with `config.json` (and `.sig` with `--sign-key`), with safety warnings. |
| `nfsync diff <old> <new>` | CI: policy and per-list prefix changes between two releases or published locations (`--format markdown` for PR comments). |
| `nfsync publish <release-dir> --dest URL` | CI: verify a release, then upload lists, signature and manifest in that order to `file://`, `s3://`, `https://` (PUT) or `consul://`. |
| `nfsync schema [--agent]` | JSON Schema for the manifest (or the agent config). |

See [publishing.md](docs/publishing.md#building-a-release) for the project format and a CI example.

## Known limitations

- **Pre-1.0 interfaces.** The manifest (`schema_version: 1`), agent settings and CLI may still change
  in a minor release; pin a version and read the changelog before upgrading.
- **What is filtered.** Traffic addressed to the host itself (`fib daddr type local`: host services,
  NodePorts, hostPorts, hostNetwork pods). Forwarded and routed traffic, including traffic to pod IPs
  on Kubernetes nodes, is not filtered. On Kubernetes, eBPF datapaths (Cilium, Calico eBPF) may handle
  NodePort traffic before nfsync sees it; this is untested.
- **Update cost on some changes.** Small list changes are applied as element deltas (~20 ms for a
  50k-entry list). A change that reshapes the range covering an address that stays listed (renewing
  an expiry, two neighbouring entries merging into one prefix), and every list change on kernels
  before 5.0 (EL8), rebuilds the set instead (~130–160 ms for 50k + 10k entries) and resets its rule
  counters. This avoids kernel bugs that otherwise let packets through during the update (decisions
  D19–D22). During a rebuild, external readers such as `nft list ruleset` can see intermediate
  states; each still enforces either the old or the new policy.
- **EL8 (kernel 4.18).** Expiring entries are removed by the kernel's garbage collector up to about
  a second late, and rejected rulesets report an errno without the kernel's message.
- **Proxy mode** forwards TCP byte streams (routing by TLS server name without terminating TLS)
  and UDP datagrams: no HTTP mode, no TLS termination, and servers see the proxy's address unless
  they accept PROXY v2 headers (TCP and, per datagram, UDP). A crash of the proxy drops every proxied connection on that host (systemd restarts it
  after a second); planned upgrades with `systemctl reload nfsync-proxy` keep connections. The proxy
  is new code on an internet-facing path (behind the load balancer and nftables); see
  [docs/proxy-mode.md](docs/proxy-mode.md).
- **Agent config changes** (`agent.json`) take effect on restart and don't go through the rollback
  self-check; roll them out to a canary group first. Manifest changes do get the self-check.
- **The signing key controls every port outside the safe list.** A signed manifest can open a port
  the local config would drop (a `deny_listed` policy accepts everyone not denied); there is no local
  per-port ceiling yet. See [docs/security-model.md](docs/security-model.md#signing-key-holder).
- **Drift repair is periodic.** Something that flushes the whole ruleset (a restart of
  `nftables.service`) leaves the host unfiltered until the next drift check (`30s` by default).
- **Field experience.** Tests ran on fresh cloud instances, CI runners and a kind cluster, not yet on
  long-running production fleets. Reports are welcome.

## Security

nfsync runs as root and decides what reaches your hosts (the proxy-mode proxy runs as its own
unprivileged user). The threat model and what the signature
covers are in [docs/security-model.md](docs/security-model.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), never in a public issue.

## Contributing

Issues and pull requests are welcome on GitHub; see [CONTRIBUTING.md](CONTRIBUTING.md) for how changes
are tested and merged, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Development

```sh
make test            # unit tests, no privileges
make integration     # real nftables in a disposable Docker container (CAP_NET_ADMIN)
make s3-integration  # S3 source against MinIO in Docker
make proxy-integration  # proxy mode: agent + built-in proxy + nftables in Docker
make systemd-integration  # the units from packaging/ under a real systemd (privileged container)
```

CI runs the unit and integration tests on `amd64` and `arm64`, plus `govulncheck` on every change
and weekly.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
