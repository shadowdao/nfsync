# Planning and recommendations

Decision tables for turning the interview answers into settings. Each row: answer → recommendation
→ why. Quote the reason to the user; the settings are documented in the other references.

## Contents

- [Where it runs: filter mode, proxy mode, Kubernetes](#where-it-runs)
- [Distribution and kernel](#distribution-and-kernel)
- [Lists: size, churn, expiry](#lists-size-churn-expiry)
- [Where releases are published](#where-releases-are-published)
- [Signing and key custody](#signing-and-key-custody)
- [Environments](#environments)
- [Failure posture](#failure-posture)
- [Revocation](#revocation)
- [Safe list](#safe-list)
- [Proxy mode: connection profile](#proxy-mode-connection-profile)
- [Proxy host sizing](#proxy-host-sizing)
- [Monitoring](#monitoring)
- [Recommendation write-up template](#recommendation-write-up-template)

## Where it runs

| Answer | Recommendation | Why |
|---|---|---|
| The protected hosts can run the agent (VMs, bare metal, instances) | **Filter mode** on those hosts (`mode` omitted = `filter`) | One hop less, nothing to size; per-packet filtering with revocation. |
| The service can't run the agent (RDS/managed DB, appliance, legacy host, other VPC) | **Proxy mode** on a small fleet of proxy hosts in front of it | Same nftables filtering on the proxy hosts plus the built-in proxy. |
| Proxy mode on AWS | NLB → ASG of proxy hosts (≥2 hosts in ≥2 AZs), the repo's AMI + Terraform module (`packaging/packer`, `deploy/terraform/modules/nfsync-proxy`) | Health check on the proxy's `/healthz` (9181) means "filters and proxies". See [proxy-mode.md](proxy-mode.md#aws-nlb). |
| Kubernetes nodes (NodePorts, hostPorts, hostNetwork, ingress on hostNetwork) | Filter mode as a DaemonSet (`deploy/kubernetes/`), `default_inbound: "accept"` | Pod IPs are **not** filtered (forwarded traffic); eBPF datapaths (Cilium/Calico eBPF) may bypass it (untested). Not a NetworkPolicy replacement. |
| HTTP service needing L7 rules (rate limits, WAF rules) | Not nfsync proxy mode (no HTTP mode, no TLS termination): ALB/CloudFront + WAF; nfsync filter mode on the service hosts can still add IP lists | WAF doesn't attach to NLBs. |
| A few dozen CIDRs that rarely change, AWS only | Security groups / prefix lists may be enough; nfsync fits when lists are large, change often, are shared with non-AWS hosts, or need revocation | Avoid running infrastructure you don't need. |
| UDP service that can run the agent | NLB UDP listener straight to the hosts + filter mode | Cheapest; no proxy. UDP proxy servers see the proxy's address. |

## Distribution and kernel

Supported: Ubuntu 20.04+, Debian 11+, Amazon Linux 2023+, AlmaLinux/Rocky 8+, `amd64`/`arm64`;
kernel ≥ 4.18; needs `CAP_NET_ADMIN`.

| Answer | Note for the plan |
|---|---|
| EL8 / kernel 4.18 | Every list change rebuilds the changed set (~130–160 ms for 50k+10k entries, counters reset); expiring entries removed up to ~1 s late; rejected rulesets report errno only. Fine for most uses. |
| Kernel 5.x+ | List changes applied as deltas (~20 ms for one entry in 50k). |
| `nftables.service` in use | Mask it (`systemctl disable --now nftables; systemctl mask nftables`) or make its rules file flush only its own tables: `flush ruleset` deletes nfsync's table until the next drift check (`drift_check_interval`, 30s). |
| Docker, kube-proxy, fail2ban, firewalld | Coexist: nfsync owns only `table inet nfsync`. Filtering happens before Docker/kube-proxy DNAT (on the port the client used). |
| Check revocation support | Startup log must report `sockets=true` (kernel `CONFIG_INET_DIAG_DESTROY`); otherwise conntrack only. |

## Lists: size, churn, expiry

| Answer | Recommendation |
|---|---|
| Static office/VPN/partner ranges | `allow_listed` policy on admin/partner ports, list file in git, reviewed by PR. |
| Large third-party threat feed (Spamhaus DROP, cloud ranges) | `deny_listed` policy; a scheduled CI job downloads and **commits** the feed so changes are reviewed and `build --previous` warns on size jumps (`--max-change-percent`, default 50). Tens of thousands of prefixes are fine (60k load in <100 ms). |
| Feed downloaded during the build | Allowed; then `--fail-on-warning` + `--max-change-percent` are the guard against a truncated or runaway feed. |
| Fast-changing (abuse blocks several times a day) | CI publish on every merge; Consul source with `trigger.type: "watch"` if changes must land in ~1 s, else `pull` at 60s. |
| Temporary blocks or trials | `expires=<RFC 3339>` token in the entry's comment; the kernel removes it on time even if the agent is down. First/last expiring entry in a set is a structural change (table replaced, counters reset). |
| A list over 512 KiB with a Consul source | Per-list `source` (`s3://` or `https://`) for that list; Consul KV values are capped at 512 KiB by default. |
| Lists are confidential | HTTPS/S3/`consul+https://` with access control; the signature gives integrity, not confidentiality. |

## Where releases are published

| Source | `source.url` | Implies | Trigger |
|---|---|---|---|
| `file` | `/srv/nfsync/prod` | Something else delivers files (Ansible, image bake, rsync, NFS/EFS). No credentials. Replace files atomically (`nfsync publish --dest file:///...` does). | `pull` (hashes `config.json` each pass) |
| `http` | `https://config.example.com/nfsync/prod/` | Any static server/CDN with ETags. Optional basic auth in the URL (keep `agent.json` `0600`). No bearer tokens/mTLS. Publish via WebDAV `PUT` or your site deploy. | `pull`, 60s ± 20% |
| `s3` | `s3://bucket/prefix/` | IAM: agents `s3:GetObject` (+ optional `s3:ListBucket`), CI `s3:PutObject`; instance role on EC2; R2/MinIO via `endpoint` (+ `path_style`). ~$0.60/day per 1,000 hosts at 60s. | `pull` |
| `consul` | `consul://127.0.0.1:8500/nfsync/prod/` | ACL token from a file (`source.consul.token_file`), never in `agent.json`; read policy for agents, write for CI. Publish writes sig + manifest in one transaction (check-and-set). Point agents at the local Consul client agent. | `watch` (applies within ~1 s; full reconcile every 5m) |

Rules: publish credentials live only in CI; agents get read-only access. A source that depends on
the infrastructure being protected (in-cluster server for the nodes it filters) is a bad idea: new
hosts stay in baseline while it is down.

## Signing and key custody

| Answer | Recommendation |
|---|---|
| CI publishes | Key in the CI secret store; written to a `umask 077` temp file only for the build step, removed after. `publish --agent-config` so a release signed with the wrong key is never uploaded. |
| Humans sign | User runs `nfsync keygen`/`build --sign-key` on their machine (offline/hardware-protected storage). Claude never handles the key. |
| Several environments or teams | One key per environment (`key_id` like `prod-2026`, `staging-2026`); a key trusted by an agent is valid for every manifest with the agent's environment. |
| Rotation | Add new public key next to the old in `signing.public_keys`, roll out agents, switch signing, then remove the old. Yearly `key_id`s make this routine. |
| Pilot | Dedicated test key and short `expires_in`. |

Tell the user plainly: **the signing key controls every port outside the safe list** on every host
of that environment (a `deny_listed` policy accepts everyone not denied). There is no local per-port
ceiling.

## Environments

- `environment` in the project must equal every agent's `environment`; otherwise agents reject the
  manifest. Use one per fleet/role: `staging`, `prod`, `prod-proxy`.
- Proxy hosts need their own environment (and source prefix): proxy-mode agents reject manifests
  without a `proxy` stanza, filter-mode agents ignore it.
- Roll out staging first, then a prod canary group, then the rest.

## Failure posture

| Answer | `on_failure` / `max_staleness` | Notes |
|---|---|---|
| Default / long-lived connections (DBs, mesh, Consul) | **no `max_staleness`** (keep enforcing last-known-good) or `closed_new` | `closed` drops established connections too. |
| Public web behind a deny list, stale lists must not stay forever | `max_staleness: "24h"`, `on_failure: "closed_new"` | Stale = no successful source contact while the served manifest is unexpired. |
| Admin port, must be closed if control is lost | `closed` | Drops everything on the port after staleness, including established flows. |
| Availability beats filtering | `open` — only if agents set `allow_fail_open: true`; others reject the whole manifest. Build warns. | Requires local consent by design. |

`expires_in` (default `168h`): publish at least daily from CI so `expires` never passes; a source
still serving an expired manifest counts as unreachable. New hosts can't start with an expired
manifest. Shorter `expires_in` limits replay of old signed manifests to fresh hosts.

## Revocation

Default: newly blocked sources lose established connections (rules + conntrack + sockets), capped
by `max_kills` (5000/policy) and `revocation.max_conntrack_percent` (20).

| Answer | Setting |
|---|---|
| Pilot | Agent `revocation.methods: ["rules"]` |
| Long uploads/streams should drain | Policy `revocation: { "drop_established": false }` (packets still dropped by rules, no kills) |
| Proxy listeners with lists | Listener `revocation`; agent `revocation.methods` must include `proxy` (default) |

## Safe list

Always ask: "From where do you manage these hosts, and what must never be blocked?" Required
entries, by situation:

| Situation | Entry |
|---|---|
| Any host | Management: `tcp 22` from bastion/VPN ranges (SSM Session Manager needs nothing inbound) |
| Behind a load balancer | LB health-check sources (NLB: its subnets' CIDRs) on the health-check port |
| Prometheus scraping `/metrics` | Prometheus addresses on the `listen` port (and set `listen` non-loopback) |
| Consul cluster | 8300 tcp, 8301/8302 tcp+udp, 8500/8501, 8502/8503, 8600 from the right peers |
| Kubernetes node | `nodes` (all ports, node subnets), `pods` (pod CIDRs), `admin-api` (22, 6443 from admins), `lb-health` (NodePort range, 10256), `monitoring` |
| Proxy host behind NLB | `nlb-health`: tcp 9181 from the NLB subnets |

Check: `nfsync render --baseline --config agent.json` and, on one instance, that it joins its
cluster and passes health checks while still at the baseline.

## Proxy mode: connection profile

| Answer | Setting |
|---|---|
| NLB, same VPC, instance targets (client IP preserved) | **Option A**: filter policies with client lists on the listener ports; listeners without `accept_proxy`/lists. |
| Source address rewritten (IP targets w/o preservation, TGW, CDN, second LB) | **Option B**: target group PROXY v2; listener `accept_proxy: true` + `allow`/`deny`; filter policy admits **only the NLB subnets** (dedicated /28 per AZ). |
| Backend needs the client IP | Backend `send_proxy_v2: true` (backend must accept PROXY v2). |
| UDP service behind an NLB | NLB listener `UDP` (`TCP_UDP` if the port also carries TCP; module `listeners.<name>.protocol`). Always option A for it: filter policy with client lists on `ports.udp`, no `accept_proxy`, even if TCP ports use option B. Proxy `timeouts.udp` < the NLB's fixed 120 s. Backend servers see the proxy's address. |
| TLS, several hostnames on one port | Listener `routes` by SNI (no termination). |
| Long-lived idle connections (DB) | `timeouts.client`/`server` ≥ the idle period **and** raise the NLB idle timeout (350 s default, TCP listener 60–6000 s), or client keepalives < 5 min. |
| Short connections at high rate | Size on new conn/s (below); consider `per_client` `max_rate`. |
| Abusive clients hogging connections | `per_client.max_connections` / `max_rate`. |
| Protect a backend server | Server `max_connections` (+ `timeouts.queue`); keep < ~10,000 concurrent per server address. |
| UDP (DNS, syslog, game) | Listener `mode: "udp"`, backend with explicit `health_check`; servers see the proxy's address. |
| Planned maintenance of a server | `nfsync proxy server drain BACKEND SERVER` (temporary) or `weight: 0` in the manifest (lasting). |

## Proxy host sizing

Measured numbers (docs/aws-nlb-proxy.md#sizing, `c7g.large`, 2 vCPU):

| Resource | Measured | Rule of thumb |
|---|---|---|
| New connections | ~50 µs CPU each → ~32,000 new conn/s per 2-vCPU host | hosts for rate ≈ peak new conn/s ÷ 32,000, doubled for headroom |
| Concurrent connections | ~4 KB proxy RSS + ~7 KB kernel socket memory each (200 MB + 330 MB at 50k), 2 fds each | memory ≈ concurrent × 11 KB; Go heap capped at 75% of RAM by the AMI |
| Bandwidth | every byte crosses the host twice | sustained throughput ≤ ~½ of the **baseline** (not burst) bandwidth |
| Conntrack | 2 entries per proxied connection + TIME_WAIT | `nf_conntrack_max` ≥ 2 × peak concurrent + new conn/s × 120 s, plus headroom |
| Source ports | one local port per connection to a server address | above ~10,000 concurrent (incl. TIME_WAIT) to one server address: widen `ip_local_port_range` (e.g. `1024 65535`) or add server addresses/ports |

Start points: `t4g.small` (low steady traffic, standard CPU credits + `CPUCreditBalance` alarm),
`c7g.large`/`c8g.large` (steady traffic, > a few tens of Mbit/s), `m7g.large` (many idle
connections), `c7gn.large` (bandwidth). Pick the smallest type that holds **2 × expected peak with
one AZ's hosts gone**, after a load test (iperf3 for bandwidth, wrk/tcpkali for rates). Graviton is
cheaper; Spot not recommended; keep cross-zone off; S3 gateway endpoint instead of NAT.

Worked example (2 AZs, peak 2,000 new conn/s, 60,000 concurrent, 200 Mbit/s service traffic);
assume one AZ is gone, so one AZ's hosts carry the whole peak:

- CPU: 2,000 × 50 µs = 0.1 vCPU (5% of a 2-vCPU host); 2× peak still 10%.
- Memory: 60,000 × 11 KB ≈ 0.7 GB; 2× peak ≈ 1.3 GB → a 4 GiB type is enough.
- Bandwidth: 200 Mbit/s × 2 (in and out) = 400 Mbit/s; 2× peak = 800 Mbit/s. `c7g.large` baseline
  is 0.937 Gbit/s, so one host per AZ is too tight for the 2× target → 2 × `c7g.large` per AZ, or
  1 × `c7gn.large` per AZ (6.25 Gbit/s baseline).
- Conntrack: 2 × 60,000 + 2,000 × 120 = 360,000 → `nf_conntrack_max` 524288.

Show the user this arithmetic with their numbers, and recommend a load test to confirm.

## Monitoring

- Scrape agent `/metrics` (`listen`, default `127.0.0.1:9180`; non-loopback needs a safe-list entry)
  and, in proxy mode, the proxy's (`:9181`).
- Alerts: `nfsync_configured == 0`, `nfsync_stale_seconds > 3600`, rollbacks, `nfsync_enforcement{mode="open"}`,
  reconcile errors; proxy: `nfsync_proxy_applied == 0`, listener state not enforcing, server down,
  limit reached. Full list: [agent-config.md](agent-config.md#metrics-and-alerts).
- Logs: `log.format: "json"`, journal shipped by Fluent Bit/Vector/Datadog; proxy
  `proxy.log_connections: "denied"` if shipping to a paid log store.

## Recommendation write-up template

```
Mode: filter on <hosts> | proxy on <N> × <type> in <AZs>   (why)
Environments: staging → prod (canary: <group>)
Source: <type> <url>, trigger <pull 60s | watch>            (why; credentials: ...)
Signing: key_id <env-yyyy>, held in <CI secret | offline>; rotation plan
Policies: <name> ports <...> mode <...> lists <...>         (why)
Lists: <name> from <file/feed>, churn <...>, expiry use <...>
Failure: max_staleness <...> on_failure <...>; expires_in <...>; publish cadence <...>
Revocation: <methods>, drop_established <...>
Safe list: <entries>                                          (verified with render --baseline)
Proxy: option A|B, listeners/backends, timeouts, limits; sizing arithmetic
Monitoring: scrape targets, alerts, log shipping
Open questions / risks
```
