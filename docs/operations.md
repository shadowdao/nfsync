# Running nfsync in production

What to plan for before rolling nfsync out to a fleet, especially clustered services with
long-lived connections (Consul servers, Envoy or other mesh gateways) in auto-scaling groups. Most
of this came from a pre-pilot review ([issue #1](https://github.com/shadowdao/nfsync/issues/1)).

The short version:

- Put infrastructure ports (cluster RPC, gossip, health checks, management) in the **safe list**.
  Use manifest policies for public ingress only.
- Deliver `agent.json` before or at first boot, and consider baking last-known-good into the image
  with [`nfsync seed-state`](#baking-last-known-good-into-an-image).
- Don't use `max_staleness` with `on_failure: "closed"` on ports that carry long-lived connections.
  Use `"closed_new"`, or no `max_staleness` at all.
- Set `rollback.on_list_changes: true` and a `rollback.command` that checks the service's own
  readiness.
- Disable or mask `nftables.service`, and size conntrack for your connection count.

## Boot and config delivery

`nfsync-baseline.service` runs very early in boot, before the network is up. It loads
last-known-good from `state_dir`, or the baseline (drop all inbound except the safe list).
`nfsync.service` starts later and does the same before anything else, then fetches the current
manifest.

When `agent.json` is written by user data or cloud-init, it usually doesn't exist yet when the
baseline unit runs. That case is handled:

- The baseline unit has `ConditionPathExists=/etc/nfsync/agent.json`, so without a config it is
  **skipped**, not failed.
- `nfsync.service` only `Wants=` the baseline unit (before 0.2.0 it `Requires=` it). If the baseline
  unit was skipped or failed, the agent still starts and applies the baseline itself.
- `nfsync.service` restarts every 5 seconds while the config is missing or invalid, so a config
  written after boot is picked up without anyone starting the unit.

Until the agent has started with a config, nfsync filters nothing; the host is protected only by
whatever else filters it (security groups, for example). On later boots the config exists, and the
baseline unit closes that window before the network comes up.

For the shortest window on the first boot, write `agent.json` from user data and then run
`systemctl start nfsync-baseline.service nfsync.service`. The proxy AMI's `nfsync-configure` does
exactly that (and starts `nfsync-proxy.service`, which serves nothing until the agent hands it a
config). Better still, put `agent.json` in the image, so the baseline unit runs on the very
first boot.

## New instances and source outages

A host that has never fetched a valid manifest stays at the baseline: drop all inbound except the
safe list. `/healthz` returns `503` (spec section 6), so a load balancer won't send it traffic. That
is by design: a host that has never seen its policy must not guess one. It does mean that **an
instance launched while the config source is down (or serves only an expired, unsigned or invalid
manifest) stays unusable until the source recovers.** During a source outage, an auto-scaling group
can therefore scale out only into dead instances, and may replace healthy-looking capacity with
them.

Hosts that are already configured are not affected: they keep enforcing last-known-good, and their
`/healthz` stays `200` (healthy but stale).

A new instance also has no anti-rollback state: the first valid manifest it sees is accepted even
if a newer one was published since, as long as it is signed and not past `expires`
([security model](security-model.md#replay-rollback-and-freeze)). Keep `expires` short if that
matters.

### Baking last-known-good into an image

`nfsync seed-state` fetches the current manifest and its lists, verifies them as the agent would
(signature, hashes, environment, expiry, anti-rollback, validation) and writes them to `state_dir`
as last-known-good. It does **not** touch nftables or the proxy's handoff directory, so it is safe to run on a build host
or in a Packer provisioner:

```sh
nfsync seed-state --config /etc/nfsync/agent.json
```

An instance from that image boots into the policy that was current at build time, even if the
source is down. Its anti-rollback state starts at that version, so older manifests are refused. When
the source is reachable, the agent replaces the baked policy with the current one as usual.

Things to know:

- The baked policy ages with the image. Rebuild images regularly, and use `max_staleness` with
  `on_failure: "closed_new"` (below) if an old image must not enforce an old policy forever.
- `expires` is not checked when last-known-good is loaded at boot (D8), but `seed-state` refuses a
  manifest that has already expired.
- `state_dir` must still be owned by root with mode `0700` on the instance.

## Staleness and long-lived connections

A policy with `max_staleness` falls back to its `on_failure` behaviour when the agent hasn't
reached the source for that long:

| `on_failure` | New connections | Established connections | Needs local permission |
|---|---|---|---|
| `closed` (default) | dropped | **dropped** | no |
| `closed_new` | dropped | keep flowing | no |
| `open` | accepted | keep flowing | `allow_fail_open: true` |

`closed` drops every packet on the policy's ports, including those of established connections:
policy rules are evaluated before the generic `ct state established accept`. With a source that
depends on the control plane (Consul KV, say), this cuts traffic exactly when the control plane is
struggling. `closed_new` keeps established connections (and related ICMP) flowing and refuses only
new ones. Revocation kills nothing when a policy changes to `closed_new`.

`drop_established: false` in a policy's `revocation` block does not help here: it skips the
conntrack and socket kills, but the rules still drop the packets.

The safest choice for services with long-lived connections is no `max_staleness` at all: the agent
then keeps enforcing last-known-good until the source is back.

In [proxy mode](proxy-mode.md#source-filtering), listeners with allow or deny lists take the same
`max_staleness` and `on_failure` settings, enforced by the proxy. Their staleness also keeps counting
while the agent is stopped, so a long agent outage has the same effect as a source outage.

## Revocation and infrastructure ports

Revocation kills flows whose verdict changes from "let through" to "dropped", evaluated per flow
with the same logic as the rules ([agent-config.md](agent-config.md#revocation)). Safe-listed flows
and connections the host initiated are never touched. Nothing is killed when the first config is
applied over the boot baseline, but flows **are** killed when:

- a policy first claims a port that had live connections (they were accepted before, by
  `ct state established`, and now meet the policy);
- an address is added to a deny list or removed from an allow list;
- a policy fails `closed` after `max_staleness`.

So keep the ports a cluster needs to stay a cluster in the safe list, where no manifest can touch
them, and use policies for the ports the public reaches.

### Safe-list checklist for clustered services

Defaults shown; check your service's configuration.

| Service | Ports | Sources |
|---|---|---|
| Consul server RPC | tcp 8300 | the other servers, and every client agent |
| Consul LAN gossip (Serf) | tcp and udp 8301 | every agent in the datacenter |
| Consul WAN gossip | tcp and udp 8302 | servers in other datacenters |
| Consul HTTP / HTTPS API | tcp 8500 / 8501 | clients and tools that use the API |
| Consul gRPC (xDS to Envoy) | tcp 8502 / 8503 | the Envoy proxies and gateways |
| Consul DNS | tcp and udp 8600 | resolvers that forward to Consul |
| Envoy admin | 19000 | loopback only (always allowed); don't open it |
| Load-balancer health checks | the health-check port | the load balancer's own addresses (for an AWS NLB, its private IPs in each subnet: the subnets' CIDRs), not client addresses |
| Management | tcp 22 (SSM Session Manager needs no inbound port) | bastions, VPN ranges |

A mesh gateway's public listener (often tcp 8443) is the kind of port a manifest policy is for.

Test a new safe list on one instance with `nfsync render --baseline --config agent.json` and check
that the instance can join its cluster and pass its health checks while it is still at the
baseline.

## Rollback self-check

After a change, the agent can check itself for a while and revert the change if a check fails
([agent-config.md](agent-config.md#rollback-timer)). The built-in checks look at the host itself:
the kernel table, the safe-list rules and the agent's own `/healthz` on loopback. They can't tell
whether the host is still reachable from outside. Use `rollback.command` for that: a check of the
service's own readiness, ideally one that goes through the filtered path. For example, query the
service on its non-loopback address, or check that the cluster still counts this member as healthy
(`consul operator raft list-peers`, an Envoy readiness endpoint).

By default only structural changes get the self-check. A list-only change, such as a new allow list
that no longer contains the load balancer's health-check subnets, applies immediately, guarded only
by `allowlist_shrink_percent`. Set `rollback.on_list_changes: true` to check those too. Every list
update then blocks the reconcile loop for `rollback.window`.

Before piloting, test a bad list-only change on purpose and watch it being rolled back.

## Drift repair and `nftables.service`

The agent owns one table (`inet nfsync`) and checks every `drift_check_interval` (default 30s) that
it is intact, re-applying it if not. Anything that runs `nft flush ruleset` deletes it, and the
host is then unfiltered until the next check. On most distributions `systemctl restart` or `stop`
of `nftables.service` does exactly that. Either:

- disable and mask `nftables.service` if nothing else uses it: `systemctl disable --now nftables;
  systemctl mask nftables`; or
- if you use it, change its rules file to flush only its own tables (`flush table inet filter`)
  instead of `flush ruleset`.

firewalld (nftables backend) and Docker manage only their own tables. Lower
`drift_check_interval` (for example `5s`) if a short window matters; the check is cheap.

## Conntrack

Every nfsync ruleset matches on `ct state`, which loads `nf_conntrack`. From then on the kernel
tracks every connection to and from the host, including on hosts that had no stateful firewall
before. When the table is full, new connections are dropped (`nf_conntrack: table full, dropping
packet` in the kernel log). On hosts with many connections, such as gateways and load-balanced
front ends:

- compare `net.netfilter.nf_conntrack_count` with `net.netfilter.nf_conntrack_max` under peak load,
  and raise `nf_conntrack_max` (and `nf_conntrack_buckets`) if needed, with a sysctl file;
- established TCP entries live for `nf_conntrack_tcp_timeout_established` (5 days by default) after
  the last packet, so idle long-lived connections count too.

Revocation's `max_conntrack_percent` limit is a share of the entries in the table when it runs.

## Consul sources

- **No leader.** KV reads use Consul's default consistency, which needs a leader. If a read fails
  with a server error (`No cluster leader`), the agent retries it once with `?stale`, so any server
  can answer. A stale value is safe: the manifest is signed and has its own expiry and version.
- **Token file ownership.** The agent runs as root but with only `CAP_NET_ADMIN`; root without
  `CAP_DAC_OVERRIDE` can't read another user's `0600` file. Make the token file root-owned, `0600`
  (or readable through its group), even if Vault Agent or consul-template writes it.

## Before piloting: checklist

1. Put `agent.json` in the image, or deliver it with user data and start the units right after.
2. Write the safe list for each role (above), and check it with `render --baseline`.
3. Pilot with `revocation.methods: ["rules"]`, no `max_staleness` (or `closed_new`), and
   `allow_fail_open: false`.
4. Set `rollback.on_list_changes: true` and a `rollback.command` that checks readiness; test a bad
   list-only change.
5. On the target distribution: mask `nftables.service`, check conntrack sizing, and check that the
   agent's startup log reports `sockets=true` (kernel `CONFIG_INET_DIAG_DESTROY`; without it the
   agent falls back to conntrack only).
6. Use a dedicated test signing key and a short `expires` for the pilot environment.
