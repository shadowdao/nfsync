# nfsync on Kubernetes nodes

nfsync can run as a DaemonSet that filters traffic **addressed to the nodes**: host services, hostNetwork
pods, NodePorts and hostPorts, using the same signed manifests and lists as on any other host
(filter mode). The manifests are in [`deploy/kubernetes/`](../deploy/kubernetes/README.md).

It is not a replacement for NetworkPolicy: traffic to pod IPs is not filtered (see
[What is filtered](#what-is-filtered)).

## The image

```
ghcr.io/shadowdao/nfsync:<version>
```

Tags: `<version>` (e.g. `0.1.0`), `<major>.<minor>` and `latest` (the last two only for releases
without a pre-release suffix). The digests
are in the release notes. Pin the digest in production.

- `linux/amd64` and `linux/arm64`.
- Exactly the release binary (`/usr/bin/nfsync`) on
  [distroless static](https://github.com/GoogleContainerTools/distroless) (Debian 13): CA certificates
  for `https://`, `s3://` and `consul+https://` sources, `/etc/passwd`, nothing else. No shell, no
  package manager, no `nft`.
- Entrypoint `/usr/bin/nfsync`, default command `run --config /etc/nfsync/agent.json`. Runs as root;
  the manifests drop every capability except `NET_ADMIN`.
- OCI labels: `org.opencontainers.image.version`, `.revision` (git commit), `.source`, `.licenses`
  (`Apache-2.0`).

It also works outside Kubernetes, e.g. `docker run -d --network host --cap-add NET_ADMIN -v
/etc/nfsync:/etc/nfsync:ro -v /var/lib/nfsync:/var/lib/nfsync <image>`.

### Verifying the image

The image is built from the release zips after checking them against `SHA256SUMS`, so its binary is
byte-identical to the one in the signed release. To check, verify the release as described in the
[README](../README.md#install), then compare the binary in the zip with the one in the image:

```sh
v=0.3.1 arch=amd64
gpg --verify nfsync_${v}_SHA256SUMS.sig nfsync_${v}_SHA256SUMS
sha256sum --ignore-missing -c nfsync_${v}_SHA256SUMS            # the zip is the released one
unzip -p nfsync_${v}_linux_${arch}.zip nfsync | sha256sum        # its binary

img=ghcr.io/shadowdao/nfsync:$v       # or @sha256:<digest>
cid=$(docker create --platform linux/$arch "$img")
docker cp "$cid:/usr/bin/nfsync" - | tar -xO | sha256sum         # the image's binary: same hash
docker rm "$cid"
```

Without Docker: `crane export --platform linux/$arch "$img" - | tar -xO usr/bin/nfsync | sha256sum`.

`nft` is not in the image on purpose. The agent applies rules over netlink; `nft -c` is only an
extra pre-check that it runs when the tool is installed and skips otherwise. The kernel validates the
same netlink batch atomically, so a ruleset `nft -c` would have rejected fails the apply instead and
the running rules stay unchanged. Per-element timeouts on kernels that lack them are detected from
the netlink error as well.

## What is filtered

nfsync's chain is `prerouting` at priority -150 (after conntrack, before any DNAT) and only looks at
packets whose destination is an address of the node (`fib daddr type local`). For a node that means:

| Traffic | Filtered? | Why |
|---|---|---|
| To host services and hostNetwork pods (kubelet `10250`, API server `6443`, etcd, SSH, node-exporter, an ingress controller on hostNetwork) | **yes** | Destination is a node address. |
| NodePort (`<node IP>:30000-32767`) and hostPort | **yes**, on the port the client used | kube-proxy's DNAT runs at priority -100, after nfsync, so nfsync sees the node IP and the NodePort. Tested with kube-proxy in `nftables` mode; `iptables` mode uses the same hook priority. |
| `LoadBalancer` services whose load balancer sends to NodePorts (most cloud LBs in "instance" mode) | **yes**, as NodePort traffic | The source is the client (if the LB preserves it) or the LB's address. |
| To a pod IP (pod to pod, LB in "IP" mode, routed or overlay pod networks) | **no** | Not a node address; routed (forwarded), never local. Even a deny-listed source reaches pods directly if it has a route to the pod network. |
| Pod to ClusterIP | **no** (iptables/nftables kube-proxy) | The ClusterIP is not a node address; DNAT to the backend happens later. |
| Pod to ClusterIP with **kube-proxy IPVS** | **yes**, on the service port | IPVS binds every ClusterIP to `kube-ipvs0`, so they are local addresses. Safe-list the pod CIDR. |
| Overlay/underlay control traffic between nodes (VXLAN `8472`/`4789`, Geneve `6081`, WireGuard `51820`/`51871`, BGP `179`, IPIP) | **yes** | Addressed to the node IP. Safe-list the node subnets. |
| Anything that never reaches netfilter: **Cilium kube-proxy replacement** / **Calico eBPF** NodePort and LB traffic (handled at tc/XDP), socket-LB | **no** | eBPF datapaths redirect it before the prerouting hook. Only host services stay filtered. (Not tested; follows from where those datapaths hook in.) |
| Replies to connections the node opened (kubelet → API server, image pulls) | no | Policies match `ct direction original`; replies are accepted as established. |
| Loopback (kubelet's own probes of hostNetwork pods, `127.0.0.1`) | no | `iif lo accept` comes first. |

The table is `table inet nfsync` (`table_name`); nfsync never reads or changes another table, so it
coexists with kube-proxy (`ip kube-proxy` / iptables-nft tables), kindnet, Calico, Cilium and Flannel
tables. Its chain's `policy` is `accept`: traffic that is not for the node is never touched.

## Safety: baseline, default_inbound and the safe list

A node firewall can cut a cluster in pieces: kubelet ↔ API server, node ↔ node (overlay, BGP,
WireGuard), pods → node IPs (metrics-server → kubelet, hostNetwork services, IPVS ClusterIPs), load
balancer health checks to NodePorts. Two things
decide whether that can happen.

**The baseline.** When the agent starts on a node with no last-known-good in `/var/lib/nfsync` (a new
node, or after the state directory was removed), it first loads the baseline: drop all inbound to the
node **except the safe list**, loopback, essential ICMP and established flows. This is not
configurable (it is the fail-closed guarantee) and applies whatever `default_inbound` says. It lasts
until the first config is fetched and applied (seconds), or as long as the source is unreachable.
So **the safe list must be enough for the node to work in the cluster on its own**:

| Safe-list entry | Sources | Why |
|---|---|---|
| `nodes` (all ports) | every node subnet (control plane and workers) | kubelet `10250`, API server `6443`, etcd `2379-2380`, CNI overlay/BGP/WireGuard/health ports, kube-proxy health `10256`, NodePorts between nodes. |
| `pods` (all ports) | the pod CIDR(s) (`kubectl get nodes -o jsonpath='{.items[*].spec.podCIDR}'`, or the CNI's IP pools) | pods → node IPs: hostNetwork services, metrics-server → kubelet, IPVS ClusterIPs, Calico/Cilium agents' health checks. |
| `admin-api` (`tcp 6443`, `22`) | where `kubectl`, CI and SSH come from | control-plane nodes; without it you lock yourself out of the API during a baseline. |
| `lb-health` (NodePort range, `10256`) | the load balancer's health-check and (if it preserves the client IP) client ranges | NodePorts through cloud LBs. |
| `monitoring` | Prometheus | node-exporter `9100`, nfsync's own `/metrics` if you expose it. |

Common CNIs need nothing beyond `nodes` and `pods` as long as the node subnets are complete: Flannel
(VXLAN `8472/udp`), Calico (BGP `179/tcp`, IPIP proto 4, VXLAN `4789/udp`, WireGuard `51820-51821/udp`,
Typha `5473/tcp`), Cilium (VXLAN `8472/udp`, Geneve `6081/udp`, health `4240/tcp`, WireGuard
`51871/udp`, Hubble `4244/tcp`), kindnet (routed). Their traffic comes from node addresses. Add any
other address that sends to node IPs: an external etcd, a separate load balancer for the API server.

During a baseline the pod is **not Ready** (`/healthz` is 503), so a rollout stops there; NodePorts
of that node only answer safe-listed sources until the first config arrives.

**`default_inbound`.** Use **`accept`** on Kubernetes nodes (the example `agent.json` does). Then a
configured node filters only the ports your policies name (for example the NodePorts or the ingress
controller's `80`/`443`) and everything else on the node keeps working, whatever the safe list
missed. `drop` turns nfsync into the node's complete inbound firewall: every port not in a policy
or the safe list is closed to everyone not in the safe list, including NodePorts you did not
declare. It works (tested with the `nodes` and `pods` entries above on kind) but needs a complete
safe list and policy set; only use it if that is what you want.

**Policies.** Point policies at what you want to protect: NodePorts (`"tcp": ["30000-32767"]` or the
specific ones), hostPorts, an ingress controller on hostNetwork. Don't write policies for kubelet,
API server or CNI ports unless you mean it; if you do, the safe list still wins for its sources.
`nfsync build --agent-config agent.json` warns when a deny list overlaps the safe list.

**Revocation** (killing established flows of newly blocked sources) works in the pod with
`NET_ADMIN` alone: conntrack entries in the node's table, and `SOCK_DESTROY` for TCP sockets in the
node's network namespace (host services and hostNetwork pods; pods' own sockets are in their
namespaces and are not touched, their NodePort conntrack entries are). The agent logs
`revocation capabilities ... conntrack=true sockets=true` at start; `nf_conntrack_netlink` must be
loaded on the node (kube-proxy loads it), the pod cannot load modules. Safe-listed flows are never
killed.

**Rollback timer.** A structural change from a new manifest is self-checked for `rollback.window`
before revocation and persistence. `rollback.command` runs inside the container, which only has
`/usr/bin/nfsync`; build a derived image if you need another check program. Changes to `agent.json`
take effect through a pod restart, which loads last-known-good under the new local settings without
a self-check: roll them out with a canary.

## Example agent.json

```json
{
  "environment": "prod",
  "source": { "url": "https://config.example.com/nfsync/prod/" },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "..." } ] },
  "default_inbound": "accept",
  "safe_list": [
    { "name": "nodes", "sources": ["10.0.0.0/16"] },
    { "name": "pods", "sources": ["10.244.0.0/16"] },
    { "name": "admin-api", "proto": "tcp", "ports": [22, 6443], "sources": ["192.0.2.0/24"] },
    { "name": "lb-health", "proto": "tcp", "ports": ["30000-32767", 10256], "sources": ["198.51.100.0/24"] }
  ],
  "table_name": "nfsync",
  "state_dir": "/var/lib/nfsync",
  "listen": "127.0.0.1:9180"
}
```

Sources work as on any host ([sources](sources/README.md)); with `dnsPolicy:
ClusterFirstWithHostNet` the agent also resolves cluster DNS names, e.g. an in-cluster HTTP server
or Consul. Prefer a source outside the cluster you protect, or one that does not depend on the
nodes' NodePorts: a node that cannot reach it keeps enforcing last-known-good (or stays in baseline
if it never had one).

## The DaemonSet

| Setting | Value | Why |
|---|---|---|
| `hostNetwork: true` | | The rules must be in the node's network namespace. |
| `dnsPolicy` | `ClusterFirstWithHostNet` | Cluster and external names both resolve. |
| capabilities | drop `ALL`, add `NET_ADMIN` | nftables, conntrack deletion and `SOCK_DESTROY` need nothing else. Not privileged, `allowPrivilegeEscalation: false`, seccomp `RuntimeDefault`. |
| `readOnlyRootFilesystem` | `true` | The agent writes only to `state_dir`. |
| hostPath `/var/lib/nfsync` | `DirectoryOrCreate` | Last-known-good and list cache: a restarted or upgraded pod enforces the last config at once, without baseline and without the source. Tested by deleting a pod with the source down. |
| `priorityClassName` | `system-node-critical` | Not evicted before the workloads it protects. |
| tolerations | `operator: Exists` | Every node, including control plane and tainted nodes. Restrict with a `nodeSelector` for canaries. |
| readiness | `nfsync healthcheck` (exec) | Ready = a config (fresh or last-known-good) is enforced (`/healthz` 200). |
| liveness | `nfsync healthcheck --live` (exec) | Alive = the agent answers HTTP at all; an agent waiting in baseline for its source is not restarted. |
| `terminationGracePeriodSeconds` | `60` | On SIGTERM during a rollback window the unconfirmed change is reverted (up to 30 s). |
| resources | requests `10m`/`64Mi`, limits `500m`/`256Mi` | Raise the memory limit for lists of hundreds of thousands of prefixes. |
| ServiceAccount | no permissions, no token | The agent does not use the Kubernetes API. |

The probes are exec probes because the agent's listener is `127.0.0.1:9180` in the node's network
namespace, which kubelet HTTP probes (sent to the node IP) would not reach, and which should not be
exposed. The DaemonSet sets `NFSYNC_LISTEN`, which both the agent (it overrides `listen` in
`agent.json`) and `nfsync healthcheck` read; change the address there. Status from any node: `kubectl -n nfsync exec <pod> -- nfsync
status`. To scrape `/metrics`, set `NFSYNC_LISTEN` to `0.0.0.0:9180` and add Prometheus to the
safe list ([metrics](agent-config.md#scraping-from-a-prometheus-server)).

`127.0.0.1` in the node's network namespace is still shared with every host process and every
`hostNetwork` pod on the node: they can read `/status` and `/metrics` (versions, policy and list
names, errors; no secrets, no list contents). A process that binds the port before the agent
makes the agent's listener fail and the pod restart. Treat `hostNetwork` pods as node-level
software, as for any other node agent.

## Rollout

1. Build and publish the manifest as usual ([publishing](publishing.md)). Run `nfsync build
   --agent-config agent.json` so deny-list/safe-list overlaps are reported.
2. Label one or two nodes (`kubectl label node <n> nfsync=canary`) and deploy with a `nodeSelector`
   (example overlay in [deploy/kubernetes/README.md](../deploy/kubernetes/README.md)). Check on them:
   `kubectl get nodes`, `kubectl logs` / `exec` of pods on those nodes (API server → kubelet), pods
   scheduled there reaching services, NodePorts from inside and outside, `nfsync status`.
3. Remove the `nodeSelector`. The update strategy is `maxUnavailable: 1`, `maxSurge: 0`,
   `minReadySeconds: 45`: one node at a time, each Ready (config enforced) and stable before the
   next. If several clusters or node pools share a source, roll the agent out per pool.
4. Manifest changes (lists, policies) then reach every node within one `trigger.interval` without
   any Kubernetes change; the rollback timer guards structural ones. Changes to `agent.json` or the
   image roll the DaemonSet again: do them with the canary step.

Pod deletion, eviction or upgrade does not open the node: the kernel rules stay while no agent runs,
and the next pod starts from last-known-good.

## Removing nfsync

Deleting the DaemonSet leaves `table inet nfsync` enforcing the last config on every node (by
design: an agent crash must not open the node). To remove it:

```sh
kubectl -n nfsync delete daemonset nfsync --wait   # first: a running agent would re-create the table
kubectl apply -k deploy/kubernetes/cleanup/         # with the same image (overlay), see its README
kubectl -n nfsync rollout status ds/nfsync-cleanup
kubectl -n nfsync logs ds/nfsync-cleanup -c delete-table   # deleted table inet nfsync
kubectl delete -k deploy/kubernetes/cleanup/
kubectl delete -k deploy/kubernetes/                # namespace, service account, ConfigMap
```

The cleanup DaemonSet runs `nfsync delete-table --table-name nfsync` (deletes only that table, and
only if it carries nfsync's `nfsync_meta` marker chain, so a mistyped name cannot delete another
tool's table; `--force` skips the marker check; a missing table is fine) and empties `/var/lib/nfsync` on every node, so a later install starts from
the baseline instead of an old last-known-good. On a single node by hand: `nft delete table inet
nfsync` (or `nfsync delete-table`) and `rm -rf /var/lib/nfsync`.

## Tested

On kind (Kubernetes 1.37, three nodes, kube-proxy in nftables mode, kindnet), with the image built
from release zips: all pods Ready; `table inet nfsync` in each node's namespace next to kube-proxy's
and kindnet's tables; a deny-listed client blocked on a NodePort and a hostNetwork port on every
node while other clients get through, and the same client reaching the pods' IPs directly; pod to
pod across nodes, pod → service, pod → hostNetwork pod unaffected; `kubectl get nodes`, `logs` and
`exec` continuously working through the first install (baseline then config), a list change, a
switch to `default_inbound: drop` rolled out one node at a time, and the uninstall; a new manifest
applied on all nodes within seconds, with the blocked client's flow revoked; a pod restarted with
the source down enforcing last-known-good at once; a fresh install with the source down staying not
Ready in baseline (no restarts) and becoming Ready when the source returned; the cleanup DaemonSet
removing only `table inet nfsync`.
